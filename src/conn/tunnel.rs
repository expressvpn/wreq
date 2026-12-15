//! `CONNECT` over an established connection to an HTTPS proxy.

use std::{
    fmt, future,
    io::{self, IoSlice},
    pin::Pin,
    task::{Context, Poll},
};

use http::{HeaderMap, HeaderValue, Uri};
use netty::proxy::tunnel::{TunnelConnector, TunnelError};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tower::ServiceExt;
#[cfg(feature = "http2")]
use {
    super::Connected,
    bytes::Bytes,
    http::{Request, StatusCode},
    http_body_util::Empty,
    netty::{conn::http2, rt::Executor as _, upgrade::Upgraded},
    sync_wrapper::SyncWrapper,
};

use super::{Connection, TlsInfoFactory};
use crate::tls::conn::MaybeHttpsStream;
#[cfg(feature = "http2")]
use crate::{ext::UriExt, rt::Executor, tls::AlpnProtocol};

/// The HTTP/2 side of a CONNECT to an HTTPS proxy: the client's own HTTP/2 options, so the
/// proxy connection opens with the emulation's SETTINGS.
#[cfg(feature = "http2")]
#[derive(Clone)]
pub(crate) struct ProxyHttp2 {
    pub(crate) builder: http2::Builder<Executor>,
    pub(crate) exec: Executor,
}

/// A tunnel through an HTTPS proxy, on whichever protocol the proxy chose.
pub(crate) enum ProxyStream<T> {
    Http1(MaybeHttpsStream<T>),
    /// A CONNECT stream on an HTTP/2 connection to the proxy, whose `connected` it keeps.
    #[cfg(feature = "http2")]
    Http2 {
        io: SyncWrapper<Upgraded>,
        connected: Connected,
    },
}

/// `CONNECT dst` over `io`, an established connection to the proxy at `proxy_uri`: on HTTP/2
/// when the proxy chose it in ALPN — as a browser does, having offered it — and on HTTP/1.1
/// otherwise.
pub(crate) async fn connect_over<T>(
    io: MaybeHttpsStream<T>,
    proxy_uri: Uri,
    dst: Uri,
    auth: Option<&HeaderValue>,
    headers: Option<&HeaderMap>,
    #[cfg(feature = "http2")] h2: Option<&ProxyHttp2>,
) -> Result<ProxyStream<T>, TunnelError>
where
    T: AsyncRead + AsyncWrite + Connection + Unpin + Send + Sync + 'static,
{
    #[cfg(feature = "http2")]
    if let MaybeHttpsStream::Https(tls) = &io
        && tls
            .ssl()
            .selected_alpn_protocol()
            .is_some_and(|alpn| AlpnProtocol::HTTP2.eq(alpn))
    {
        return connect_h2(io, &dst, auth, headers, h2).await;
    }

    // netty's CONNECT, handed the connection already made instead of dialing one.
    let mut hop = Some(io);
    let mut tunnel = TunnelConnector::new(
        proxy_uri,
        tower::service_fn(move |_: Uri| {
            future::ready(
                hop.take()
                    .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected)),
            )
        }),
    );
    if let Some(auth) = auth {
        tunnel = tunnel.with_auth(auth.clone());
    }
    if let Some(headers) = headers {
        tunnel = tunnel.with_headers(headers.clone());
    }
    tunnel.oneshot(dst).await.map(ProxyStream::Http1)
}

#[cfg(feature = "http2")]
async fn connect_h2<T>(
    io: MaybeHttpsStream<T>,
    dst: &Uri,
    auth: Option<&HeaderValue>,
    headers: Option<&HeaderMap>,
    h2: Option<&ProxyHttp2>,
) -> Result<ProxyStream<T>, TunnelError>
where
    T: AsyncRead + AsyncWrite + Connection + Unpin + Send + Sync + 'static,
{
    let host = dst
        .host()
        .filter(|host| !matches!(*host, "" | "[]"))
        .ok_or(TunnelError::MissingHost)?;
    let port = dst.port_or_default();
    let h2 = h2.ok_or_else(|| {
        TunnelError::ConnectFailed("proxy chose h2, but the connector has no HTTP/2 options".into())
    })?;
    let connected = io.connected();
    let failed = |e: netty::Error| TunnelError::ConnectFailed(e.into());
    let (mut tx, conn) = h2
        .builder
        .clone()
        .handshake::<_, Empty<Bytes>>(io)
        .await
        .map_err(failed)?;
    h2.exec.execute(async move {
        if let Err(_e) = conn.await {
            debug!("proxy http2 connection error: {}", _e);
        }
    });
    tx.ready().await.map_err(failed)?;

    let mut req = Request::connect(format!("{host}:{port}"))
        .body(Empty::new())
        .map_err(|e| TunnelError::ConnectFailed(e.into()))?;
    // Same precedence as the HTTP/1.1 CONNECT: a custom `Proxy-Authorization` wins.
    if let Some(mut auth) = auth.cloned() {
        auth.set_sensitive(true);
        req.headers_mut()
            .insert(http::header::PROXY_AUTHORIZATION, auth);
    }
    if let Some(headers) = headers {
        req.headers_mut().extend(headers.clone());
    }
    let mut res = tx
        .try_send_request(req)
        .await
        .map_err(|e| failed(e.into_error()))?;
    match res.status() {
        s if s.is_success() => {}
        StatusCode::PROXY_AUTHENTICATION_REQUIRED => return Err(TunnelError::ProxyAuthRequired),
        s => return Err(TunnelError::TunnelUnsuccessful(s)),
    }
    let io = netty::upgrade::on(&mut res).await.map_err(failed)?;
    Ok(ProxyStream::Http2 {
        io: SyncWrapper::new(io),
        connected,
    })
}

impl<T> ProxyStream<T> {
    /// The HTTP/1.1 tunnel's connection to the proxy; an HTTP/2 one is the dispatcher's.
    pub(crate) fn http1(&self) -> Option<&MaybeHttpsStream<T>> {
        match self {
            ProxyStream::Http1(io) => Some(io),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { .. } => None,
        }
    }
}

impl<T> fmt::Debug for ProxyStream<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProxyStream::Http1(_) => f.write_str("ProxyStream::Http1"),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { .. } => f.write_str("ProxyStream::Http2"),
        }
    }
}

impl<T: Connection> Connection for ProxyStream<T> {
    fn connected(&self) -> super::Connected {
        match self {
            ProxyStream::Http1(io) => io.connected(),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { connected, .. } => connected.clone(),
        }
    }
}

// The proxy's certificate is not the origin's: the tunnelled TLS session reports that one.
impl<T> TlsInfoFactory for ProxyStream<T> {}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for ProxyStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Http1(io) => Pin::new(io).poll_read(cx, buf),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { io, .. } => Pin::new(io.get_mut()).poll_read(cx, buf),
        }
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for ProxyStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ProxyStream::Http1(io) => Pin::new(io).poll_write(cx, buf),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { io, .. } => Pin::new(io.get_mut()).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ProxyStream::Http1(io) => Pin::new(io).poll_write_vectored(cx, bufs),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { io, .. } => Pin::new(io.get_mut()).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            ProxyStream::Http1(io) => io.is_write_vectored(),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { .. } => false,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Http1(io) => Pin::new(io).poll_flush(cx),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { io, .. } => Pin::new(io.get_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ProxyStream::Http1(io) => Pin::new(io).poll_shutdown(cx),
            #[cfg(feature = "http2")]
            ProxyStream::Http2 { io, .. } => Pin::new(io.get_mut()).poll_shutdown(cx),
        }
    }
}
