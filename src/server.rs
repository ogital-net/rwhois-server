//! Top-level [`Server`] type and builder.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::BytesMut;
use futures::{SinkExt, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::{Notify, Semaphore, watch};
use tokio_util::codec::Framed;
use tracing::{Instrument, debug, error, info, info_span, warn};

use crate::codec::RwhoisCodec;
use crate::context::ServerContext;
use crate::directive::{DirectiveOutcome, Registry};
use crate::handler::{
    AuthHandler, ClassProvider, QueryHandler, ReferralProvider, RegisterHandler, SchemaProvider,
    SoaProvider, XferProvider,
};
use crate::query::Query;
use crate::session::{Session, SessionState};
use crate::wire::code::ResponseCode;
use crate::wire::request::Request;
use crate::wire::response::{ResponseWriter, write_error, write_ok};
use crate::{Error, MAX_LINE, Result};

/// Default connection cap when the consumer doesn't specify one.
///
/// Matches a sensible "small server" default; raise it via
/// [`ServerBuilder::max_connections`].
pub const DEFAULT_MAX_CONNECTIONS: usize = 128;

/// Default timeout applied to outbound socket writes.
pub const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum concurrent tasks writing `501` capacity-rejection notices.
const MAX_CONCURRENT_REJECTS: usize = 64;

/// Timeout for writing a `501` capacity-rejection notice before dropping the socket.
const REJECT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Builder for [`Server`].
pub struct ServerBuilder {
    directives: Registry,
    query: Option<Arc<dyn QueryHandler>>,
    class: Option<Arc<dyn ClassProvider>>,
    schema: Option<Arc<dyn SchemaProvider>>,
    soa: Option<Arc<dyn SoaProvider>>,
    xfer: Option<Arc<dyn XferProvider>>,
    register: Option<Arc<dyn RegisterHandler>>,
    referral: Option<Arc<dyn ReferralProvider>>,
    auth: Option<Arc<dyn AuthHandler>>,
    idle_timeout: Duration,
    write_timeout: Duration,
    max_line: usize,
    max_connections: usize,
    default_hit_limit: usize,
    max_hit_limit: Option<usize>,
    hostname: String,
    implementation: Option<String>,
    contact: String,
    object_count: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
}

impl std::fmt::Debug for ServerBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerBuilder")
            .field("directives", &self.directives)
            .field("idle_timeout", &self.idle_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("max_line", &self.max_line)
            .field("max_connections", &self.max_connections)
            .field("default_hit_limit", &self.default_hit_limit)
            .field("max_hit_limit", &self.max_hit_limit)
            .field("hostname", &self.hostname)
            .field("implementation", &self.implementation)
            .field("contact", &self.contact)
            .finish_non_exhaustive()
    }
}

impl ServerBuilder {
    /// Builder pre-populated with the protocol-level built-ins.
    #[must_use]
    pub fn new() -> Self {
        Self {
            directives: Registry::with_builtins(),
            query: None,
            class: None,
            schema: None,
            soa: None,
            xfer: None,
            register: None,
            referral: None,
            auth: None,
            idle_timeout: Duration::from_secs(120),
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            max_line: MAX_LINE,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            default_hit_limit: 0,
            max_hit_limit: None,
            hostname: "localhost".to_owned(),
            implementation: Some("(rwhois rust server)".to_owned()),
            contact: String::new(),
            object_count: None,
        }
    }

    /// Hostname advertised in the banner.
    #[must_use]
    pub fn hostname(mut self, h: impl Into<String>) -> Self {
        self.hostname = h.into();
        self
    }

    /// Implementation string advertised at the end of the `%rwhois` banner
    /// (default `"(rwhois rust server)"`). Pass `None` to omit it.
    #[must_use]
    pub fn implementation(mut self, imp: Option<impl Into<String>>) -> Self {
        self.implementation = imp.map(Into::into);
        self
    }

    /// Server contact email reported by `-status contact:…` (RFC 2167 §3.3.13).
    #[must_use]
    pub fn contact(mut self, email: impl Into<String>) -> Self {
        self.contact = email.into();
        self
    }

    /// Callback returning the server's total object count for `-status objects:…`
    /// (RFC 2167 §3.3.13). Defaults to `0` if unset.
    #[must_use]
    pub fn object_count<F>(mut self, f: F) -> Self
    where
        F: Fn() -> u64 + Send + Sync + 'static,
    {
        self.object_count = Some(Arc::new(f));
        self
    }

    /// Default hit limit assigned to new sessions (`0` = unlimited).
    #[must_use]
    pub fn default_hit_limit(mut self, limit: usize) -> Self {
        self.default_hit_limit = limit;
        self
    }

    /// Maximum hit limit accepted by `-limit N` (`None` = unbounded).
    /// When set, `-limit` rejects `0` or values above the ceiling with
    /// `331 Invalid Limit`.
    #[must_use]
    pub fn max_hit_limit(mut self, ceiling: Option<usize>) -> Self {
        self.max_hit_limit = ceiling;
        self
    }

    /// Override the per-line idle timeout (default 120s).
    #[must_use]
    pub fn idle_timeout(mut self, d: Duration) -> Self {
        self.idle_timeout = d;
        self
    }

    /// Override the outbound write timeout (default 30s).
    #[must_use]
    pub fn write_timeout(mut self, d: Duration) -> Self {
        self.write_timeout = d;
        self
    }

    /// Override the maximum line length (default 512 bytes).
    #[must_use]
    pub fn max_line(mut self, n: usize) -> Self {
        self.max_line = n;
        self
    }

    /// Cap the number of in-flight connections the accept loop will run
    /// concurrently. New TCP connections beyond the cap are accepted and
    /// immediately closed (after writing the `%rwhois` banner and
    /// `%error 501 Service Not Available`) until capacity frees up.
    ///
    /// Defaults to [`DEFAULT_MAX_CONNECTIONS`]. Setting `n = 0` disables
    /// the cap (unbounded).
    #[must_use]
    pub fn max_connections(mut self, n: usize) -> Self {
        self.max_connections = n;
        self
    }

    /// Replace the directive registry wholesale.
    #[must_use]
    pub fn directives(mut self, r: Registry) -> Self {
        self.directives = r;
        self
    }

    /// Register an additional directive (or override a built-in).
    #[must_use]
    pub fn register_directive<D: crate::directive::Directive>(mut self, d: D) -> Self {
        self.directives.register(d);
        self
    }

    /// Optional: the query handler.
    #[must_use]
    pub fn query_handler<H: QueryHandler>(mut self, h: H) -> Self {
        self.query = Some(Arc::new(h));
        self
    }

    /// Optional: class metadata provider.
    #[must_use]
    pub fn class_provider<P: ClassProvider>(mut self, p: P) -> Self {
        self.class = Some(Arc::new(p));
        self
    }

    /// Optional: schema metadata provider.
    #[must_use]
    pub fn schema_provider<P: SchemaProvider>(mut self, p: P) -> Self {
        self.schema = Some(Arc::new(p));
        self
    }

    /// Optional: SOA provider.
    #[must_use]
    pub fn soa_provider<P: SoaProvider>(mut self, p: P) -> Self {
        self.soa = Some(Arc::new(p));
        self
    }

    /// Optional: bulk-xfer provider.
    #[must_use]
    pub fn xfer_provider<P: XferProvider>(mut self, p: P) -> Self {
        self.xfer = Some(Arc::new(p));
        self
    }

    /// Optional: registration handler.
    #[must_use]
    pub fn register_handler<H: RegisterHandler>(mut self, h: H) -> Self {
        self.register = Some(Arc::new(h));
        self
    }

    /// Optional: referral provider.
    #[must_use]
    pub fn referral_provider<P: ReferralProvider>(mut self, p: P) -> Self {
        self.referral = Some(Arc::new(p));
        self
    }

    /// Optional: authentication handler.
    #[must_use]
    pub fn auth_handler<H: AuthHandler>(mut self, h: H) -> Self {
        self.auth = Some(Arc::new(h));
        self
    }

    /// Bind to the given address. Returns a [`Server`] ready to `serve()`.
    ///
    /// # Errors
    /// Returns an [`Error::Io`] if the underlying TCP bind fails.
    pub async fn bind<A: ToSocketAddrs>(self, addr: A) -> Result<Server> {
        let listener = TcpListener::bind(addr).await?;
        let local = listener.local_addr()?;
        info!(?local, "rwhois server listening");
        let max_conn = self.max_connections;
        let conn_limit = if max_conn == 0 {
            None
        } else {
            Some(Arc::new(Semaphore::new(max_conn)))
        };
        Ok(Server {
            listener,
            ctx: Arc::new(self.into_context()),
            conn_limit,
        })
    }

    /// Consume the builder into a standalone [`ServerContext`] (useful for
    /// tests that want to drive `dispatch` without a real socket).
    #[must_use]
    pub fn into_context(self) -> ServerContext {
        ServerContext {
            directives: self.directives,
            hostname: self.hostname,
            implementation: self.implementation,
            contact: self.contact,
            object_count: self.object_count,
            default_hit_limit: self.default_hit_limit,
            max_hit_limit: self.max_hit_limit,
            idle_timeout: self.idle_timeout,
            write_timeout: self.write_timeout,
            max_line: self.max_line,
            query: self.query,
            class: self.class,
            schema: self.schema,
            soa: self.soa,
            xfer: self.xfer,
            register: self.register,
            referral: self.referral,
            auth: self.auth,
        }
    }
}

impl Default for ServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// Panic-safe guard tracking active connection tasks for graceful shutdown.
struct ActiveGuard {
    count: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }
}

/// A bound listener ready to serve `RWhois` connections.
pub struct Server {
    listener: TcpListener,
    ctx: Arc<ServerContext>,
    conn_limit: Option<Arc<Semaphore>>,
}

impl std::fmt::Debug for Server {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("ctx", &self.ctx)
            .field("conn_limit", &self.conn_limit.is_some())
            .finish_non_exhaustive()
    }
}

impl Server {
    /// Construct a [`ServerBuilder`].
    #[must_use]
    pub fn builder() -> ServerBuilder {
        ServerBuilder::new()
    }

    /// Local socket address the listener is bound to.
    ///
    /// # Errors
    /// Returns an [`Error::Io`] if the underlying socket query fails.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Shared, immutable context — exposed for advanced consumers.
    #[must_use]
    pub fn context(&self) -> Arc<ServerContext> {
        Arc::clone(&self.ctx)
    }

    /// Run the accept loop forever.
    ///
    /// # Errors
    /// Returns an [`Error::Io`] if the listener encounters an unrecoverable
    /// error. Per-connection and transient accept errors are logged without
    /// aborting the accept loop.
    pub async fn serve(self) -> Result<()> {
        self.serve_with_shutdown(std::future::pending::<()>()).await
    }

    /// Run the accept loop until `shutdown` resolves.
    ///
    /// On shutdown:
    /// 1. The listener stops accepting new connections.
    /// 2. Idle connections are signalled to close cleanly; in-flight requests
    ///    finish before closing.
    /// 3. All active connection tasks are awaited before returning, so the
    ///    caller can safely drop any application state once `serve_with_shutdown`
    ///    completes.
    ///
    /// # Errors
    /// Returns an [`Error::Io`] if the listener encounters an unrecoverable
    /// error before `shutdown` resolves.
    pub async fn serve_with_shutdown<S>(self, shutdown: S) -> Result<()>
    where
        S: std::future::Future<Output = ()> + Send,
    {
        let Server {
            listener,
            ctx,
            conn_limit,
        } = self;

        let active_count = Arc::new(AtomicUsize::new(0));
        let drain_notify = Arc::new(Notify::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let reject_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_REJECTS));

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                accept = listener.accept() => {
                    let (stream, peer) = match accept {
                        Ok(v) => v,
                        Err(e) if is_transient_accept_error(&e) => {
                            debug!(error = %e, "transient accept error");
                            continue;
                        }
                        Err(e) => {
                            warn!(error = %e, "accept error; backing off briefly");
                            tokio::select! {
                                () = tokio::time::sleep(Duration::from_millis(50)) => continue,
                                () = &mut shutdown => {
                                    info!(active = active_count.load(Ordering::Acquire), "shutdown signalled, draining connections");
                                    break;
                                }
                            }
                        }
                    };
                    let permit = if let Some(sem) = conn_limit.as_ref() {
                        if let Ok(p) = Arc::clone(sem).try_acquire_owned() {
                            Some(p)
                        } else {
                            debug!(%peer, "rejecting: connection cap reached");
                            reject_at_capacity(stream, &ctx, &reject_sem);
                            continue;
                        }
                    } else {
                        None
                    };

                    let session = Session::new(peer);
                    let session_id = session.id;
                    let ctx = Arc::clone(&ctx);
                    let rx = shutdown_rx.clone();
                    active_count.fetch_add(1, Ordering::AcqRel);
                    let guard = ActiveGuard {
                        count: Arc::clone(&active_count),
                        notify: Arc::clone(&drain_notify),
                    };
                    let span = info_span!("rwhois", session_id, %peer);
                    tokio::spawn(
                        async move {
                            let _guard = guard;
                            let _permit = permit; // hold for connection lifetime
                            match run_connection(stream, session, ctx, rx).await {
                                Ok(()) => debug!("connection closed"),
                                Err(Error::IdleTimeout) => debug!("connection idle-timeout"),
                                Err(e) => warn!(error = %e, "connection ended with error"),
                            }
                        }
                        .instrument(span),
                    );
                }
                () = &mut shutdown => {
                    info!(
                        active = active_count.load(Ordering::Acquire),
                        "shutdown signalled, draining connections"
                    );
                    break;
                }
            }
        }

        // Notify idle connection tasks to exit cleanly, then wait for all
        // active tasks to finish.
        let _ = shutdown_tx.send(true);
        loop {
            let notified = drain_notify.notified();
            if active_count.load(Ordering::Acquire) == 0 {
                break;
            }
            notified.await;
        }
        info!("server shut down cleanly");
        Ok(())
    }
}

fn reject_at_capacity(
    mut stream: TcpStream,
    ctx: &ServerContext,
    reject_sem: &Arc<Semaphore>,
) {
    let Ok(rej_permit) = Arc::clone(reject_sem).try_acquire_owned() else {
        return;
    };
    let banner_line = ctx.banner().to_line();
    tokio::spawn(async move {
        let _rej = rej_permit;
        let mut buf = BytesMut::new();
        buf.extend_from_slice(banner_line.as_bytes());
        buf.extend_from_slice(crate::codec::CRLF);
        write_error(
            &mut buf,
            ResponseCode::SERVICE_NOT_AVAILABLE,
            Some("server at capacity"),
        );
        let _ = tokio::time::timeout(REJECT_WRITE_TIMEOUT, async {
            let _ = stream.write_all(&buf).await;
            let _ = stream.shutdown().await;
        })
        .await;
    });
}

fn is_transient_accept_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

async fn run_connection(
    stream: TcpStream,
    mut session: Session,
    ctx: Arc<ServerContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let codec = RwhoisCodec::with_max_line(ctx.max_line);
    let mut framed = Framed::new(stream, codec);
    session.idle_timeout = ctx.idle_timeout;
    session.hit_limit = ctx.default_hit_limit;

    // Banner (RFC 2167 §3.1.9).
    send_line(&mut framed, ctx.banner().to_line(), ctx.write_timeout).await?;

    loop {
        if *shutdown_rx.borrow() {
            return Ok(());
        }

        let next_item = tokio::select! {
            res = tokio::time::timeout(session.idle_timeout, framed.next()) => res,
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
                continue;
            }
        };

        let line = match next_item {
            Ok(Some(Ok(line))) => line,
            Ok(Some(Err(Error::LineTooLong { max }))) => {
                let mut buf = BytesMut::new();
                write_error(
                    &mut buf,
                    ResponseCode::INVALID_QUERY_SYNTAX,
                    Some(&format!("line exceeded maximum length of {max} bytes")),
                );
                let _ = send_buf(&mut framed, buf, ctx.write_timeout).await;
                return Err(Error::LineTooLong { max });
            }
            Ok(Some(Err(Error::Protocol { code, message }))) => {
                let mut buf = BytesMut::new();
                write_error(&mut buf, code, Some(&message));
                send_buf(&mut framed, buf, ctx.write_timeout).await?;
                if code.is_fatal() {
                    return Ok(());
                }
                continue;
            }
            Ok(Some(Err(e))) => return Err(e),
            Ok(None) => return Ok(()), // EOF
            Err(_) => {
                let mut buf = BytesMut::new();
                write_error(&mut buf, ResponseCode::IDLE_TIME_EXCEEDED, None);
                let _ = send_buf(&mut framed, buf, ctx.write_timeout).await;
                return Err(Error::IdleTimeout);
            }
        };

        let req = Request::classify(&line, session.is_spooling());
        let req_was_query = matches!(req, Request::Query(_));
        let mut out = ResponseWriter::new();
        let outcome = dispatch(&ctx, &mut session, req, &mut out).await;

        let mut buf = out.take();
        let mut fatal = false;
        match outcome {
            Ok(Outcome::Silent | Outcome::Handled) => {}
            Ok(Outcome::Ok) => write_ok(&mut buf),
            Ok(Outcome::Quit) => {
                write_ok(&mut buf);
                send_buf(&mut framed, buf, ctx.write_timeout).await?;
                return Ok(());
            }
            Err(Error::Protocol { code, message }) => {
                write_error(&mut buf, code, Some(&message));
                fatal = code.is_fatal();
            }
            Err(e) => {
                error!(error = %e, "handler error");
                write_error(&mut buf, ResponseCode::UNIDENTIFIED_ERROR, None);
            }
        }
        send_buf(&mut framed, buf, ctx.write_timeout).await?;

        // RFC 2167 Appendix C: 5XX fatal errors must disconnect.
        if fatal {
            return Ok(());
        }

        // Close after a non-directive query unless hold-connect is on.
        if !session.hold_connect && session.state == SessionState::Query && req_was_query {
            return Ok(());
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Outcome {
    Silent,
    Ok,
    Handled,
    Quit,
}

async fn dispatch(
    ctx: &ServerContext,
    session: &mut Session,
    req: Request,
    out: &mut ResponseWriter,
) -> Result<Outcome> {
    match req {
        Request::Empty => Ok(Outcome::Silent),
        Request::Directive { name, args } => {
            let Some(d) = ctx.directives.get(&name).filter(|d| d.is_enabled(ctx)) else {
                return Err(Error::protocol(ResponseCode::DIRECTIVE_NOT_AVAILABLE, name));
            };
            let outcome = d.run(ctx, session, &args, out).await?;
            Ok(match outcome {
                DirectiveOutcome::Ok => Outcome::Ok,
                DirectiveOutcome::Handled => Outcome::Handled,
                DirectiveOutcome::Quit => Outcome::Quit,
            })
        }
        Request::Query(line) => {
            if ctx.query.is_none() && ctx.referral.is_none() {
                return Err(Error::protocol(
                    ResponseCode::SERVICE_NOT_AVAILABLE,
                    "no query handler",
                ));
            }
            let q = Query::parse(&line)?;
            let mut no_objects_err = None;
            if let Some(handler) = ctx.query.as_ref() {
                match handler.handle(session, &q, out).await {
                    Ok(()) => {}
                    Err(Error::Protocol { code, message })
                        if code == ResponseCode::NO_OBJECTS_FOUND =>
                    {
                        no_objects_err = Some(Error::Protocol { code, message });
                    }
                    Err(e) => return Err(e),
                }
            }
            // RFC 2167 §3.3.4: when `-forward on` is active, the server must
            // not return referrals.
            if !session.forward {
                if let Some(refs) = ctx.referral.as_ref() {
                    refs.referrals(session, &q, out).await?;
                }
            }
            if out.is_empty() {
                return Err(no_objects_err
                    .unwrap_or_else(|| Error::protocol(ResponseCode::NO_OBJECTS_FOUND, "")));
            }
            Ok(Outcome::Ok)
        }
        Request::Spool(line) => {
            if let Some(spool) = session.spool_mut() {
                spool.accept_line(&line).await?;
                Ok(Outcome::Silent)
            } else {
                Err(Error::protocol(
                    ResponseCode::UNIDENTIFIED_ERROR,
                    "no active registration spool",
                ))
            }
        }
    }
}

async fn send_line(
    framed: &mut Framed<TcpStream, RwhoisCodec>,
    line: String,
    write_timeout: Duration,
) -> Result<()> {
    match tokio::time::timeout(write_timeout, framed.send(line)).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout").into()),
    }
}

async fn send_buf(
    framed: &mut Framed<TcpStream, RwhoisCodec>,
    buf: BytesMut,
    write_timeout: Duration,
) -> Result<()> {
    if buf.is_empty() {
        return Ok(());
    }
    match tokio::time::timeout(write_timeout, framed.get_mut().write_all(&buf)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "write timeout").into()),
    }
}
