//! Consumer-facing handler traits.
//!
//! All traits return [`futures::future::BoxFuture`] so they remain
//! object-safe (`Arc<dyn QueryHandler>` etc.). Implementations typically use
//! the `async move { ... }.boxed()` pattern from [`futures::FutureExt`]:
//!
//! ```no_run
//! use futures::FutureExt;
//! use futures::future::BoxFuture;
//! use rwhois::handler::QueryHandler;
//! use rwhois::query::Query;
//! use rwhois::session::Session;
//! use rwhois::wire::ResponseWriter;
//!
//! struct MyHandler;
//! impl QueryHandler for MyHandler {
//!     fn handle<'a>(
//!         &'a self,
//!         _session: &'a Session,
//!         _q: &'a Query,
//!         _out: &'a mut ResponseWriter,
//!     ) -> BoxFuture<'a, rwhois::Result<()>> {
//!         async move { Ok(()) }.boxed()
//!     }
//! }
//! ```
//!
//! A `Server` is built by registering one or more of these. Every handler is
//! optional, though a server generally needs at least a [`QueryHandler`] or a
//! [`ReferralProvider`].

use std::fmt;
use std::str::FromStr;

use futures::future::BoxFuture;

use crate::Result;
use crate::context::ServerContext;
use crate::query::Query;
use crate::session::Session;
use crate::wire::response::ResponseWriter;

/// Convenience alias for handler return types.
pub type HandlerFuture<'a, T = ()> = BoxFuture<'a, Result<T>>;

/// Handles non-directive query lines (RFC 2167 §3.4).
pub trait QueryHandler: Send + Sync + 'static {
    /// Append zero or more record lines (separated by [`ResponseWriter::blank_line`])
    /// to `out`, respecting `session.hit_limit`, `session.display`, and
    /// `session.secure_mode` as appropriate.
    ///
    /// Returning `Ok(())` without writing anything allows an installed
    /// [`ReferralProvider`] to run; if neither handler writes output, the
    /// server automatically responds with `230 No Objects Found`. Returning
    /// `Err(Error::Protocol { code: EXCEEDED_MAX_OBJECTS, .. })` after writing
    /// records flushes those records followed by `%error 330`.
    fn handle<'a>(
        &'a self,
        session: &'a Session,
        query: &'a Query,
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a>;
}

/// Provides per-class metadata for the `-class` directive (RFC 2167 §3.3.1).
pub trait ClassProvider: Send + Sync + 'static {
    /// Append `%class …` records for the requested auth area / classes.
    /// `classes` is empty when the client requested all classes.
    ///
    /// Per RFC 2167 §3.3.1, the provider must terminate **each** class record
    /// with `out.end_block(Tag::Class)`.
    fn list<'a>(
        &'a self,
        session: &'a Session,
        auth_area: &'a str,
        classes: &'a [String],
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a>;
}

/// Provides per-class schema for the `-schema` directive (RFC 2167 §3.3.10).
pub trait SchemaProvider: Send + Sync + 'static {
    /// Append `%schema …` records for the requested auth area / classes.
    ///
    /// Per RFC 2167 §3.3.10, the provider must terminate **each** attribute
    /// record with `out.end_block(Tag::Schema)`.
    fn list<'a>(
        &'a self,
        session: &'a Session,
        auth_area: &'a str,
        classes: &'a [String],
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a>;
}

/// Provides Start-of-Authority info for `-soa` (RFC 2167 §3.3.12).
pub trait SoaProvider: Send + Sync + 'static {
    /// Append `%soa …` records for the listed auth areas (empty = all).
    ///
    /// Per RFC 2167 §3.3.12, the provider must terminate **each** SOA record
    /// with `out.end_block(Tag::Soa)`.
    fn list<'a>(
        &'a self,
        session: &'a Session,
        auth_areas: &'a [String],
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a>;
}

/// Bulk record transfer for `-xfer` (RFC 2167 §3.3.14).
pub trait XferProvider: Send + Sync + 'static {
    /// Append `%xfer …` records for the requested transfer.
    /// `args` is the remainder of the directive line (already trimmed,
    /// guaranteed non-empty).
    ///
    /// Per RFC 2167 §3.3.14, the provider must terminate **each** transferred
    /// object record with `out.end_block(Tag::Xfer)`.
    fn xfer<'a>(
        &'a self,
        session: &'a Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a>;
}

/// Registration action accepted by `-register on <action> <email>` (RFC 2167 §3.3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterAction {
    /// Add a new object.
    Add,
    /// Modify an existing object (with `_NEW_` separator in spool data).
    Mod,
    /// Delete an existing object.
    Del,
}

impl RegisterAction {
    /// Canonical lowercased wire string (`"add"`, `"mod"`, or `"del"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Mod => "mod",
            Self::Del => "del",
        }
    }
}

impl fmt::Display for RegisterAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RegisterAction {
    type Err = ();

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "add" => Ok(Self::Add),
            "mod" => Ok(Self::Mod),
            "del" => Ok(Self::Del),
            _ => Err(()),
        }
    }
}

/// Per-connection in-flight registration spool created by
/// [`RegisterHandler::begin`].
///
/// Owned by the connection's [`Session`], so concurrent clients never
/// interleave spool lines. If the client disconnects or times out before
/// sending `-register off`, this value is simply dropped without calling
/// [`Self::finish`], giving implementations a clean abort/cleanup hook via
/// `Drop`.
pub trait RegistrationSpool: Send + Sync + 'static {
    /// Called for each spooled line between `-register on` and `-register off`.
    fn accept_line<'a>(&'a mut self, line: &'a str) -> HandlerFuture<'a>;

    /// Called on `-register off`. Push any `%register` lines (e.g.
    /// `%register ID:…`) onto `out`; the session writes the trailing `%ok`.
    fn finish(self: Box<Self>, out: &mut ResponseWriter) -> HandlerFuture<'_>;
}

/// Handles the `-register` flow (RFC 2167 §3.3.9).
///
/// When `-register on <action> <email> [args]` arrives, [`Self::begin`] creates
/// a fresh per-session [`RegistrationSpool`] that owns all state for that
/// registration until `-register off` (or connection drop).
pub trait RegisterHandler: Send + Sync + 'static {
    /// Start a new registration spool for `session`.
    fn begin<'a>(
        &'a self,
        session: &'a Session,
        action: RegisterAction,
        email: &'a str,
        args: &'a str,
    ) -> HandlerFuture<'a, Box<dyn RegistrationSpool>>;
}

/// Generates `%referral` URLs for queries (RFC 2167 §3.4).
///
/// Not invoked when `session.forward` is `true` (RFC 2167 §3.3.4).
pub trait ReferralProvider: Send + Sync + 'static {
    /// Append zero or more `%referral …` lines.
    fn referrals<'a>(
        &'a self,
        session: &'a Session,
        query: &'a Query,
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a>;
}

/// Handles `-security` authentication exchanges (RFC 2167 §3.3.11).
pub trait AuthHandler: Send + Sync + 'static {
    /// Process a security directive payload.
    fn authenticate<'a>(
        &'a self,
        ctx: &'a ServerContext,
        session: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> HandlerFuture<'a>;
}
