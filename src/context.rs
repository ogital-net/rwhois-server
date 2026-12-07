//! Shared, immutable per-server context handed to every directive and
//! handler.
//!
//! `ServerContext` exposes the directive registry, the (optional) provider
//! and handler trait objects, and server-wide knobs (hostname, contact,
//! timeouts, limits). It is constructed by [`crate::ServerBuilder`] and shared
//! via `Arc` across all per-connection tasks.

use std::sync::Arc;
use std::time::Duration;

use crate::directive::Registry;
use crate::handler::{
    AuthHandler, ClassProvider, QueryHandler, ReferralProvider, RegisterHandler, SchemaProvider,
    SoaProvider, XferProvider,
};
use crate::wire::{Banner, Capability};
use crate::{PROTOCOL_MAJOR, PROTOCOL_MINOR};

/// Immutable per-server context shared across all connections via `Arc`.
#[non_exhaustive]
pub struct ServerContext {
    /// Registered directive table (built-ins + any consumer overrides).
    pub directives: Registry,
    /// Server hostname advertised in the banner.
    pub hostname: String,
    /// Optional server implementation string advertised in the banner.
    pub implementation: Option<String>,
    /// Server contact email reported by `-status contact:…`.
    pub contact: String,
    /// Optional callback supplying the total object count for `-status objects:…`.
    pub object_count: Option<Arc<dyn Fn() -> u64 + Send + Sync>>,
    /// Default hit limit assigned to new sessions (`0` = unlimited).
    pub default_hit_limit: usize,
    /// Optional upper bound enforced by `-limit` (`None` = unbounded).
    pub max_hit_limit: Option<usize>,
    /// Per-line idle timeout applied between client lines.
    pub idle_timeout: Duration,
    /// Timeout applied to outbound socket writes.
    pub write_timeout: Duration,
    /// Maximum line length (bytes including CRLF).
    pub max_line: usize,

    /// Optional: query handler.
    pub query: Option<Arc<dyn QueryHandler>>,
    /// Optional: class metadata.
    pub class: Option<Arc<dyn ClassProvider>>,
    /// Optional: schema metadata.
    pub schema: Option<Arc<dyn SchemaProvider>>,
    /// Optional: SOA.
    pub soa: Option<Arc<dyn SoaProvider>>,
    /// Optional: bulk xfer.
    pub xfer: Option<Arc<dyn XferProvider>>,
    /// Optional: registration.
    pub register: Option<Arc<dyn RegisterHandler>>,
    /// Optional: referrals.
    pub referral: Option<Arc<dyn ReferralProvider>>,
    /// Optional: auth.
    pub auth: Option<Arc<dyn AuthHandler>>,
}

impl ServerContext {
    /// Capability bitmask of all directives currently enabled on this server
    /// (RFC 2167 Appendix D).
    #[must_use]
    pub fn capability_mask(&self) -> u32 {
        self.directives.capability_mask_for(self) & 0x00ff_ffff
    }

    /// Build the `%rwhois` greeting banner that should be sent to a newly
    /// connected peer (and re-emitted in response to a `-rwhois` directive).
    /// The capability mask reflects the currently-enabled directives.
    #[must_use]
    pub fn banner(&self) -> Banner {
        Banner::single(
            PROTOCOL_MAJOR,
            PROTOCOL_MINOR,
            Capability::new(self.capability_mask(), 0),
            self.hostname.clone(),
            self.implementation.clone(),
        )
    }
}

impl std::fmt::Debug for ServerContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerContext")
            .field("directives", &self.directives)
            .field("hostname", &self.hostname)
            .field("implementation", &self.implementation)
            .field("contact", &self.contact)
            .field("has_object_count", &self.object_count.is_some())
            .field("default_hit_limit", &self.default_hit_limit)
            .field("max_hit_limit", &self.max_hit_limit)
            .field("idle_timeout", &self.idle_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("max_line", &self.max_line)
            .field("has_query", &self.query.is_some())
            .field("has_class", &self.class.is_some())
            .field("has_schema", &self.schema.is_some())
            .field("has_soa", &self.soa.is_some())
            .field("has_xfer", &self.xfer.is_some())
            .field("has_register", &self.register.is_some())
            .field("has_referral", &self.referral.is_some())
            .field("has_auth", &self.auth.is_some())
            .finish()
    }
}
