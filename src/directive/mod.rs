//! Directive trait, registry and dispatch.
//!
//! See [`builtin`] for the protocol-level built-ins that ship with the
//! crate. Consumers can register custom directives — including `-X-*`
//! extensions — via [`Registry::register`] or
//! [`crate::ServerBuilder::register_directive`].

pub mod builtin;

use std::collections::HashMap;
use std::sync::Arc;

use futures::future::BoxFuture;

use crate::Result;
use crate::context::ServerContext;
use crate::session::Session;
use crate::wire::response::ResponseWriter;

/// Outcome of running a directive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectiveOutcome {
    /// Success — session writes `%ok` after flushing.
    Ok,
    /// Success but the directive is responsible for terminating the session
    /// after flushing (used by `-quit`).
    Quit,
    /// The directive printed its own terminator and the session must NOT
    /// append `%ok` / `%error`.
    Handled,
}

/// Capability bitmask constants from RFC 2167 Appendix D.
///
/// Mirrors `CAP_*` in `ref/rwhoisd/common/directive_conf.h`.
pub mod cap {
    /// `-class` directive (RFC 2167 §3.3.1).
    pub const CLASS: u32 = 0x0000_0001;
    /// `-directive` directive (RFC 2167 §3.3.2).
    pub const DIRECTIVE: u32 = 0x0000_0002;
    /// `-display` directive (RFC 2167 §3.3.3).
    pub const DISPLAY: u32 = 0x0000_0004;
    /// `-forward` directive (RFC 2167 §3.3.4).
    pub const FORWARD: u32 = 0x0000_0008;
    /// `-holdconnect` directive (RFC 2167 §3.3.5).
    pub const HOLDCONNECT: u32 = 0x0000_0010;
    /// `-limit` directive (RFC 2167 §3.3.6).
    pub const LIMIT: u32 = 0x0000_0020;
    /// `-notify` directive (RFC 2167 §3.3.7).
    pub const NOTIFY: u32 = 0x0000_0040;
    /// `-quit` directive (RFC 2167 §3.3.8).
    pub const QUIT: u32 = 0x0000_0080;
    /// `-register` directive (RFC 2167 §3.3.9).
    pub const REGISTER: u32 = 0x0000_0100;
    /// `-schema` directive (RFC 2167 §3.3.10).
    pub const SCHEMA: u32 = 0x0000_0200;
    /// `-security` directive (RFC 2167 §3.3.11).
    pub const SECURITY: u32 = 0x0000_0400;
    /// `-soa` directive (RFC 2167 §3.3.12).
    pub const SOA: u32 = 0x0000_0800;
    /// `-status` directive (RFC 2167 §3.3.13).
    pub const STATUS: u32 = 0x0000_1000;
    /// `-xfer` directive (RFC 2167 §3.3.14).
    pub const XFER: u32 = 0x0000_2000;
    /// Extended `-X-*` directive support (RFC 2167 §3.3.15).
    pub const X: u32 = 0x0000_4000;
}

/// Capability bit contributed by a directive to the `%rwhois` banner.
///
/// See [`cap`] for the RFC 2167 Appendix D bit assignments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityBit(pub u32);

/// Trait implemented by directive handlers.
///
/// The registry stores directives behind `Arc<dyn Directive>`, so this
/// trait must be object-safe; the future is therefore returned as
/// [`BoxFuture`].
pub trait Directive: Send + Sync + 'static {
    /// Lowercased directive name (without the leading `-`).
    fn name(&self) -> &'static str;

    /// Capability bit contributed to the banner.
    fn capability(&self) -> CapabilityBit {
        CapabilityBit(0)
    }

    /// Human-readable description (for `-directive`).
    fn description(&self) -> &'static str {
        ""
    }

    /// Whether this directive is enabled given the current server configuration.
    ///
    /// Provider-backed built-in directives (`-class`, `-schema`, `-soa`,
    /// `-xfer`, `-register`, `-security`) override this to return `false` when
    /// their corresponding provider has not been configured. Disabled
    /// directives are omitted from the banner capability mask and from
    /// `-directive` listings, and return `400 Directive Not Available` when
    /// invoked.
    fn is_enabled(&self, _ctx: &ServerContext) -> bool {
        true
    }

    /// Execute. The session is mutable so directives can flip flags
    /// (`hold_connect`, `display`, `limit`, …); the context exposes
    /// optional provider trait objects and other server-wide state.
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        session: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>>;
}

/// Lookup table for directive name → handler.
#[derive(Clone, Default)]
pub struct Registry {
    by_name: HashMap<String, Arc<dyn Directive>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<&String> = self.by_name.keys().collect();
        names.sort();
        f.debug_struct("Registry")
            .field("directives", &names)
            .finish()
    }
}

impl Registry {
    /// Empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registry pre-populated with the protocol-level built-ins.
    #[must_use]
    pub fn with_builtins() -> Self {
        let mut r = Self::new();
        builtin::register_all(&mut r);
        r
    }

    /// Register or replace a directive.
    pub fn register<D: Directive>(&mut self, directive: D) -> &mut Self {
        self.by_name
            .insert(directive.name().to_ascii_lowercase(), Arc::new(directive));
        self
    }

    /// Register a pre-boxed directive (useful for trait objects).
    pub fn register_arc(&mut self, directive: Arc<dyn Directive>) -> &mut Self {
        self.by_name
            .insert(directive.name().to_ascii_lowercase(), directive);
        self
    }

    /// Look up by lowercased name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Arc<dyn Directive>> {
        self.by_name.get(name).cloned()
    }

    /// Iterator over `(name, handler)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Arc<dyn Directive>)> {
        self.by_name.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// Number of registered directives.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// True iff no directives are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// OR'd capability bitmask of all registered directives, ignoring
    /// [`Directive::is_enabled`]. Prefer [`Self::capability_mask_for`] when a
    /// [`ServerContext`] is available.
    #[must_use]
    pub fn capability_mask(&self) -> u32 {
        self.by_name.iter().fold(0u32, |acc, (name, d)| {
            let x_bit = if name.starts_with("x-") { cap::X } else { 0 };
            acc | d.capability().0 | x_bit
        })
    }

    /// OR'd capability bitmask of all directives currently enabled in `ctx` —
    /// used to render the banner's hex `00xxxx:00` field.
    #[must_use]
    pub fn capability_mask_for(&self, ctx: &ServerContext) -> u32 {
        self.by_name
            .iter()
            .filter(|(_, d)| d.is_enabled(ctx))
            .fold(0u32, |acc, (name, d)| {
                let x_bit = if name.starts_with("x-") { cap::X } else { 0 };
                acc | d.capability().0 | x_bit
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Server;

    #[test]
    fn builtins_registered() {
        let r = Registry::with_builtins();
        for n in [
            "rwhois",
            "quit",
            "holdconnect",
            "limit",
            "forward",
            "display",
            "status",
            "directive",
            "class",
            "schema",
            "soa",
            "xfer",
            "register",
            "security",
            "notify",
        ] {
            assert!(r.get(n).is_some(), "missing builtin: {n}");
        }
    }

    #[test]
    fn capability_mask_matches_rfc_appendix_d() {
        let r = Registry::with_builtins();
        // All 14 standard optional directives (bits 0..=13; -rwhois has no bit,
        // -X-* is only set when an extension directive is registered).
        assert_eq!(r.capability_mask(), 0x0000_3fff);

        // With no optional providers registered, only the always-enabled
        // built-ins are advertised in the banner capability mask.
        let ctx = Server::builder().into_context();
        let expected_minimal = cap::DIRECTIVE
            | cap::DISPLAY
            | cap::FORWARD
            | cap::HOLDCONNECT
            | cap::LIMIT
            | cap::NOTIFY
            | cap::QUIT
            | cap::STATUS;
        assert_eq!(ctx.capability_mask(), expected_minimal);
    }
}
