//! Per-connection session state.

use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::handler::{RegisterAction, RegistrationSpool};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Session phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionState {
    /// Normal request/response loop — non-directive lines are queries.
    Query,
    /// Inside `-register on … -register off` — non-directive lines are
    /// appended to the registration spool.
    Spool,
}

/// Mutable per-connection state.
///
/// Mirrors the C reference's `rwhois_state_struct` plus the per-process
/// settings that, in the fork-per-connection model, are effectively per
/// connection (`hit_limit`, `hold_connect`, `forward`, `display`).
#[non_exhaustive]
pub struct Session {
    /// Unique identifier for this connection session.
    pub id: u64,
    /// Remote peer address.
    pub peer: SocketAddr,
    /// Current phase.
    pub state: SessionState,
    /// Hold the connection open after a query? Default `false`.
    pub hold_connect: bool,
    /// Maximum number of objects to return per query (`0` = server default / unlimited).
    pub hit_limit: usize,
    /// Whether the server should follow referrals on behalf of the client.
    pub forward: bool,
    /// Display format name (`"dump"` is the only built-in).
    pub display: String,
    /// Whether `-security` has placed the session in secure mode.
    pub secure_mode: bool,
    /// Client implementation string from `-rwhois`.
    pub client_vendor_id: Option<String>,
    /// Idle timeout applied between client lines.
    pub idle_timeout: Duration,
    /// Email associated with an in-flight `-register`.
    pub register_email: Option<String>,
    /// Action of an in-flight `-register` (`add`/`mod`/`del`).
    pub register_action: Option<RegisterAction>,
    active_spool: Option<Box<dyn RegistrationSpool>>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("peer", &self.peer)
            .field("state", &self.state)
            .field("hold_connect", &self.hold_connect)
            .field("hit_limit", &self.hit_limit)
            .field("forward", &self.forward)
            .field("display", &self.display)
            .field("secure_mode", &self.secure_mode)
            .field("client_vendor_id", &self.client_vendor_id)
            .field("idle_timeout", &self.idle_timeout)
            .field("register_email", &self.register_email)
            .field("register_action", &self.register_action)
            .field("has_active_spool", &self.active_spool.is_some())
            .finish()
    }
}

impl Session {
    /// Build a session with reference-server defaults and a fresh unique ID.
    #[must_use]
    pub fn new(peer: SocketAddr) -> Self {
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            peer,
            state: SessionState::Query,
            hold_connect: false,
            hit_limit: 0,
            forward: false,
            display: "dump".to_owned(),
            secure_mode: false,
            client_vendor_id: None,
            idle_timeout: Duration::from_secs(120),
            register_email: None,
            register_action: None,
            active_spool: None,
        }
    }

    /// True iff the session is currently spooling registration lines.
    #[must_use]
    pub fn is_spooling(&self) -> bool {
        matches!(self.state, SessionState::Spool)
    }

    /// Transition the session into [`SessionState::Spool`] with the given
    /// active registration spool.
    pub fn begin_registration(
        &mut self,
        action: RegisterAction,
        email: String,
        spool: Box<dyn RegistrationSpool>,
    ) {
        self.state = SessionState::Spool;
        self.register_action = Some(action);
        self.register_email = Some(email);
        self.active_spool = Some(spool);
    }

    /// Mutable access to the active registration spool, if any.
    pub fn spool_mut(&mut self) -> Option<&mut dyn RegistrationSpool> {
        self.active_spool.as_deref_mut()
    }

    /// Complete/clear spool mode and return the active registration spool.
    pub fn take_registration(&mut self) -> Option<Box<dyn RegistrationSpool>> {
        self.state = SessionState::Query;
        self.register_action = None;
        self.register_email = None;
        self.active_spool.take()
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Session>();
};
