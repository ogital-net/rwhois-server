//! Registration spool: implements the `-register on … -register off` flow
//! (RFC 2167 §3.3.9).
//!
//! Demonstrates the per-session [`RegisterHandler`] / [`RegistrationSpool`]
//! lifecycle:
//!
//! 1. `RegisterHandler::begin(session, action, email, args)` creates a fresh
//!    per-connection [`RegistrationSpool`] when `-register on …` arrives;
//! 2. `RegistrationSpool::accept_line(line)` receives each spooled line
//!    exclusively for that connection (no cross-client interleaving);
//! 3. `RegistrationSpool::finish(out)` commits the registration when
//!    `-register off` arrives — or `Drop` cleans up if the peer disconnects
//!    early.
//!
//! Run:
//! ```bash
//! cargo run --example registration_spool
//! ```
//!
//! Then:
//! ```text
//! -holdconnect on
//! -register on add user@example.com
//! Person:Jane Doe
//! Email:jane@example.com
//! -register off
//! ```

use std::env;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use futures::FutureExt;
use futures::future::BoxFuture;
use rwhois::Server;
use rwhois::handler::{QueryHandler, RegisterAction, RegisterHandler, RegistrationSpool};
use rwhois::query::Query;
use rwhois::session::Session;
use rwhois::wire::response::{ResponseWriter, Tag};

#[derive(Default)]
struct SpoolFactory {
    next_id: Arc<AtomicU64>,
}

struct InFlightSpool {
    session_id: u64,
    action: RegisterAction,
    email: String,
    lines: Vec<String>,
    next_id: Arc<AtomicU64>,
}

struct Stub;
impl QueryHandler for Stub {
    fn handle<'a>(
        &'a self,
        _session: &'a Session,
        _q: &'a Query,
        _out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, rwhois::Result<()>> {
        async move { Ok(()) }.boxed()
    }
}

impl RegisterHandler for SpoolFactory {
    fn begin<'a>(
        &'a self,
        session: &'a Session,
        action: RegisterAction,
        email: &'a str,
        _args: &'a str,
    ) -> BoxFuture<'a, rwhois::Result<Box<dyn RegistrationSpool>>> {
        let next_id = Arc::clone(&self.next_id);
        let session_id = session.id;
        let email = email.to_owned();
        async move {
            tracing::info!(session_id, %action, %email, "registration started");
            let spool: Box<dyn RegistrationSpool> = Box::new(InFlightSpool {
                session_id,
                action,
                email,
                lines: Vec::new(),
                next_id,
            });
            Ok(spool)
        }
        .boxed()
    }
}

impl RegistrationSpool for InFlightSpool {
    fn accept_line<'a>(&'a mut self, line: &'a str) -> BoxFuture<'a, rwhois::Result<()>> {
        self.lines.push(line.to_owned());
        async move { Ok(()) }.boxed()
    }

    fn finish(self: Box<Self>, out: &mut ResponseWriter) -> BoxFuture<'_, rwhois::Result<()>> {
        async move {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::info!(
                session_id = self.session_id,
                id,
                action = %self.action,
                email = %self.email,
                lines = self.lines.len(),
                "registration committed"
            );
            out.tagged(Tag::Register, &format!("ID:{id}.register.example.com"));
            out.tagged(Tag::Register, &format!("Action:{}", self.action));
            out.tagged(Tag::Register, &format!("Lines-Received:{}", self.lines.len()));
            Ok(())
        }
        .boxed()
    }
}

#[tokio::main]
async fn main() -> rwhois::Result<()> {
    tracing_subscriber::fmt::try_init().ok();
    let addr = env::args().nth(1).unwrap_or_else(|| "127.0.0.1:4324".into());

    Server::builder()
        .hostname("register.example.com")
        .query_handler(Stub)
        .register_handler(SpoolFactory::default())
        .bind(addr)
        .await?
        .serve()
        .await
}
