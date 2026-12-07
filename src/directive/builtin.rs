//! Protocol-level built-in directives.
//!
//! These implement the directives defined directly by RFC 2167 — `-quit`,
//! `-rwhois`, `-holdconnect`, `-limit`, `-forward`, `-display`, `-status`,
//! `-directive`, `-class`, `-schema`, `-soa`, `-xfer`, `-register`,
//! `-security` and `-notify`.
//!
//! The provider-backed directives (`-class`, `-schema`, `-soa`, `-xfer`,
//! `-register`, `-security`) report [`Directive::is_enabled`] as `false` when
//! no corresponding handler is configured on [`ServerContext`], so they are
//! omitted from the banner capability mask and `-directive` output and yield
//! `400 Directive Not Available` if invoked.

use std::str::FromStr;

use futures::FutureExt;
use futures::future::BoxFuture;
use tracing::info;

use super::{CapabilityBit, Directive, DirectiveOutcome, Registry, cap};
use crate::context::ServerContext;
use crate::handler::RegisterAction;
use crate::session::{Session, SessionState};
use crate::wire::code::ResponseCode;
use crate::wire::response::{ResponseWriter, Tag};
use crate::{Error, PROTOCOL_VERSION, Result};

/// Register every built-in directive into `r`.
pub fn register_all(r: &mut Registry) {
    r.register(Quit);
    r.register(HoldConnect);
    r.register(Limit);
    r.register(Forward);
    r.register(Display);
    r.register(Status);
    r.register(Rwhois);
    r.register(DirectiveList);
    r.register(Class);
    r.register(Schema);
    r.register(Soa);
    r.register(Xfer);
    r.register(Register);
    r.register(Security);
    r.register(Notify);
}

// -----------------------------------------------------------------------------
// helpers
// -----------------------------------------------------------------------------

fn split_args(args: &str) -> Vec<&str> {
    args.split_whitespace().collect()
}

fn ok<'a>(o: DirectiveOutcome) -> BoxFuture<'a, Result<DirectiveOutcome>> {
    async move { Ok(o) }.boxed()
}

fn err<'a>(code: ResponseCode, msg: impl Into<String>) -> BoxFuture<'a, Result<DirectiveOutcome>> {
    let m = msg.into();
    async move { Err(Error::protocol(code, m)) }.boxed()
}

fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

// -----------------------------------------------------------------------------
// -quit
// -----------------------------------------------------------------------------

/// `-quit` — terminate the connection (RFC 2167 §3.3.8).
#[derive(Debug, Default)]
pub struct Quit;
impl Directive for Quit {
    fn name(&self) -> &'static str { "quit" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::QUIT) }
    fn description(&self) -> &'static str { "close the session" }
    fn run<'a>(
        &'a self,
        _ctx: &'a ServerContext,
        _s: &'a mut Session,
        _args: &'a str,
        _out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        ok(DirectiveOutcome::Quit)
    }
}

// -----------------------------------------------------------------------------
// -holdconnect
// -----------------------------------------------------------------------------

/// `-holdconnect on|off` (RFC 2167 §3.3.5).
#[derive(Debug, Default)]
pub struct HoldConnect;
impl Directive for HoldConnect {
    fn name(&self) -> &'static str { "holdconnect" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::HOLDCONNECT) }
    fn description(&self) -> &'static str { "hold the connection open across queries" }
    fn run<'a>(
        &'a self,
        _ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        _out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let parts = split_args(args);
        if parts.len() != 1 {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "holdconnect requires on|off",
            );
        }
        match parts[0].to_ascii_lowercase().as_str() {
            "on" => {
                s.hold_connect = true;
                ok(DirectiveOutcome::Ok)
            }
            "off" => {
                s.hold_connect = false;
                ok(DirectiveOutcome::Ok)
            }
            other => err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                format!("holdconnect: {other}"),
            ),
        }
    }
}

// -----------------------------------------------------------------------------
// -limit
// -----------------------------------------------------------------------------

/// `-limit N` — cap objects returned per query (RFC 2167 §3.3.6).
#[derive(Debug, Default)]
pub struct Limit;
impl Directive for Limit {
    fn name(&self) -> &'static str { "limit" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::LIMIT) }
    fn description(&self) -> &'static str { "cap the number of records returned per query" }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        _out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let parts = split_args(args);
        if parts.len() != 1 {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "limit requires a single numeric argument",
            );
        }
        let raw = parts[0];
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return err(ResponseCode::INVALID_LIMIT, raw);
        }
        let Ok(n) = raw.parse::<usize>() else {
            return err(ResponseCode::INVALID_LIMIT, raw);
        };
        if let Some(ceiling) = ctx.max_hit_limit {
            if n == 0 || n > ceiling {
                return err(
                    ResponseCode::INVALID_LIMIT,
                    format!("must be between 1 and {ceiling}"),
                );
            }
        }
        s.hit_limit = n;
        ok(DirectiveOutcome::Ok)
    }
}

// -----------------------------------------------------------------------------
// -forward
// -----------------------------------------------------------------------------

/// `-forward on|off` (RFC 2167 §3.3.4).
#[derive(Debug, Default)]
pub struct Forward;
impl Directive for Forward {
    fn name(&self) -> &'static str { "forward" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::FORWARD) }
    fn description(&self) -> &'static str { "follow referrals on behalf of the client" }
    fn run<'a>(
        &'a self,
        _ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        _out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let parts = split_args(args);
        if parts.len() != 1 {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "forward requires on|off",
            );
        }
        match parts[0].to_ascii_lowercase().as_str() {
            "on" => {
                s.forward = true;
                ok(DirectiveOutcome::Ok)
            }
            "off" => {
                s.forward = false;
                ok(DirectiveOutcome::Ok)
            }
            other => err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                format!("forward: {other}"),
            ),
        }
    }
}

// -----------------------------------------------------------------------------
// -display
// -----------------------------------------------------------------------------

/// `-display [NAME]` (RFC 2167 §3.3.3).
#[derive(Debug, Default)]
pub struct Display;
impl Directive for Display {
    fn name(&self) -> &'static str { "display" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::DISPLAY) }
    fn description(&self) -> &'static str { "select an output display format" }
    fn run<'a>(
        &'a self,
        _ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let parts = split_args(args);
        if parts.len() > 1 {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "display takes at most one format name",
            );
        }
        if parts.is_empty() {
            // List available display formats (RFC 2167 §3.3.3).
            out.tagged(Tag::Display, &format!("name:{}", s.display));
            out.tagged(
                Tag::Display,
                &format!("description:display in {} format", s.display),
            );
            out.end_block(Tag::Display);
            return ok(DirectiveOutcome::Ok);
        }
        let name = parts[0];
        // Only "dump" is a standard built-in display format.
        if name.eq_ignore_ascii_case("dump") {
            "dump".clone_into(&mut s.display);
            ok(DirectiveOutcome::Ok)
        } else {
            err(ResponseCode::INVALID_DISPLAY_FORMAT, name)
        }
    }
}

// -----------------------------------------------------------------------------
// -status
// -----------------------------------------------------------------------------

/// `-status` — emit the per-session status lines (RFC 2167 §3.3.13).
#[derive(Debug, Default)]
pub struct Status;
impl Directive for Status {
    fn name(&self) -> &'static str { "status" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::STATUS) }
    fn description(&self) -> &'static str { "report current session settings" }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        if !args.trim().is_empty() {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "status takes no arguments",
            );
        }
        let objects = ctx.object_count.as_ref().map_or(0, |f| f());
        out.tagged(Tag::Status, &format!("limit:{}", s.hit_limit));
        out.tagged(Tag::Status, &format!("holdconnect:{}", on_off(s.hold_connect)));
        out.tagged(Tag::Status, &format!("forward:{}", on_off(s.forward)));
        out.tagged(Tag::Status, &format!("objects:{objects}"));
        out.tagged(Tag::Status, &format!("display:{}", s.display));
        out.tagged(Tag::Status, &format!("contact:{}", ctx.contact));
        ok(DirectiveOutcome::Ok)
    }
}

// -----------------------------------------------------------------------------
// -rwhois
// -----------------------------------------------------------------------------

/// `-rwhois <version-number> [implementation]` — negotiate protocol version,
/// record the client implementation string, and re-emit the single-version
/// banner (RFC 2167 §3.2.1).
#[derive(Debug, Default)]
pub struct Rwhois;
impl Directive for Rwhois {
    fn name(&self) -> &'static str { "rwhois" }
    fn description(&self) -> &'static str { "negotiate version / record client identifier" }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let trimmed = args.trim();
        if trimmed.is_empty() {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "rwhois requires a version-number",
            );
        }
        let (ver, impl_str) = match trimmed.find(char::is_whitespace) {
            Some(i) => (&trimmed[..i], trimmed[i..].trim()),
            None => (trimmed, ""),
        };
        let expected = format!("V-{PROTOCOL_VERSION}");
        if !ver.eq_ignore_ascii_case(&expected) {
            return err(ResponseCode::NOT_COMPATIBLE_VERSION, ver);
        }
        if !impl_str.is_empty() {
            s.client_vendor_id = Some(impl_str.to_owned());
        }
        out.raw_line(&ctx.banner().to_line());
        ok(DirectiveOutcome::Ok)
    }
}

// -----------------------------------------------------------------------------
// -directive
// -----------------------------------------------------------------------------

/// `-directive [directive-name …]` — list enabled directives (RFC 2167 §3.3.2).
#[derive(Debug, Default)]
pub struct DirectiveList;
impl Directive for DirectiveList {
    fn name(&self) -> &'static str { "directive" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::DIRECTIVE) }
    fn description(&self) -> &'static str { "list directives supported by this server" }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        _s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let requested = split_args(args);
        if requested.is_empty() {
            let mut names: Vec<&str> = ctx
                .directives
                .iter()
                .filter(|(_, d)| d.is_enabled(ctx))
                .map(|(n, _)| n)
                .collect();
            names.sort_unstable();
            for n in names {
                if let Some(d) = ctx.directives.get(n) {
                    write_directive_record(out, d.as_ref());
                }
            }
            return ok(DirectiveOutcome::Ok);
        }

        // Validate all requested names before writing any records.
        let mut resolved = Vec::with_capacity(requested.len());
        for raw in requested {
            let key = raw.to_ascii_lowercase();
            match ctx.directives.get(&key) {
                Some(d) if d.is_enabled(ctx) => resolved.push(d),
                _ => return err(ResponseCode::DIRECTIVE_NOT_AVAILABLE, raw),
            }
        }
        for d in resolved {
            write_directive_record(out, d.as_ref());
        }
        ok(DirectiveOutcome::Ok)
    }
}

fn write_directive_record(out: &mut ResponseWriter, d: &dyn Directive) {
    out.tagged(Tag::Directive, &format!("directive:{}", d.name()));
    let desc = d.description();
    if !desc.is_empty() {
        out.tagged(Tag::Directive, &format!("description:{desc}"));
    }
    out.end_block(Tag::Directive);
}

// -----------------------------------------------------------------------------
// -class / -schema / -soa / -xfer / -security
// -----------------------------------------------------------------------------

fn parse_area_classes(args: &str) -> Option<(String, Vec<String>)> {
    let parts = split_args(args);
    let area = (*parts.first()?).to_owned();
    let classes = parts.iter().skip(1).map(|s| (*s).to_owned()).collect();
    Some((area, classes))
}

/// `-class <auth-area> [class …]` (RFC 2167 §3.3.1).
#[derive(Debug, Default)]
pub struct Class;
impl Directive for Class {
    fn name(&self) -> &'static str { "class" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::CLASS) }
    fn description(&self) -> &'static str { "list class metadata for an authority area" }
    fn is_enabled(&self, ctx: &ServerContext) -> bool { ctx.class.is_some() }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let Some(p) = ctx.class.as_ref() else {
            return err(ResponseCode::DIRECTIVE_NOT_AVAILABLE, "class");
        };
        let Some((area, classes)) = parse_area_classes(args) else {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "class requires an authority-area",
            );
        };
        let p = p.clone();
        async move {
            p.list(s, &area, &classes, out).await?;
            Ok(DirectiveOutcome::Ok)
        }
        .boxed()
    }
}

/// `-schema <auth-area> [class …]` (RFC 2167 §3.3.10).
#[derive(Debug, Default)]
pub struct Schema;
impl Directive for Schema {
    fn name(&self) -> &'static str { "schema" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::SCHEMA) }
    fn description(&self) -> &'static str { "fetch attribute schema for a class" }
    fn is_enabled(&self, ctx: &ServerContext) -> bool { ctx.schema.is_some() }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let Some(p) = ctx.schema.as_ref() else {
            return err(ResponseCode::DIRECTIVE_NOT_AVAILABLE, "schema");
        };
        let Some((area, classes)) = parse_area_classes(args) else {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "schema requires an authority-area",
            );
        };
        let p = p.clone();
        async move {
            p.list(s, &area, &classes, out).await?;
            Ok(DirectiveOutcome::Ok)
        }
        .boxed()
    }
}

/// `-soa [auth-area …]` (RFC 2167 §3.3.12).
#[derive(Debug, Default)]
pub struct Soa;
impl Directive for Soa {
    fn name(&self) -> &'static str { "soa" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::SOA) }
    fn description(&self) -> &'static str { "fetch start-of-authority records" }
    fn is_enabled(&self, ctx: &ServerContext) -> bool { ctx.soa.is_some() }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let Some(p) = ctx.soa.as_ref() else {
            return err(ResponseCode::DIRECTIVE_NOT_AVAILABLE, "soa");
        };
        let areas: Vec<String> = split_args(args).into_iter().map(str::to_owned).collect();
        let p = p.clone();
        async move {
            p.list(s, &areas, out).await?;
            Ok(DirectiveOutcome::Ok)
        }
        .boxed()
    }
}

/// `-xfer <auth-area> …` (RFC 2167 §3.3.14).
#[derive(Debug, Default)]
pub struct Xfer;
impl Directive for Xfer {
    fn name(&self) -> &'static str { "xfer" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::XFER) }
    fn description(&self) -> &'static str { "bulk transfer of records" }
    fn is_enabled(&self, ctx: &ServerContext) -> bool { ctx.xfer.is_some() }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let Some(p) = ctx.xfer.as_ref() else {
            return err(ResponseCode::DIRECTIVE_NOT_AVAILABLE, "xfer");
        };
        let trimmed = args.trim();
        if trimmed.is_empty() {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "xfer requires an authority-area",
            );
        }
        let p = p.clone();
        async move {
            p.xfer(s, trimmed, out).await?;
            Ok(DirectiveOutcome::Ok)
        }
        .boxed()
    }
}

/// `-security …` (RFC 2167 §3.3.11).
#[derive(Debug, Default)]
pub struct Security;
impl Directive for Security {
    fn name(&self) -> &'static str { "security" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::SECURITY) }
    fn description(&self) -> &'static str { "negotiate authentication / security" }
    fn is_enabled(&self, ctx: &ServerContext) -> bool { ctx.auth.is_some() }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let Some(h) = ctx.auth.as_ref() else {
            return err(ResponseCode::DIRECTIVE_NOT_AVAILABLE, "security");
        };
        let h = h.clone();
        async move {
            h.authenticate(ctx, s, args, out).await?;
            Ok(DirectiveOutcome::Ok)
        }
        .boxed()
    }
}

// -----------------------------------------------------------------------------
// -register on|off
// -----------------------------------------------------------------------------

/// `-register on|off [args]` (RFC 2167 §3.3.9).
///
/// `-register on <add|mod|del> <email> [more]` starts a per-session
/// [`crate::handler::RegistrationSpool`] and switches the session into
/// [`SessionState::Spool`]; subsequent non-directive lines are passed to
/// [`crate::handler::RegistrationSpool::accept_line`] until `-register off`
/// finishes the spool and returns the session to [`SessionState::Query`].
#[derive(Debug, Default)]
pub struct Register;
impl Directive for Register {
    fn name(&self) -> &'static str { "register" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::REGISTER) }
    fn description(&self) -> &'static str { "submit object registration / modification" }
    fn is_enabled(&self, ctx: &ServerContext) -> bool { ctx.register.is_some() }
    fn run<'a>(
        &'a self,
        ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let Some(h) = ctx.register.as_ref() else {
            return err(ResponseCode::DIRECTIVE_NOT_AVAILABLE, "register");
        };
        let parts = split_args(args);
        let mode = parts.first().map(|m| m.to_ascii_lowercase());
        let h = h.clone();
        match mode.as_deref() {
            Some("on") => {
                if s.state == SessionState::Spool {
                    return err(
                        ResponseCode::DIRECTIVE_NOT_AVAILABLE,
                        "registration already in progress",
                    );
                }
                let Some(action_raw) = parts.get(1).copied() else {
                    return err(
                        ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                        "register on requires <add|mod|del> <email>",
                    );
                };
                let Ok(action) = RegisterAction::from_str(action_raw) else {
                    return err(
                        ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                        format!("invalid register action: {action_raw}"),
                    );
                };
                let Some(email) = parts.get(2).copied().map(str::to_owned) else {
                    return err(
                        ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                        "register on requires <add|mod|del> <email>",
                    );
                };
                if !is_plausible_email(&email) {
                    return err(
                        ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                        format!("invalid maintainer email: {email}"),
                    );
                }
                let extra = if parts.len() > 3 {
                    parts[3..].join(" ")
                } else {
                    String::new()
                };
                async move {
                    let spool = h.begin(s, action, &email, &extra).await?;
                    s.begin_registration(action, email, spool);
                    Ok(DirectiveOutcome::Ok)
                }
                .boxed()
            }
            Some("off") => {
                if parts.len() != 1 {
                    return err(
                        ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                        "register off takes no extra arguments",
                    );
                }
                if s.state != SessionState::Spool {
                    return err(
                        ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                        "register off without an active registration",
                    );
                }
                let Some(spool) = s.take_registration() else {
                    return err(
                        ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                        "register off without an active registration",
                    );
                };
                async move {
                    spool.finish(out).await?;
                    Ok(DirectiveOutcome::Ok)
                }
                .boxed()
            }
            _ => err(ResponseCode::INVALID_DIRECTIVE_SYNTAX, "register on|off"),
        }
    }
}

fn is_plausible_email(s: &str) -> bool {
    let Some((local, host)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty() && !host.is_empty() && !host.contains('@')
}

// -----------------------------------------------------------------------------
// -notify (RFC 2167 §3.3.7)
// -----------------------------------------------------------------------------

/// `-notify <badref|recurref|update|inssec|delsec> <payload>` (RFC 2167 §3.3.7).
///
/// The default implementation validates the subcommand and logs the
/// notification via `tracing` (matching `ref/rwhoisd/server/notify.c`);
/// consumers may override it via [`crate::ServerBuilder::register_directive`].
#[derive(Debug, Default)]
pub struct Notify;
impl Directive for Notify {
    fn name(&self) -> &'static str { "notify" }
    fn capability(&self) -> CapabilityBit { CapabilityBit(cap::NOTIFY) }
    fn description(&self) -> &'static str { "report a bad referral or data update notification" }
    fn run<'a>(
        &'a self,
        _ctx: &'a ServerContext,
        s: &'a mut Session,
        args: &'a str,
        _out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, Result<DirectiveOutcome>> {
        let trimmed = args.trim();
        let Some((sub, rest)) = trimmed
            .find(char::is_whitespace)
            .map(|i| (&trimmed[..i], trimmed[i..].trim()))
        else {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "notify requires <subcommand> <payload>",
            );
        };
        if rest.is_empty() {
            return err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                "notify requires a payload",
            );
        }
        match sub.to_ascii_lowercase().as_str() {
            "badref" | "recurref" | "update" | "inssec" | "delsec" => {
                info!(peer = %s.peer, kind = sub, payload = rest, "rwhois notify");
                ok(DirectiveOutcome::Ok)
            }
            other => err(
                ResponseCode::INVALID_DIRECTIVE_SYNTAX,
                format!("unknown notify type: {other}"),
            ),
        }
    }
}
