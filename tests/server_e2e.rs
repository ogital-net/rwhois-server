//! End-to-end TCP integration tests against a real `Server` instance.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use rwhois::directive::cap;
use rwhois::handler::{
    QueryHandler, ReferralProvider, RegisterAction, RegisterHandler, RegistrationSpool,
};
use rwhois::query::Query;
use rwhois::session::Session;
use rwhois::wire::Banner;
use rwhois::wire::response::{ResponseLine, ResponseWriter, Tag};
use rwhois::{ResponseCode, Server};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

struct WidgetHandler;
impl QueryHandler for WidgetHandler {
    fn handle<'a>(
        &'a self,
        _session: &'a Session,
        _q: &'a Query,
        out: &'a mut ResponseWriter,
    ) -> BoxFuture<'a, rwhois::Result<()>> {
        async move {
            out.record_attr("widget", "name", "thing");
            out.record_attr("widget", "id", "42");
            out.blank_line();
            Ok(())
        }
        .boxed()
    }
}

async fn read_until_terminator(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Vec<String> {
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.expect("read");
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
        let done = trimmed.starts_with("%ok") || trimmed.starts_with("%error");
        out.push(trimmed);
        if done {
            break;
        }
    }
    out
}

#[tokio::test]
async fn end_to_end_banner_status_query_quit() {
    let _ = tracing_subscriber::fmt::try_init();
    let server = Server::builder()
        .hostname("test.invalid")
        .contact("admin@test.invalid")
        .object_count(|| 99)
        .idle_timeout(Duration::from_secs(5))
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.expect("connect");
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);

    // Banner is the first line and carries RFC 2167 Appendix D capability bits.
    let mut banner_raw = String::new();
    reader.read_line(&mut banner_raw).await.unwrap();
    let banner = Banner::parse(banner_raw.trim_end_matches(['\r', '\n'])).expect("valid banner");
    assert_eq!(banner.hostname, "test.invalid");
    let cap_id = banner.versions[0].capability.unwrap().response_id;
    let expected_cap = cap::DIRECTIVE
        | cap::DISPLAY
        | cap::FORWARD
        | cap::HOLDCONNECT
        | cap::LIMIT
        | cap::NOTIFY
        | cap::QUIT
        | cap::STATUS;
    assert_eq!(cap_id, expected_cap, "unexpected capability mask: {cap_id:#06x}");

    // -holdconnect on so we can pipeline.
    wr.write_all(b"-holdconnect on\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert_eq!(lines.last().unwrap(), "%ok");

    // -status produces RFC 2167 §3.3.13 fields without a trailing empty %status.
    wr.write_all(b"-status\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(
        lines.iter().any(|l| l == "%status holdconnect:on"),
        "{lines:?}"
    );
    assert!(lines.iter().any(|l| l == "%status objects:99"), "{lines:?}");
    assert!(
        lines.iter().any(|l| l == "%status contact:admin@test.invalid"),
        "{lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l == "%status"),
        "RFC 2167 §3.3.13 has no empty %status terminator: {lines:?}"
    );
    assert_eq!(lines.last().unwrap(), "%ok");

    // A query produces our two record lines + blank separator + %ok.
    wr.write_all(b"some-query\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    let parsed: Vec<_> = lines.iter().map(|l| ResponseLine::parse(l)).collect();
    let records: Vec<_> = parsed
        .iter()
        .filter_map(|l| match l {
            ResponseLine::Record(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(records.len(), 2, "lines: {lines:?}");
    assert_eq!(records[0].class, "widget");
    assert_eq!(records[0].attribute, "name");
    assert_eq!(records[0].value, "thing");
    assert_eq!(lines.last().unwrap(), "%ok");

    // -quit closes the connection after %ok.
    wr.write_all(b"-quit\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert_eq!(lines.last().unwrap(), "%ok");
    let mut tail = String::new();
    let n = reader.read_line(&mut tail).await.unwrap();
    assert_eq!(n, 0, "expected EOF after -quit, got {tail:?}");
}

#[tokio::test]
async fn end_to_end_unknown_directive_yields_error() {
    let server = Server::builder()
        .hostname("t.invalid")
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    wr.write_all(b"-no-such-thing\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    let last = lines.last().unwrap();
    assert!(last.starts_with("%error 400 "), "got: {last:?}");
}

#[tokio::test]
async fn end_to_end_directive_listing_per_record_and_filtered() {
    let server = Server::builder()
        .hostname("t.invalid")
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    wr.write_all(b"-holdconnect on\r\n").await.unwrap();
    let _ = read_until_terminator(&mut reader).await;

    // Unfiltered -directive: only enabled directives, each terminated by `%directive`.
    wr.write_all(b"-directive\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    let mut dir_count = 0;
    let mut end_count = 0;
    for l in &lines {
        match ResponseLine::parse(l) {
            ResponseLine::Tagged {
                tag: Tag::Directive,
                body,
            } if body.starts_with("directive:") => {
                // Provider-backed directives like `class` must not be listed when unconfigured.
                assert_ne!(body, "directive:class", "unconfigured directive listed");
                dir_count += 1;
            }
            ResponseLine::TaggedEnd(Tag::Directive) => end_count += 1,
            _ => {}
        }
    }
    assert_eq!(dir_count, 9, "expected 9 enabled built-ins; got {lines:?}");
    assert_eq!(
        dir_count, end_count,
        "every directive record must end with empty %directive: {lines:?}"
    );
    assert_eq!(lines.last().unwrap(), "%ok");

    // Filtered `-directive quit` returns just quit.
    wr.write_all(b"-directive quit\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert_eq!(lines[0], "%directive directive:quit");
    assert_eq!(lines[lines.len() - 2], "%directive");
    assert_eq!(lines.last().unwrap(), "%ok");

    // Disabled directive returns 400.
    wr.write_all(b"-directive class\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 400 "), "{lines:?}");
}

#[tokio::test]
async fn end_to_end_builtin_directive_validation() {
    let server = Server::builder()
        .hostname("t.invalid")
        .max_hit_limit(Some(50))
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    // -rwhois requires version-number; incompatible version -> 300.
    wr.write_all(b"-rwhois\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 338 "), "{lines:?}");

    wr.write_all(b"-rwhois V-1.0 OldClient\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 300 "), "{lines:?}");

    wr.write_all(b"-rwhois V-1.5 MyClient 1.0\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines[0].starts_with("%rwhois V-1.5:"));
    assert_eq!(lines.last().unwrap(), "%ok");

    // -holdconnect / -forward require explicit on|off.
    wr.write_all(b"-holdconnect\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 338 "), "{lines:?}");

    wr.write_all(b"-forward\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 338 "), "{lines:?}");

    // -display unknown -> 436 Invalid Display Format.
    wr.write_all(b"-display xml\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 436 "), "{lines:?}");

    // -limit ceiling -> 331 Invalid Limit; missing arg -> 338.
    wr.write_all(b"-limit\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 338 "), "{lines:?}");

    wr.write_all(b"-limit 51\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 331 "), "{lines:?}");

    wr.write_all(b"-limit 25\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert_eq!(lines.last().unwrap(), "%ok");

    // -notify validates subcommand & payload.
    wr.write_all(b"-notify\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 338 "), "{lines:?}");

    wr.write_all(b"-notify bogus payload\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 338 "), "{lines:?}");

    wr.write_all(b"-notify update master.example.com:4321:example.com\r\n")
        .await
        .unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert_eq!(lines.last().unwrap(), "%ok");
}

#[tokio::test]
async fn end_to_end_query_referral_and_forward_interaction() {
    struct NoLocalMatches;
    impl QueryHandler for NoLocalMatches {
        fn handle<'a>(
            &'a self,
            _session: &'a Session,
            _q: &'a Query,
            _out: &'a mut ResponseWriter,
        ) -> BoxFuture<'a, rwhois::Result<()>> {
            async move {
                Err(rwhois::Error::protocol(
                    ResponseCode::NO_OBJECTS_FOUND,
                    "nope",
                ))
            }
            .boxed()
        }
    }

    struct TestReferral;
    impl ReferralProvider for TestReferral {
        fn referrals<'a>(
            &'a self,
            _session: &'a Session,
            q: &'a Query,
            out: &'a mut ResponseWriter,
        ) -> BoxFuture<'a, rwhois::Result<()>> {
            async move {
                if q.raw.contains("refer-me") {
                    out.referral("upstream.example.com", 4321, "example.com");
                }
                Ok(())
            }
            .boxed()
        }
    }

    let server = Server::builder()
        .hostname("t.invalid")
        .query_handler(NoLocalMatches)
        .referral_provider(TestReferral)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    wr.write_all(b"-holdconnect on\r\n").await.unwrap();
    let _ = read_until_terminator(&mut reader).await;

    // Local handler returned 230, but ReferralProvider emits a referral -> %ok.
    wr.write_all(b"refer-me\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines[0].starts_with("%referral rwhois://upstream.example.com:4321/"));
    assert_eq!(lines.last().unwrap(), "%ok");

    // Neither local handler nor referral provider produces output -> %error 230.
    wr.write_all(b"missing\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 230 "), "{lines:?}");

    // With `-forward on`, referrals must NOT be returned (RFC 2167 §3.3.4).
    wr.write_all(b"-forward on\r\n").await.unwrap();
    let _ = read_until_terminator(&mut reader).await;

    wr.write_all(b"refer-me\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(
        !lines.iter().any(|l| l.starts_with("%referral")),
        "referral leaked while -forward on: {lines:?}"
    );
    assert!(lines.last().unwrap().starts_with("%error 230 "), "{lines:?}");
}

#[tokio::test]
async fn end_to_end_fatal_5xx_error_disconnects_even_with_holdconnect() {
    let server = Server::builder()
        .hostname("t.invalid")
        // No query handler and no referral provider -> query returns 501.
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    wr.write_all(b"-holdconnect on\r\n").await.unwrap();
    let _ = read_until_terminator(&mut reader).await;

    wr.write_all(b"foo\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert!(lines.last().unwrap().starts_with("%error 501 "), "{lines:?}");

    // 5XX is fatal per RFC 2167 Appendix C -> server must disconnect.
    let mut tail = String::new();
    let n = reader.read_line(&mut tail).await.unwrap();
    assert_eq!(n, 0, "expected disconnect after 501, got {tail:?}");
}

#[tokio::test]
async fn end_to_end_hold_off_closes_after_query() {
    let server = Server::builder()
        .hostname("t.invalid")
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    wr.write_all(b"some-query\r\n").await.unwrap();
    let lines = read_until_terminator(&mut reader).await;
    assert_eq!(lines.last().unwrap(), "%ok");

    let mut tail = String::new();
    let n = reader.read_line(&mut tail).await.unwrap();
    assert_eq!(n, 0, "expected EOF after first query (hold-connect off)");
}

#[tokio::test]
async fn end_to_end_idle_timeout_closes_with_503() {
    let server = Server::builder()
        .hostname("t.invalid")
        .idle_timeout(Duration::from_millis(75))
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, _wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    let mut got = Vec::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("idle timeout never fired")
            .unwrap();
        if n == 0 {
            break;
        }
        got.push(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    assert!(got.iter().any(|l| l.starts_with("%error 503 ")), "{got:?}");
}

struct RegisterLog {
    committed: Mutex<Vec<(String, Vec<String>)>>,
    aborted: AtomicUsize,
}

struct TestRegisterHandler(Arc<RegisterLog>);

struct TestSpool {
    email: String,
    lines: Vec<String>,
    finished: bool,
    log: Arc<RegisterLog>,
}

impl Drop for TestSpool {
    fn drop(&mut self) {
        if !self.finished {
            self.log.aborted.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl RegistrationSpool for TestSpool {
    fn accept_line<'a>(&'a mut self, line: &'a str) -> BoxFuture<'a, rwhois::Result<()>> {
        self.lines.push(line.to_owned());
        async move { Ok(()) }.boxed()
    }

    fn finish(
        mut self: Box<Self>,
        out: &mut ResponseWriter,
    ) -> BoxFuture<'_, rwhois::Result<()>> {
        async move {
            self.finished = true;
            let count = self.lines.len();
            self.log
                .committed
                .lock()
                .unwrap()
                .push((self.email.clone(), self.lines.clone()));
            out.tagged(Tag::Register, &format!("ID:42.{count}"));
            Ok(())
        }
        .boxed()
    }
}

impl RegisterHandler for TestRegisterHandler {
    fn begin<'a>(
        &'a self,
        _session: &'a Session,
        _action: RegisterAction,
        email: &'a str,
        _args: &'a str,
    ) -> BoxFuture<'a, rwhois::Result<Box<dyn RegistrationSpool>>> {
        let log = Arc::clone(&self.0);
        let email = email.to_owned();
        async move {
            let spool: Box<dyn RegistrationSpool> = Box::new(TestSpool {
                email,
                lines: Vec::new(),
                finished: false,
                log,
            });
            Ok(spool)
        }
        .boxed()
    }
}

#[tokio::test]
async fn end_to_end_concurrent_register_spools_do_not_interleave() {
    let log = Arc::new(RegisterLog {
        committed: Mutex::new(Vec::new()),
        aborted: AtomicUsize::new(0),
    });
    let server = Server::builder()
        .hostname("t.invalid")
        .query_handler(WidgetHandler)
        .register_handler(TestRegisterHandler(Arc::clone(&log)))
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    // Open two concurrent connections and interleave their registration lines.
    let (rd1, mut wr1) = TcpStream::connect(addr).await.unwrap().into_split();
    let (rd2, mut wr2) = TcpStream::connect(addr).await.unwrap().into_split();
    let mut r1 = BufReader::new(rd1);
    let mut r2 = BufReader::new(rd2);
    let mut b = String::new();
    r1.read_line(&mut b).await.unwrap();
    r2.read_line(&mut b).await.unwrap();

    // Stray `-register off` outside spool fails with 338.
    wr1.write_all(b"-register off\r\n").await.unwrap();
    let lines = read_until_terminator(&mut r1).await;
    assert!(lines.last().unwrap().starts_with("%error 338 "), "{lines:?}");

    wr1.write_all(b"-register on add alice@example.com\r\n")
        .await
        .unwrap();
    assert_eq!(read_until_terminator(&mut r1).await.last().unwrap(), "%ok");

    wr2.write_all(b"-register on mod bob@example.com\r\n")
        .await
        .unwrap();
    assert_eq!(read_until_terminator(&mut r2).await.last().unwrap(), "%ok");

    // Nested `-register on` fails cleanly.
    wr1.write_all(b"-register on add dup@example.com\r\n")
        .await
        .unwrap();
    let lines = read_until_terminator(&mut r1).await;
    assert!(lines.last().unwrap().starts_with("%error 400 "), "{lines:?}");

    // Interleave spool lines between client 1 and client 2.
    wr1.write_all(b"Name:Alice1\r\n").await.unwrap();
    wr2.write_all(b"Name:Bob1\r\n").await.unwrap();
    wr1.write_all(b"Name:Alice2\r\n").await.unwrap();

    // Client 1 finishes normally.
    wr1.write_all(b"-register off\r\n").await.unwrap();
    let lines = read_until_terminator(&mut r1).await;
    assert!(lines.iter().any(|l| l == "%register ID:42.2"), "{lines:?}");
    assert_eq!(lines.last().unwrap(), "%ok");

    // Client 2 disconnects without `-register off` -> spool Drop runs.
    drop(wr2);
    drop(r2);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let committed = log.committed.lock().unwrap();
    assert_eq!(committed.len(), 1);
    assert_eq!(committed[0].0, "alice@example.com");
    assert_eq!(committed[0].1, vec!["Name:Alice1", "Name:Alice2"]);
    assert_eq!(log.aborted.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn end_to_end_oversized_line_returns_error_and_closes() {
    let server = Server::builder()
        .hostname("t.invalid")
        .max_line(64)
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    let big = vec![b'x'; 200];
    wr.write_all(&big).await.unwrap();
    wr.write_all(b"\r\n").await.unwrap();

    let mut got = Vec::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
            .await
            .expect("never closed")
            .unwrap();
        if n == 0 {
            break;
        }
        got.push(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    assert!(got.iter().any(|l| l.starts_with("%error 350 ")), "{got:?}");
}

#[tokio::test]
async fn end_to_end_max_connections_sends_banner_and_501() {
    let server = Server::builder()
        .hostname("t.invalid")
        .max_connections(1)
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    tokio::spawn(server.serve());

    // First connection occupies the single slot.
    let s1 = TcpStream::connect(addr).await.unwrap();
    let (rd1, mut wr1) = s1.into_split();
    let mut r1 = BufReader::new(rd1);
    let mut b1 = String::new();
    r1.read_line(&mut b1).await.unwrap();
    wr1.write_all(b"-holdconnect on\r\n").await.unwrap();
    let _ = read_until_terminator(&mut r1).await;

    // Second connection exceeds cap and receives banner + %error 501 + EOF.
    let s2 = TcpStream::connect(addr).await.unwrap();
    let (rd2, _wr2) = s2.into_split();
    let mut r2 = BufReader::new(rd2);
    let mut b2 = String::new();
    r2.read_line(&mut b2).await.unwrap();
    assert!(b2.starts_with("%rwhois "), "got: {b2:?}");
    let lines = read_until_terminator(&mut r2).await;
    assert!(lines.last().unwrap().starts_with("%error 501 "), "{lines:?}");
}

#[tokio::test]
async fn end_to_end_graceful_shutdown_closes_idle_holdconnect_promptly() {
    let (tx, rx) = oneshot::channel::<()>();
    let server = Server::builder()
        .hostname("t.invalid")
        .idle_timeout(Duration::from_secs(60))
        .query_handler(WidgetHandler)
        .bind("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let join = tokio::spawn(async move {
        server
            .serve_with_shutdown(async move {
                rx.await.ok();
            })
            .await
    });

    // Establish an idle hold-connect session and keep the client socket open.
    let stream = TcpStream::connect(addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    let mut reader = BufReader::new(rd);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();
    wr.write_all(b"-holdconnect on\r\n").await.unwrap();
    let _ = read_until_terminator(&mut reader).await;

    // Signal shutdown WITHOUT dropping the client socket; server must wake
    // idle connections and finish promptly (far below the 60s idle timeout).
    tx.send(()).unwrap();

    let res = tokio::time::timeout(Duration::from_secs(2), join)
        .await
        .expect("serve_with_shutdown hung waiting for idle hold-connect client")
        .expect("task panicked");
    assert!(res.is_ok(), "serve returned {res:?}");
}
