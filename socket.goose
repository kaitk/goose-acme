// The module acme.socket: an io for acme::certificate over the parts of
// goose-http's http.client, on its blocking socket with goose-tls's client TLS,
// for a thread that runs no event loop, such as acme.serve's lane. Only a
// program that imports this module needs goose-http, which its root file
// declares at the reference this file names:
//
//   import acme from "github.com/kaitk/goose-acme@<tag>";
//   import http from "github.com/kaitk/goose-http@4962ed28dc69e577d7ad84497bbc8a8a0917195b";
//   import acme.socket;
//
//   let failed = acme::run() {
//       var io = acme::socket(30000);   // ms a request; acme::socket(ca, 30000) trusts only ca
//       defer acme::free(io);
//       acme::limit(io, 180000);        // ms for all of them
//       let pem, renew_at = acme::certificate(io, challenges, settings);
//   };
//
// It drives the client's steps itself, in waits of SLICE milliseconds, so that
// a lane's stop ends a request that waits on the CA. Only a name's lookup, by
// the system's resolver, can't be ended early, and takes at most LOOKUP
// milliseconds.
namespace acme;

import std;
import os;
import http from "github.com/kaitk/goose-http@4962ed28dc69e577d7ad84497bbc8a8a0917195b";
import tls from "github.com/kaitk/goose-tls@05807d55ed493c47ff70e686040b8aac9680e09f";
import http.client;
import .lane;

// The largest response accepted: a certificate chain is a few kilobytes.
let MAX_RESPONSE = 1 << 20;
let SLICE = 100;
let LOOKUP = 5000;
let NO_LIMIT = 0x7fffffffffffffff;

// The session, whose connection to the CA the requests share and whose only
// limit is its deadline (sliced), how many milliseconds each request may take
// in all, NO_LIMIT for one given as negative, the time by which all must be
// done (limit), or -1, and the lane whose stop ends them, or none.
struct Socket { session: http::Session, ms: i64, until: i64 = -1, lane: Lane = Lane { .. } }

// An io whose TLS trusts OpenSSL's store of certificate authorities, as a
// public CA's directory needs. Fails through acme::fail when OpenSSL can't
// make the context.
fn socket(ms) -> Socket {
    let session = http::session(-1);
    guard tls::ok(session.ctx) else { fail(str("a TLS client context: ", tls::error_text())); }
    return Socket { session: session, ms: if ms < 0 { NO_LIMIT } else { ms } };
}

// An io whose TLS trusts only the certificates in ca, PEM text: for a test
// CA such as Pebble.
fn socket(ca: const u8[:], ms) -> Socket {
    let session, ok = http::session_trusting(ca, -1);
    guard ok else { fail(str("a TLS client context: ", tls::error_text())); }
    return Socket { session: session, ms: if ms < 0 { NO_LIMIT } else { ms } };
}

// Gives every request and wait from now on ms milliseconds in all, past which
// they fail.
fn limit(t: Socket&, ms: i64) { t.until = http::deadline(ms); }

fn free(t: Socket&) { http::free(t.session); }

fn stopped(t: Socket&) -> bool { ok(t.lane) && stopping(t.lane) }

fn late(t: Socket&) -> bool { t.until >= 0 && http::deadline(0) >= t.until }

// Fails when t's lane should stop or t's limit has passed, so that no step of
// an order starts after either. t is untyped so that this is compiled only
// where the flow calls it inside acme::run (docs/goose-findings.md).
fn proceed(t) {
    if stopped(t) { fail("stopped"); }
    if late(t) { fail("the time limit for the whole order passed"); }
}

// One request, its response into r: the status, Location, Replay-Nonce,
// Retry-After in seconds, and the body.
fn exchange(t: Socket&, method, url: const u8[:], body: const u8[:], r: Response&) {
    proceed(t);
    let u, parsed = http::parse_url(url);
    guard parsed && u.secure else { fail(str("not an https URL: ", url)); }
    var wire: u8[>..] = [];
    {
        var lines:   u8[>..] = [];
        var payload: u8[>..] = [];
        var req = http::ClientRequest { lines: lines, payload: payload };
        if method == "POST" { http::body(req, "application/jose+json", body); }
        http::write_request(wire, method, u, req);
    }
    var got = http::ClientResponse { .. };
    let e = transfer(t, u, wire, method == "HEAD", got);
    guard e.code == 0 else {
        var why: u8[>..] = [];
        explain(why, e);
        http::hangup(t.session);
        proceed(t);
        fail(str(method, " ", url, ": ", why));
    }
    let location, has_location = http::header(got, "Location");
    let nonce, has_nonce = http::header(got, "Replay-Nonce");
    guard location.len <= 1024 && nonce.len <= 256 else { fail(str(method, " ", url, ": a malformed HTTP response")); }
    reset(r);
    r.status = got.status;
    r.location.append(location);
    r.nonce.append(nonce);
    let after, has_after = http::header(got, "Retry-After");
    r.retry_after = seconds_until(after, time() as i64);
    r.body.append(got.body);
}

// Retry-After's seconds, given as such or as a date (RFC 9110, section
// 10.2.3), or 0 for neither.
fn seconds_until(after: const u8[:], now: i64) -> i64 {
    let seconds, ok = parse_int(after);
    if ok { return max(seconds, 0); }
    let date, dated = http::parse_date(after);
    return if dated { max(date - now, 0) } else { 0 };
}

// Sends wire to u's server and reads its response into got, all within t.ms
// and t's limit. The connection is open for the next request only when it
// returns no error.
fn transfer(t: Socket&, u: http::Url, wire: const u8[:], head: bool, got: http::ClientResponse&) -> http::Error {
    var until = http::deadline(t.ms);
    if t.until >= 0 { until = min(until, t.until); }
    var e = open(t, u, until);
    guard e.code == 0 else { return e; }
    // A request is a few kilobytes, which the socket's buffer takes at once.
    t.session.deadline = until;
    e = http::put(t.session, wire);
    guard e.code == 0 else { return e; }
    var rr = http::ResponseReader { head_request: head, .. };
    var held: u8[>..]   = [];
    var buf:  u8[16384] = [0; 16384];
    loop {
        var n = 0;
        e = sliced(t, until) {
            let m, err = http::take(t.session, buf);
            n = m;
            err
        };
        guard e.code == 0 else { return e; }
        held.append(buf[..n]);
        let read, used = http::read_into(rr, held, n == 0, MAX_RESPONSE, got);
        if read == http::READ_AT_CLOSE { http::hangup(t.session); }
        if read == http::READ_COMPLETE || read == http::READ_AT_CLOSE { return http::no_error(); }
        guard read == http::INCOMPLETE && n > 0 else { return http::client_error("response"); }
        let rest = held.len - used;
        held[..rest].move_from(held[used..]);
        held.resize(rest);
    }
}

// Makes the session's connection one to u's server: the open one, while the
// server hasn't closed it, or a new one with its TLS handshake done.
fn open(t: Socket&, u: http::Url, until: i64) -> http::Error {
    let s .= t.session;
    guard u.authority.len < 300 else { return http::client_error("url"); }
    var peer: u8[..320] = [];
    format(peer, "https://", u.host, ":", u.port);
    if s.s.fd >= 0 && s.peer == peer {
        var probe: u8[1] = [0];
        if http::recv(s.s, probe, 0) == -http::ETIMEDOUT { return http::no_error(); }
    }
    http::hangup(s);
    let addresses, unresolved = http::resolve(u.host, min(LOOKUP, max(until - http::deadline(0), 0)));
    guard unresolved.code == 0 else { return unresolved; }
    var e = http::no_error();
    for a in addresses {
        // A third of the request's time each, so that an address that never
        // answers leaves some for the next.
        s.s, e = connect(t, a, u.port, min(until, http::deadline(t.ms / 3)));
        if e.code == 0 || stopped(t) { break; }
    }
    guard e.code == 0 else { return e; }
    s.c = tls::connect(s.ctx, u.host);
    e = sliced(t, until) { http::handshake(s) };
    guard e.code == 0 else { return e; }
    s.peer = peer;
    return e;
}

fn connect(t: Socket&, a: http::Address, port: i64, until: i64) -> http::Socket, http::Error {
    var s, e = http::connect_start(a, port);
    guard e.code == 0 else { return s, e; }
    e = sliced(t, until) {
        let ready = http::ready_by(s, http::WRITABLE, t.session.deadline);
        if ready > 0 { http::connected(s) } else { http::Error { call: "connect", code: if ready == 0 { http::ETIMEDOUT } else { -ready } } }
    };
    if e.code != 0 { http::hangup(s); }
    return s, e;
}

// Runs F, a step that can go on where its session's deadline cut it short, in
// turns of SLICE milliseconds until it's done, until has passed, or t's lane
// should stop: a server that sends a byte at a time ends no turn late.
fn sliced<F>(t: Socket&, until: i64) -> http::Error {
    var e = http::Error { call: "recv", code: http::ETIMEDOUT };
    while e.code == http::ETIMEDOUT && http::deadline(0) < until && !stopped(t) {
        t.session.deadline = min(until, http::deadline(SLICE));
        e = F();
    }
    return e;
}

// Appends what e says went wrong, in words where its code has some.
fn explain(why: u8[>..]&, e: http::Error) {
    if e.call == "tls" {
        format(why, "TLS: ", tls::error_text());
        return;
    }
    if e.call == "response" {
        why.append("a malformed HTTP response");
        return;
    }
    if e.call == "url" {
        why.append("not a URL with a host and a valid port");
        return;
    }
    format(why, e.call, " ");
    if e.code == http::ECONNREFUSED { why.append("ECONNREFUSED"); }
    else if e.code == http::ETIMEDOUT { why.append("ETIMEDOUT"); }
    else if e.code == http::ECONNRESET { why.append("ECONNRESET (the connection closed early)"); }
    else if e.code == http::ENOENT { why.append("ENOENT (no such name)"); }
    else if e.code == http::EAGAIN { why.append("EAGAIN (the name's lookup failed for now)"); }
    else { format(why, "error ", e.code); }
}

// Waits, for t's limit at most, and fails as proceed does.
fn wait(t: Socket&, seconds) {
    var ms = seconds * 1000;
    if t.until >= 0 { ms = min(ms, max(t.until - http::deadline(0), 0)); }
    if ok(t.lane) { stopping(t.lane, ms); } else { sleep_ms(ms); }
    proceed(t);
}

fn now(t: Socket&) -> i64 { time() as i64 }
