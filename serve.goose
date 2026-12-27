// The module acme.serve: certificates for a goose-http server's names, ordered
// and renewed while it runs. A lane, a thread of its own, gets one certificate
// a name over acme.socket and sets it in a tls::Table the program made, from
// which each worker chooses at the ClientHello (tls::choose): new connections
// get a renewed certificate while open ones keep theirs, and the workers need
// nothing else from here. The lane sets TLS-ALPN-01 challenges in the table
// too, and the thread that serves port 80 gives each request to acme::answer
// for HTTP-01, which the lane tries first.
//
// Only a program that imports this module needs goose-http, which its root file
// declares at the reference this file names:
//
//   import acme from "github.com/kaitk/goose-acme@<tag>";
//   import http from "github.com/kaitk/goose-http@293c146499f9df81adb191d5565b6bf1ae523663";
//   import tls from "github.com/kaitk/goose-tls@b55ecfd414ff4fc7a75abab62f3ddce43b6ab232";
//   import http.tls;
//   import acme.serve;
//
//   struct Names { table: tls::Table }
//   fn http::tls_hello(n: Names&, conn: tls::Conn) -> bool { tls::choose(n.table, conn) }
//
//   thread_fn worker(cfg: http::Config, base: tls::Context, table: tls::Table) {
//       var server = http::tls_server(base, Names { table: table });
//       let e = http::serve_epoll(cfg, fresh, server) { ev, st, out => ... };
//       http::release(server);
//       http::report(e);
//   }
//
//   let base, no_base = acme::placeholder();
//   let table = tls::table();
//   let service, why = acme::serve(acme::Plan { cache: "/var/lib/app/acme", .. },
//                                  ["example.com", "www.example.com"], table);
//   // Port 80's thread: if !acme::answer(service, ev.req, out) { ... }
//   http::run(cfg, base, table, worker);
//   // Once port 80's thread has ended too:
//   if acme::stop(service, 5000) { tls::free(table); tls::free(base); }
namespace acme;

import std;
import os;
import http from "github.com/kaitk/goose-http@293c146499f9df81adb191d5565b6bf1ae523663";
import tls from "github.com/kaitk/goose-tls@b55ecfd414ff4fc7a75abab62f3ddce43b6ab232";
import .lane;
import .socket;

let ACME_TLS = "acme-tls/1";
let CHALLENGE_PATH = "/.well-known/acme-challenge/";

// The milliseconds one request to the CA may take, and one name's try, which
// may be two orders. The names wait for each other's.
let REQUEST_LIMIT = 30000;
let ORDER_LIMIT = 180000;

// The seconds until the next try after an order that gave a certificate the
// server can't use, or one due at once, as with a wrong clock: Let's Encrypt
// issues 5 a week for a name.
let WASTED_WAIT = 86400;

// Where the certificates come from and are kept. cache is the directory for
// the account key and the certificates, which serve makes private. ca, PEM, is
// what the directory's own certificate chains to, for a private CA; without
// it the lane trusts OpenSSL's store. protocols are the ALPN names each
// certificate's context offers, the preferred first, h2 and http/1.1 when
// empty; a server with HTTP/3 adds h3.
struct Plan {
    directory: const u8[:] = LETS_ENCRYPT,
    cache:     const u8[:],
    ca:        const u8[:] = "",
    protocols: const (const u8[:])[:],
}

// The lane's handle, flat, so it crosses thread_spawn. The default one has no
// lane: answer answers nothing, and stop is done at once.
struct Service { lane: Lane = Lane { .. }, thread: i64 = 0 }

// Sets each name's cached certificate in table, then starts the lane, which
// orders the others and renews them all. Returns the service, or why it can't
// start: names that aren't as names_error asks, a cache directory that can't
// be written, or a plan with a bad directory URL, ca or protocol. A CA that
// can't be reached is no reason. The lane logs to stderr. table must stay until
// stop returns true.
fn serve(p: Plan, names: const u8[:][:], table: tls::Table) -> Service, u8[>..] {
    let why = names_error(names);
    guard why.len == 0 else { return Service { .. }, copy(why); }
    guard tls::ok(table) else { return Service { .. }, str("no table to set the certificates in"); }
    let u, parsed = http::parse_url(p.directory);
    guard parsed && u.secure else { return Service { .. }, str("the CA's directory isn't an https URL: ", p.directory); }
    if p.ca.len > 0 {
        let trusting, ok = tls::client_trusting(p.ca, ["http/1.1"]);
        guard ok else { return Service { .. }, str("the CA's own certificate: ", tls::error_text()); }
        tls::free(trusting);
    }
    guard p.cache.len > 0 else { return Service { .. }, str("no directory to keep the certificates in"); }
    let failed = run() {
        cache_open(p.cache);
        let probe = in_dir(p.cache, ".writable");
        cache_store(p.cache, probe, "");
        delete_file(probe);
    };
    for e in failed { return Service { .. }, copy(e.message); }
    var protocols: u8[>..] = [];
    for x in p.protocols {
        guard x.len > 0 && x.len <= 255 && find(x, "\n") < 0 else { return Service { .. }, str("not an ALPN protocol: ", x); }
        format(protocols, x, "\n");
    }
    if protocols.len == 0 { protocols.append("h2\nhttp/1.1\n"); }

    let lane = Lane { id: lane_new_c() };
    guard ok(lane) else { return Service { .. }, str("out of memory"); }
    var text: u8[>..]  = [];
    var due:  i64[>..] = [];
    for name in names {
        format(text, name, "\n");
        due.push(load(p.directory, p.cache, protocols, table, name));
    }
    let thread = thread_spawn(renewer, lane, table, str(p.directory), str(p.cache), str(p.ca), copy(protocols), copy(text), copy(due));
    return Service { lane: lane, thread: thread }, [];
}

// Asks the lane to stop, and waits up to ms milliseconds for it. True once it
// has ended and what it used is freed: the program may free the table, and
// uses service no more. False while it's still busy, as in the CA's name's
// lookup: then the program frees neither the table nor anything else the lane
// uses, and may call stop again or exit. An order the stop cuts short is made
// again at the next start. Call it once no thread calls answer any more.
fn stop(service: Service, ms: i64) -> bool {
    guard ok(service.lane) else { return true; }
    guard lane_stop_c(service.lane.id, ms) else { return false; }
    thread_wait(service.thread);
    lane_free_c(service.lane.id);
    return true;
}

// Answers req, a GET or HEAD of /.well-known/acme-challenge/<token>, with 200
// and the key authorization while the lane's challenge for exactly that token
// is open. Returns false, writing nothing, for any other request, which the
// program serves. Any thread may call it: the lane opens the challenge before
// it tells the CA.
fn answer(service: Service, req: const http::Request&, out: http::Reply) -> bool {
    let path = http::path_of(req.target);
    guard starts_with(path, CHALLENGE_PATH) && (req.method == "GET" || req.method == "HEAD") else { return false; }
    let token = path[CHALLENGE_PATH.len..];
    guard is_base64url(token) else { return false; }
    var text: u8[MAX_KEY_AUTHORIZATION] = [0; MAX_KEY_AUTHORIZATION];
    let n = lane_answer_c(service.lane.id, token, text);
    guard n > 0 else { return false; }
    http::respond(out, 200, "application/octet-stream", text[..n]);
    return true;
}

// The context to accept connections from, over TCP and QUIC, for a chooser to
// move each to its name's, or why there's none. No client should get it: it
// offers only acme-tls/1, with a self-signed certificate that names none of the
// program's hosts, and the chooser refuses the name that has no context.
fn placeholder() -> tls::Context, u8[>..] {
    var cert: u8[>..] = [];
    var key:  u8[>..] = [];
    let failed = tls::run() {
        let k = tls::key_generate(tls::P256);
        cert.append(tls::self_signed(k, ["placeholder.invalid"], 1));
        key.append(tls::key_pem(k));
        tls::free(k);
    };
    for e in failed { return tls::Context { .. }, str("a placeholder certificate: ", e.message); }
    let base, ok = tls::server(cert, key, [ACME_TLS]);
    guard ok && tls::choose_context(base) else {
        return tls::Context { .. }, str("a server context: ", tls::error_text());
    }
    return base, [];
}

// Why serve doesn't take names, or "": it takes at least one, each a DNS name
// in lower case without a final dot, no wildcard and no address, and each once.
fn names_error(names: const u8[:][:]) -> u8[>..] {
    guard names.len > 0 else { return str("no names to get certificates for"); }
    for name, i in names {
        guard is_host_name(name) else { return str("not a DNS name in lower case: '", printable(name), "'"); }
        for other in names[..i] { if other == name { return str("the name ", name, " is there twice"); } }
    }
    return [];
}

fn is_host_name(name: const u8[:]) -> bool {
    guard name.len > 0 && name.len <= 253 else { return false; }
    var good = true;
    var numeric = false;
    each_split(name, '.') { label =>
        good = good && label.len > 0 && label.len <= 63 && label[0] != '-' && label[label.len - 1] != '-';
        numeric = true;
        for c in label {
            good = good && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-');
            numeric = numeric && c >= '0' && c <= '9';
        }
    };
    // A last label of digits makes it an IPv4 address.
    return good && !numeric;
}

// The lane.

// A name, when to try for a certificate, and how many tries in a row failed.
struct Held { name: const u8[:], next: i64, failures: i64 = 0 }

// acme::certificate's challenges value: where the lane serves them from.
struct Answers { lane: Lane, table: tls::Table }

thread_fn renewer(lane: Lane, table: tls::Table, directory: u8[], cache: u8[], ca: u8[], protocols: u8[], names: u8[], due: i64[]) {
    var held: Held[>..] = [];
    each_split(names, '\n') { if it.len > 0 { held.push(Held { name: it, next: due[held.len] }); } };
    while !stopping(lane) {
        let now = time() as i64;
        let i = next_due(held, now);
        if i >= 0 {
            obtain(lane, table, directory, cache, ca, protocols, held[i]);
            continue;
        }
        // An hour at most, since the clock may be set meanwhile.
        var wake = now + 3600;
        for h in held { wake = min(wake, h.next); }
        stopping(lane, max(wake - now, 1) * 1000);
    }
    lane_end_c(lane.id);
}

// The name to try now, or -1: of those due, the one that failed the fewest
// times in a row, then the one due the longest, so that names that keep failing
// come after the others and take turns.
fn next_due(held: const Held[:], now: i64) -> i64 {
    var at = -1;
    for h, i in held {
        guard h.next <= now else { continue; }
        if at < 0 || h.failures < held[at].failures || h.failures == held[at].failures && h.next < held[at].next { at = i; }
    }
    return at;
}

// Sets name's cached certificate in table, if there is a usable one, and
// returns when to order one: from its renewal time, or now without one.
fn load(directory: const u8[:], cache: const u8[:], protocols: const u8[:], table: tls::Table, name: const u8[:]) -> i64 {
    let now = time() as i64;
    var due = now;
    let domains = [name];
    let s = Settings { directory: directory, domains: domains, cache: cache, .. };
    let failed = run() {
        let pem, renew = cached(s);
        if pem.len > 0 {
            let from, to, dated = validity(chain_of(pem));
            guard to > now else { fail("it has expired"); }
            publish(table, name, pem, protocols);
            due = renew;
            log_certificate(name, to, renew, now, "cached");
        } else if file_exists(cert_path(s)) {
            fail("it can't be read");
        }
    };
    for e in failed { log(name, str("the cached certificate isn't used: ", e.message)); }
    return due;
}

// Tries for a new certificate for h, sets it in table, and caches it.
fn obtain(lane: Lane, table: tls::Table, directory: const u8[:], cache: const u8[:], ca: const u8[:], protocols: const u8[:], h: Held&) {
    let domains = [h.name];
    let s = Settings { directory: directory, domains: domains, cache: cache, .. };
    var answers = Answers { lane: lane, table: table };
    var pem: u8[>..] = [];
    var renew = 0;
    let failed = run() {
        var io = if ca.len > 0 { socket(ca, REQUEST_LIMIT) } else { socket(REQUEST_LIMIT) };
        defer free(io);
        io.lane = lane;
        limit(io, ORDER_LIMIT);
        let got, at = issue(io, answers, s);
        pem.append(got);
        renew = at;
    };
    if account_made {
        account_made = false;
        log("", str("made an account at ", directory, ", which agrees to its terms of service",
                    if terms.len > 0 { ": " } else { "" }, terms));
    }
    let now = time() as i64;
    var why: u8[>..] = [];
    var wait = 0;
    for e in failed {
        if stopping(lane) { return; }
        why.append(e.message);
        wait = retry_wait(h.failures + 1, retry_after);
    }
    if failed.len == 0 {
        let unusable = run() { publish(table, h.name, pem, protocols); };
        for e in unusable {
            format(why, "the CA's certificate: ", e.message);
            wait = WASTED_WAIT;
        }
    }
    if why.len > 0 {
        h.failures++;
        h.next = now + wait;
        log(h.name, str("trying again in ", wait, " s: ", why));
        return;
    }
    h.failures = 0;
    h.next = if renew > now { renew } else { now + WASTED_WAIT };
    let from, to, dated = validity(chain_of(pem));
    log_certificate(h.name, to, h.next, now, "issued");
    let unsaved = run() { cache_store(cache, cert_path(s), pem); };
    for e in unsaved { log(h.name, str("the certificate is used but not kept for a restart: ", e.message)); }
}

// The seconds to wait after this many failures in a row: a minute, or least,
// what acme::retry_after asks for, doubling to an hour; more only when least
// does, up to a day.
fn retry_wait(failures: i64, least: i64) -> i64 {
    let first = min(max(least, 60), 86400);
    return max(min(first << min(failures - 1, 6), 3600), first);
}

// Sets pem's certificate as name's in table, or fails, with the one there kept.
fn publish(table: tls::Table, name: const u8[:], pem, protocols: const u8[:]) {
    var offered: (const u8[:])[>..] = [];
    each_split(protocols, '\n') { if it.len > 0 { offered.push(it); } };
    let ctx, loads = tls::server(chain_of(pem), key_of(pem), offered);
    guard loads else { fail(str("it doesn't load: ", tls::error_text())); }
    defer tls::free(ctx);
    guard tls::covers(ctx, name) else { fail("it's for another name"); }
    guard tls::set_certificate(table, name, ctx) else { fail(str("the table doesn't take it: ", tls::error_text())); }
}

fn acme::challenge_start(a: acme::Answers&, c) {
    match c {
        TlsAlpn01 t => {
            let ctx, loads = tls::server(t.certificate, t.key, [acme::ACME_TLS]);
            guard loads else { acme::fail(str("a context for the challenge: ", tls::error_text())); }
            defer tls::free(ctx);
            guard tls::set_challenge(a.table, t.name, ctx) else { acme::fail(str("the table doesn't take the challenge: ", tls::error_text())); }
        },
        Http01 h => {
            guard acme::lane_challenge_c(a.lane.id, h.key_authorization, h.token.len) else { acme::fail("the challenge's token is too long"); }
        },
    }
}

fn acme::challenge_end(a: acme::Answers&, c: acme::Challenge) {
    match c {
        TlsAlpn01 t => { tls::set_challenge(a.table, t.name, tls::Context { .. }); },
        Http01 h => { acme::lane_challenge_c(a.lane.id, "", 0); },
    }
}

fn log_certificate(name: const u8[:], not_after: i64, renew_at: i64, now: i64, how: const u8[:]) {
    log(name, str("certificate ", how, ", valid for ", days(not_after - now), ", renewing in ", days(renew_at - now)));
}

// Writes a line to stderr about name, or about the CA for "".
fn log(name: const u8[:], text: const u8[:]) {
    write_stderr(str("ACME: ", name, if name.len > 0 { ": " } else { "" }, printable(text), "\n"));
}

// text as one line of a log, since a CA writes some of it: a byte that isn't
// printable ASCII as '?', and no more than 1,000.
fn printable(text: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in text[..min(text.len, 1000)] { out.push(if c >= ' ' && c < 127 { c } else { '?' }); }
    return out;
}

fn days(seconds: i64) -> u8[>..] {
    if seconds >= 2 * 86400 { return str(seconds / 86400, " days"); }
    return str(max(seconds, 0), " s");
}
