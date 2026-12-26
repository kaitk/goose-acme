// acme.serve falling back to HTTP-01 against Pebble, as behind a proxy that
// ends TLS: nothing listens on 127.0.0.1:5001, where Pebble validates
// TLS-ALPN-01, so the lane's first order fails and its second one's HTTP-01
// challenges are answered on the server's plain port, 5002, where Pebble
// validates them, through acme::answer in its handler. It serves the
// certificate for both names on its TLS port, 5003; then renews it while it serves, without a
// restart, since Pebble's certificates last 30 seconds. scripts/pebble.sh runs
// it, after test/live/serve.goose, against the same Pebble, which requires
// external account binding, and passes the settings below in the environment.
import std;
import os;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@v0.0.11";
import http from "github.com/kaitk/goose-http@v0.8.31";
import http.tls;
import http.client;
import acme from "../../";
import acme.serve;
import check from "../check/";

let PLAIN = 5002;
let TLS = 5003;

thread_fn worker(cfg: http::Config, service: acme::Service) {
    var server = acme::tls_server(service);
    let e = http::serve_epoll(cfg, false, server) { ev, st, out =>
        if ev.kind == http::REQUEST && !acme::answer(server, ev.req, out) {
            http::respond(out, 200, "text/plain", "hello");
        }
    };
    acme::release(server);
    http::report(e);
}

thread_fn server(cfg: http::Config, service: acme::Service) {
    http::run(cfg, service, worker);
}

fn setting(name: const u8[:]) -> u8[>..] {
    var v: u8[>..] = [];
    if !env(name, v) { abort(str(name, " is not set: run scripts/pebble.sh")); }
    return v;
}

// The certificate the server answers name with on its TLS port, for a client
// that trusts root; empty when refused.
fn leaf(root: const u8[:], name: const u8[:]) -> u8[>..] {
    var cert: u8[>..] = [];
    let cctx, ok = tls::client_trusting(root, ["http/1.1"]);
    guard ok else { return cert; }
    var s, e = http::connect("127.0.0.1", TLS, 2000);
    if e.code == 0 {
        let c = tls::connect(cctx, name);
        var buf: u8[16384] = [0; 16384];
        for round in 20 {
            let r = tls::handshake(c);
            loop {
                let n = tls::drain(c, buf);
                guard n > 0 else { break; }
                http::send_all(s, buf[..n], 2000);
            }
            if r == 0 { cert.append(tls::peer_certificate(c)); break; }
            guard r == tls::WANT_INPUT else { break; }
            let n = http::recv(s, buf, 2000);
            guard n > 0 else { break; }
            tls::feed(c, buf[..n]);
        }
        tls::free(c);
        http::hangup(s);
    }
    tls::free(cctx);
    return cert;
}

// Waits up to seconds for name's certificate to be one other than old.
fn next_leaf(root: const u8[:], name: const u8[:], old: const u8[:], seconds: i64) -> u8[>..] {
    for i in seconds * 5 {
        let cert = leaf(root, name);
        if cert.len > 0 && cert != old { return cert; }
        sleep_ms(200);
    }
    return [];
}

// The status line and body of a GET of path on the plain port.
fn get(path: const u8[:]) -> u8[>..] {
    var session = http::session(5000);
    let got, err = http::get(session, str("http://127.0.0.1:", PLAIN, path));
    http::free(session);
    guard err.code == 0 else { return str("error ", err.call, " ", err.code); }
    return str(got.status, " ", got.body);
}

fn count(dir: const u8[:]) -> i64 {
    var names: u8[>..] = [];
    list_dir(dir, names);
    var n = 0;
    each_split(names, '\n') { if it.len > 0 && !ends_with(it, ".tmp") { n++; } };
    return n;
}

fn main() {
    var minica: u8[>..] = [];
    guard read_file(setting("PEBBLE_CA"), minica) else { abort("can't read PEBBLE_CA"); }
    let cache = setting("ACME_CACHE");
    var plan = acme::Plan { workers: 2, .. };
    plan.directory.append(setting("PEBBLE_DIRECTORY"));
    plan.ca.append(minica);
    plan.cache.append(cache);
    plan.eab_kid.append(setting("EAB_KID"));
    plan.eab_key.append(setting("EAB_KEY"));
    acme::plan_certificate(plan, ["acme.test", "www.acme.test"]);
    let service, err = acme::serve(plan);
    check::text("serve", err, "");
    var cfg = http::Config { address: "127.0.0.1", port: PLAIN, workers: 2, .. };
    cfg.listeners.push(http::Listener { port: TLS, tls: true });
    thread_spawn(server, cfg, service);

    var session, sok = http::session_trusting(minica, 10000);
    let roots, rerr = http::get(session, setting("PEBBLE_ROOTS"));
    check::that("Pebble's root", rerr.code == 0 && roots.status == 200);
    var root: u8[>..] = [];
    root.append(roots.body);
    http::free(session);

    let first = next_leaf(root, "acme.test", "", 60);
    check::that("a certificate, its HTTP-01 challenges answered by the server", first.len > 0);
    check::that("the same for www.acme.test", leaf(root, "www.acme.test") == first);
    check::text("the plain port's other paths, the program's", get("/"), "200 hello");
    check::text("a token with no challenge", get("/.well-known/acme-challenge/nothing"), "404 no such challenge");
    check::that("the cache, an account and the certificate", count(cache) == 2);

    let renewed = next_leaf(root, "acme.test", first, 40);
    check::that("renewed while serving, without a restart", renewed.len > 0);
    exit(0);
}
