// What the programs in test/live/ share: the settings scripts/pebble.sh passes
// in the environment, the workers' chooser, and a client's side.
namespace client;

import std;
import os;
import tls from "github.com/kaitk/goose-tls@bf2d6f471fd79b9391834226e51a39e3b308cf2d";
import http from "github.com/kaitk/goose-http@ebaf7e5746b363c35f2c405aa1518a08b13b5cef";
import http.tls;
import http.client;

// A worker's chooser, as acme.serve's users have it.
struct Names { table: tls::Table }
fn http::tls_hello(n: client::Names&, conn: tls::Conn) -> bool { tls::choose(n.table, conn) }

thread_fn worker(cfg: http::Config, base: tls::Context, table: tls::Table) {
    var server = http::tls_server(base, Names { table: table });
    let e = http::serve_epoll(cfg, false, server) { ev, st, out =>
        if ev.kind == http::REQUEST { http::respond(out, 200, "text/plain", "hello"); }
    };
    http::release(server);
    http::report(e);
}

thread_fn workers(cfg: http::Config, base: tls::Context, table: tls::Table) { http::run(cfg, base, table, worker); }

fn setting(name: const u8[:]) -> u8[>..] {
    var v: u8[>..] = [];
    if !env(name, v) { abort(str(name, " is not set: run scripts/pebble.sh")); }
    return v;
}

// The PEM file of the CA that Pebble's own certificate chains to.
fn minica() -> u8[>..] {
    var pem: u8[>..] = [];
    guard read_file(setting("PEBBLE_CA"), pem) else { abort("can't read PEBBLE_CA"); }
    return pem;
}

// Pebble's root, which its chains end in, from its management interface.
fn root() -> u8[>..] {
    var session, ok = http::session_trusting(minica(), 10000);
    let roots, e = http::get(session, setting("PEBBLE_ROOTS"));
    http::free(session);
    guard ok && e.code == 0 && roots.status == 200 else { abort("no root from Pebble"); }
    var pem: u8[>..] = [];
    pem.append(roots.body);
    return pem;
}

// The certificate the server on port answers name with, and the protocol it
// chose, for a client that trusts root and offers protocols; empty when
// refused. A name that is an address isn't sent.
fn leaf(port: i64, root: const u8[:], name: const u8[:], protocols: const u8[:][:]) -> u8[>..], u8[>..] {
    var cert: u8[>..] = [];
    var alpn: u8[>..] = [];
    let cctx, ok = tls::client_trusting(root, protocols);
    guard ok else { return cert, alpn; }
    var s, e = http::connect("127.0.0.1", port, 2000);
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
            if r == 0 { cert.append(tls::peer_certificate(c)); alpn.append(tls::alpn(c)); break; }
            guard r == tls::WANT_INPUT else { break; }
            let n = http::recv(s, buf, 2000);
            guard n > 0 else { break; }
            tls::feed(c, buf[..n]);
        }
        tls::free(c);
        http::hangup(s);
    }
    tls::free(cctx);
    return cert, alpn;
}

// Waits up to seconds for name's certificate to be one other than old.
fn next_leaf(port: i64, root: const u8[:], name: const u8[:], old: const u8[:], seconds: i64) -> u8[>..] {
    for i in seconds * 10 {
        let cert, alpn = leaf(port, root, name, ["http/1.1"]);
        if cert.len > 0 && cert != old { return copy(cert); }
        sleep_ms(100);
    }
    return [];
}

// The files in dir, but for one a crash may leave.
fn files(dir: const u8[:]) -> i64 {
    var names: u8[>..] = [];
    list_dir(dir, names);
    var n = 0;
    each_split(names, '\n') { if it.len > 0 && !ends_with(it, ".tmp") { n++; } };
    return n;
}
