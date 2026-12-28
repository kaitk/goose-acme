// Stopping acme.serve while its lane waits on a CA that accepts a connection
// and never answers, on ones that send a byte at a time, in the TLS handshake
// or in a response, and between tries: each ends it promptly, and a stop that
// waits no time says that it's busy. Then acme.socket's own limits against the
// same servers: on a request, on all of them, and on a response's size.
import std;
import os;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@05807d55ed493c47ff70e686040b8aac9680e09f";
import http from "github.com/kaitk/goose-http@4962ed28dc69e577d7ad84497bbc8a8a0917195b";
import http.tls;
import acme from "../../";
import acme.serve;
import check from "../check/";

// What a server does with a connection.
let SILENT = 0;       // nothing
let DRIP_HELLO = 1;   // sends a TLS record without end, a byte at a time
let DRIP_HEAD = 2;    // over TLS, answers with a head without end, the same way
let ENDLESS = 3;      // over TLS, answers with a body without end
let LARGE = 4;        // over TLS, says its body is 2 MB
let BUSY = 5;         // over TLS, answers 503 with a Retry-After

fn send_all(fd: i32, data: const u8[:]) -> bool {
    var at = 0;
    while at < data.len {
        let n = http::net_send(fd, data[at..]);
        guard n > 0 else { return false; }
        at += n;
    }
    return true;
}

fn flush(c: tls::Conn, fd: i32) -> bool {
    var buf: u8[16384] = [0; 16384];
    loop {
        let n = tls::drain(c, buf);
        guard n > 0 else { return true; }
        guard send_all(fd, buf[..n]) else { return false; }
    }
}

// Reads from fd into c until the client has sent its request.
fn requested(c: tls::Conn, fd: i32) -> bool {
    var buf: u8[16384] = [0; 16384];
    var ready = false;
    loop {
        if !ready { ready = tls::handshake(c) == 0; }
        guard flush(c, fd) else { return false; }
        if ready && tls::read(c, buf) > 0 { return true; }
        let n = http::net_recv(fd, buf);
        guard n > 0 else { return false; }
        tls::feed(c, buf[..n]);
    }
}

fn say(c: tls::Conn, fd: i32, text: const u8[:]) -> bool { tls::write(c, text) == text.len && flush(c, fd) }

// Serves one connection after another until the program ends.
thread_fn server(lfd: i32, mode: i64, crt: u8[], key: u8[]) {
    let ctx, ok = tls::server(crt, key, ["http/1.1"]);
    assert(ok);
    var buf: u8[>..] = [];
    buf.resize(16384, 'x');
    loop {
        let fd = http::net_accept(lfd, 0);
        guard fd >= 0 else { continue; }
        if mode == SILENT {
            while http::net_recv(fd, buf) > 0 {}
        } else if mode == DRIP_HELLO {
            var on = send_all(fd, "\x16\x03\x03\x40\x00\x02\x00\x3f\xfc");
            while on { sleep_ms(10); on = send_all(fd, "x"); }
        } else {
            let c = tls::accept(ctx);
            if requested(c, fd) {
                if mode == DRIP_HEAD {
                    var on = say(c, fd, "HTTP/1.1 200 OK\r\nX-Padding: ");
                    while on { sleep_ms(10); on = say(c, fd, "x"); }
                } else if mode == ENDLESS {
                    var on = say(c, fd, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                    while on { on = say(c, fd, buf); }
                } else if mode == LARGE {
                    say(c, fd, "HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n");
                } else {
                    say(c, fd, "HTTP/1.1 503 Busy\r\nRetry-After: 7\r\nContent-Length: 0\r\n\r\n");
                }
            }
            tls::free(c);
        }
        http::net_close(fd);
    }
}

fn start(mode: i64, crt: const u8[:], key: const u8[:]) -> u8[>..] {
    let a, ok = http::address("127.0.0.1");
    let fd = http::net_listen(a.ip, 0, 16, 0);
    assert(ok && fd >= 0);
    thread_spawn(server, fd, mode, str(crt), str(key));
    return str("https://localhost:", http::net_port(fd), "/dir");
}

fn stops(label: const u8[:], url: const u8[:], ca: const u8[:]) {
    let dir = str(resource_dir(), "serve-stop");
    let table = tls::table();
    let service, why = acme::serve(acme::Plan { directory: url, cache: dir, ca: ca, .. }, ["a.test", "b.test"], table);
    check::text(label, why, "");
    sleep_ms(400);
    check::that("  busy", !acme::stop(service, 0));
    let began = http::net_clock_ms();
    check::that("  then stopped", acme::stop(service, 5000));
    check::that("  promptly", http::net_clock_ms() - began < 1000);
    tls::free(table);
    delete_dir(dir);
}

// One GET with at most ms milliseconds for it, and all for every request:
// why it failed, and that it took from to until milliseconds.
fn asks(label: const u8[:], url: const u8[:], ca: const u8[:], ms: i64, all: i64, from: i64, until: i64) {
    let began = http::net_clock_ms();
    let failed = acme::run() {
        var io = acme::socket(ca, ms);
        defer acme::free(io);
        acme::limit(io, all);
        var r = acme::Response { .. };
        acme::exchange(io, "GET", url, "", r);
        print(label, ": ", r.status, ", Retry-After ", r.retry_after);
    };
    let took = http::net_clock_ms() - began;
    for e in failed {
        // Without the port, and OpenSSL's text, which its versions differ in.
        let at = find(e.message, "/dir: ");
        let why = if at >= 0 { e.message[at + 6..] } else { e.message[..] };
        print(label, ": ", if starts_with(why, "TLS: ") { why[..3] } else { why });
    }
    check::that("  in time", took >= from && took < until);
}

fn main() {
    var crt: u8[>..] = [];
    var key: u8[>..] = [];
    let failed = tls::run() {
        let k = tls::key_generate(tls::P256);
        crt.append(tls::self_signed(k, ["localhost"], 1));
        key.append(tls::key_pem(k));
        tls::free(k);
    };
    check::eq("errors", failed.len, 0);
    let silent = start(SILENT, crt, key);
    let hello = start(DRIP_HELLO, crt, key);
    let head = start(DRIP_HEAD, crt, key);
    let endless = start(ENDLESS, crt, key);
    let large = start(LARGE, crt, key);
    let busy = start(BUSY, crt, key);

    stops("a CA that never answers", silent, crt);
    stops("one that drips its handshake", hello, crt);
    stops("one that drips its response", head, crt);
    stops("one that's busy, between tries", busy, crt);

    asks("silent, a request's limit", silent, crt, 500, 60000, 450, 3000);
    asks("a dripping handshake", hello, crt, 500, 60000, 450, 3000);
    asks("a dripping response", head, crt, 500, 60000, 450, 3000);
    asks("silent, the limit on all", silent, crt, 60000, 500, 450, 3000);
    asks("silent, that limit alone", silent, crt, -1, 500, 450, 3000);
    asks("no time left", busy, crt, 60000, 0, 0, 1000);
    asks("an endless response", endless, crt, 60000, 60000, 0, 30000);
    asks("a large one", large, crt, 60000, 60000, 0, 3000);
    asks("a busy CA", busy, crt, 60000, 60000, 0, 3000);
    asks("  with no limit on a request", busy, crt, -1, 60000, 0, 3000);
    asks("one nobody trusts", busy, embed_file("../data/utc.pem"), 60000, 60000, 0, 3000);

    let began = http::net_clock_ms();
    let waited = acme::run() {
        var io = acme::socket(60000);
        defer acme::free(io);
        acme::limit(io, 300);
        acme::wait(io, 60);
    };
    for e in waited { print("a wait past the limit: ", e.message); }
    check::that("  in time", http::net_clock_ms() - began < 3000);
}
