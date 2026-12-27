// acme.serve's chooser, in one thread: the lane's mail reaches a worker's
// chooser at the next ClientHello. A name gets its certificate, with h2 by
// ALPN; a renewed certificate goes to new connections while an open one keeps
// its own; a client offering acme-tls/1 gets the challenge's certificate
// while it lasts; and a name with no certificate, or none sent, is refused. The
// chooser is a program's, with a certificate of its own beside the lane's. Then
// 40 names, whose certificates don't all fit the worker's box at once; and a
// worker without TLS, which gets none.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@v0.0.11";
import http from "github.com/kaitk/goose-http@v0.8.31";
import http.tls;
import acme from "../../";
import acme.serve;
import check from "../check/";

// A program's chooser: own.test's context is the program's, and every other
// name the lane's.
struct Beside { own: tls::Context }

fn http::tls_hello(c: Beside&, conn: tls::Conn) {
    if tls::server_name(conn) == "own.test" { tls::use_context(conn, c.own); } else { acme::choose(conn); }
}

fn pass(from: tls::Conn, to: tls::Conn) {
    var buf: u8[4096] = [0; 4096];
    loop {
        let n = tls::drain(from, buf);
        guard n > 0 else { break; }
        tls::feed(to, buf[..n]);
    }
}

// A handshake from a client that trusts ca, offers protocols, and sends host
// in SNI, with the chooser called at the server's HELLO; the connection pair
// stays open when both ends finish.
fn connect(base: tls::Context, chooser: Beside&, ca: const u8[:], protocols: const u8[:][:], host: const u8[:]) -> tls::Conn, tls::Conn, tls::Context {
    let cctx, ok = tls::client_trusting(ca, protocols);
    assert(ok);
    let c = tls::connect(cctx, host);
    let s = tls::accept(base);
    var cs = tls::handshake(c);
    var ss = tls::WANT_INPUT;
    for round in 10 {
        pass(c, s);
        if ss != 0 {
            ss = tls::handshake(s);
            if ss == tls::HELLO {
                http::tls_hello(chooser, s);
                ss = tls::handshake(s);
            }
        }
        guard ss != tls::FAILED else { break; }
        pass(s, c);
        if cs != 0 { cs = tls::handshake(c); }
        guard cs != tls::FAILED else { break; }
        guard cs != 0 || ss != 0 else { break; }
    }
    print(host, " offering ", protocols[0], ": ", if cs == 0 && ss == 0 { str("connected, ALPN ", tls::alpn(s)) }
          else if ss == 0 { str("the server answered with ALPN ", tls::alpn(s), ", the client refused its certificate") }
          else { str("refused") });
    return c, s, cctx;
}

fn self_signed(name: const u8[:], cert: u8[>..]&, key: u8[>..]&) {
    let failed = tls::run() {
        let k = tls::key_generate(tls::P256);
        cert.append(tls::self_signed(k, [name], 1));
        key.append(tls::key_pem(k));
        tls::free(k);
    };
    check::eq("errors", failed.len, 0);
}

fn close(c: tls::Conn, s: tls::Conn, cctx: tls::Context) {
    tls::free(c);
    tls::free(s);
    tls::free(cctx);
}

fn main() {
    var pcert: u8[>..] = [];
    var pkey:  u8[>..] = [];
    self_signed("a.test", pcert, pkey);
    let base, bok = tls::server(pcert, pkey, ["acme-tls/1"]);
    check::that("the base context, choosing", bok && tls::choose_context(base));

    let box, err = http::mail_open(64, 512);
    check::that("the worker's box", err.code == 0);
    acme::joined = box;
    var ocert: u8[>..] = [];
    var okey:  u8[>..] = [];
    self_signed("own.test", ocert, okey);
    let own, ook = tls::server(ocert, okey, ["h2", "http/1.1"]);
    var chooser = Beside { own: own };
    var seats = acme::Seats { .. };
    seats.list.push(acme::Seat { to: http::address(box, 0), .. });

    print("before any certificate:");
    let co, so, xo = connect(base, chooser, ocert, ["h2", "http/1.1"], "own.test");
    check::that("the program's own", ook && tls::peer_certificate(co) == ocert);
    close(co, so, xo);
    let c0, s0, x0 = connect(base, chooser, pcert, ["h2", "http/1.1"], "a.test");
    close(c0, s0, x0);

    var cert1: u8[>..] = [];
    var key1:  u8[>..] = [];
    self_signed("a.test", cert1, key1);
    let ctx1, ok1 = tls::server(cert1, key1, ["h2", "http/1.1"]);
    check::that("a certificate's context", ok1);
    acme::broadcast(seats, acme::CERT, ctx1, "a.test");
    tls::free(ctx1);

    print("its certificate:");
    let c1, s1, x1 = connect(base, chooser, cert1, ["h2", "http/1.1"], "a.test");
    check::that("the client got it", tls::peer_certificate(c1) == cert1);
    let c2, s2, x2 = connect(base, chooser, cert1, ["http/1.1"], "A.Test");
    check::that("by any case", tls::peer_certificate(c2) == cert1);
    close(c2, s2, x2);
    let c3, s3, x3 = connect(base, chooser, cert1, ["h2", "http/1.1"], "b.test");
    close(c3, s3, x3);

    print("renewed:");
    var cert2: u8[>..] = [];
    var key2:  u8[>..] = [];
    self_signed("a.test", cert2, key2);
    let ctx2, ok2 = tls::server(cert2, key2, ["h2", "http/1.1"]);
    acme::broadcast(seats, acme::CERT, ctx2, "a.test");
    tls::free(ctx2);
    let c4, s4, x4 = connect(base, chooser, cert2, ["h2", "http/1.1"], "a.test");
    check::that("a new connection gets the new one", tls::peer_certificate(c4) == cert2);
    close(c4, s4, x4);
    check::that("the open one goes on with the old", tls::write(c1, "ping") == 4);
    pass(c1, s1);
    var buf: u8[64] = [0; 64];
    let n = tls::read(s1, buf);
    check::that("  and its data flows", n == 4 && buf[..4] == "ping");
    close(c1, s1, x1);

    print("a challenge:");
    var ccert:  u8[>..] = [];
    var ckey:   u8[>..] = [];
    var digest: u8[32]  = [7; 32];
    let failed = tls::run() {
        let k = tls::key_generate(tls::P256);
        ccert.append(tls::challenge_certificate(k, "a.test", digest));
        ckey.append(tls::key_pem(k));
        tls::free(k);
    };
    check::eq("errors", failed.len, 0);
    let challenge: acme::Challenge = acme::Challenge.TlsAlpn01 { name: "a.test", certificate: ccert, key: ckey };
    let started = acme::run() { acme::challenge_start(seats, challenge); };
    check::eq("errors", started.len, 0);
    // A verifying client refuses the challenge's certificate, whose
    // acmeIdentifier extension is critical: the ACME server checks it itself.
    let c5, s5, x5 = connect(base, chooser, ccert, ["acme-tls/1"], "a.test");
    check::that("the validation gets the challenge's context", tls::alpn(s5) == "acme-tls/1");
    close(c5, s5, x5);
    let c6, s6, x6 = connect(base, chooser, cert2, ["h2", "http/1.1"], "a.test");
    check::that("others still get the certificate", tls::peer_certificate(c6) == cert2);
    close(c6, s6, x6);
    acme::challenge_end(seats, challenge);
    let c7, s7, x7 = connect(base, chooser, pcert, ["acme-tls/1"], "a.test");
    check::that("after the challenge, the base context's placeholder", tls::alpn(s7) == "acme-tls/1" && tls::peer_certificate(c7) == pcert);
    close(c7, s7, x7);

    check::eq("choices", acme::choices.len, 1);

    print("40 names, for a box that already holds 30 messages:");
    for i in 30 { acme::broadcast(seats, acme::CHALLENGE_END, tls::Context { .. }, "a.test"); }
    var names: u8[>..] = [];
    for i in 40 { format(names, "n", i, ".test "); }
    let ctx3, ok3 = tls::server(cert2, key2, ["h2", "http/1.1"]);
    var held: acme::Held[>..] = [];
    held.push(acme::Held { names: names, ctx: ctx3, .. });
    acme::send_all(seats, 0, held);
    check::that("they don't all fit, and the worker is behind", seats.list[0].behind);
    acme::take();
    check::that("it has some", acme::choices.len > 1 && acme::choices.len < 41);
    acme::send_all(seats, 0, held);
    acme::take();
    check::that("sent again, it has every one", !seats.list[0].behind && acme::choices.len == 41);

    print("a worker without TLS:");
    seats.list[0].tls = false;
    acme::broadcast(seats, acme::CERT, ctx3, "plain.test");
    check::that("it's mailed no certificate", !http::mail_pending(acme::joined));
    tls::free(ctx3);

    acme::leave();
    check::eq("choices once it has left", acme::choices.len, 0);
    tls::free(own);
    tls::free(base);
}
