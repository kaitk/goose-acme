// acme.serve started again with its CA down: the cached certificates are in the
// table when serve returns, each under its own name. One that's corrupt, has
// expired, doesn't match its key, or is for another name isn't used, and
// stops neither the start nor the others: the lane tries for a new one for
// each, and logs why it fails (test/expected/cached.stderr). Then connections
// from acme::placeholder's context, chosen over TCP, and one refused for each
// name without a certificate and for none.
import std;
import os;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@b55ecfd414ff4fc7a75abab62f3ddce43b6ab232";
import http from "github.com/kaitk/goose-http@08dc25822a9d268920d6f2a0be798803655bbc09";
import http.tls;
import acme from "../../";
import acme.serve;
import check from "../check/";

extern fn mode_c(path: const u8[:]) -> i64 = "ga_mode";

// Nothing listens on port 1.
let DIRECTORY = "https://127.0.0.1:1/dir";

// A key and a self-signed certificate for name, valid for days, as the cache
// keeps them.
fn made(name: const u8[:], days: i64) -> u8[>..] {
    var pem: u8[>..] = [];
    let failed = tls::run() {
        let k = tls::key_generate(tls::P256);
        format(pem, tls::key_pem(k), "\n", tls::self_signed(k, [name], days));
        tls::free(k);
    };
    assert(failed.len == 0);
    return pem;
}

fn pass(from: tls::Conn, to: tls::Conn) {
    var buf: u8[4096] = [0; 4096];
    loop {
        let n = tls::drain(from, buf);
        guard n > 0 else { break; }
        tls::feed(to, buf[..n]);
    }
}

// What a client that trusts ca and sends host in SNI, unless it's an address,
// gets from a server that chooses from table, as a worker does.
fn visit(base: tls::Context, table: tls::Table, ca: const u8[:], host: const u8[:]) {
    let cctx, ok = tls::client_trusting(ca, ["h2", "http/1.1"]);
    assert(ok);
    let c = tls::connect(cctx, host);
    let s = tls::accept(base);
    tls::handshake(c);
    pass(c, s);
    assert(tls::handshake(s) == tls::HELLO);
    if !tls::choose(table, s) { tls::refuse(s); }
    var cs = tls::WANT_INPUT;
    for round in 4 {
        tls::handshake(s);
        pass(s, c);
        cs = tls::handshake(c);
        pass(c, s);
    }
    let got: u8[>..] = if cs == 0 { str("its certificate ", tls::peer_certificate(c) == ca, ", ALPN ", tls::alpn(s)) } else { str("refused") };
    print("  ", host, ": ", got);
    tls::free(c);
    tls::free(s);
    tls::free(cctx);
}

fn main() {
    let dir = str(resource_dir(), "serve-cached/data/acme");
    let names = ["good.test", "corrupt.test", "expired.test", "mismatched.test", "other.test", "none.test", "fine.test"];
    var files: u8[>..] = [];
    if list_dir(dir, files) { each_split(files, '\n') { if it.len > 0 { delete_file(str(dir, "/", it)); } }; }
    let opened = acme::run() { acme::cache_open(dir); };
    check::eq("errors making a directory and those above it", opened.len, 0);
    let good = made("good.test", 30);
    let fine = made("fine.test", 30);
    let expired = embed_file("../data/expired.pem");
    let mismatched = made("mismatched.test", 30);
    for name in names {
        let path = acme::cache_path(dir, "cert", [name], DIRECTORY);
        if name == "good.test" { write_file(path, good); }
        if name == "fine.test" { write_file(path, fine); }
        if name == "corrupt.test" { write_file(path, "-----BEGIN PRIVATE KEY-----\nnot base64\n"); }
        if name == "expired.test" { write_file(path, expired); }
        if name == "mismatched.test" { write_file(path, str(acme::key_of(good), "\n", acme::chain_of(mismatched))); }
        if name == "other.test" { write_file(path, good); }
    }
    write_file(acme::cache_path(dir, "account", [], DIRECTORY), "not a key");

    let base, no_base = acme::placeholder();
    check::text("placeholder", no_base, "");
    let table = tls::table();
    let service, why = acme::serve(acme::Plan { directory: DIRECTORY, cache: dir, .. }, names, table);
    check::text("serve", why, "");
    print("as it returns:");
    visit(base, table, acme::chain_of(good), "good.test");
    visit(base, table, acme::chain_of(fine), "fine.test");
    visit(base, table, acme::chain_of(mismatched), "mismatched.test");
    visit(base, table, acme::chain_of(good), "other.test");
    visit(base, table, acme::chain_of(expired), "expired.test");
    visit(base, table, acme::chain_of(good), "none.test");
    visit(base, table, acme::chain_of(good), "127.0.0.1");
    check::eq("the directory's mode", mode_c(dir), 7 * 64);
    check::eq("a certificate's", mode_c(acme::cache_path(dir, "cert", ["good.test"], DIRECTORY)), 6 * 64);

    // Every name's try has failed by now, a refused connection each.
    sleep_ms(1500);
    check::that("stopped", acme::stop(service, 1000));
    visit(base, table, acme::chain_of(good), "good.test");
    tls::free(table);
    tls::free(base);
}
