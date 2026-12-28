// Stopping acme.serve during an order from Pebble, whose HTTP-01 check reaches
// a port that accepts and never answers, so that the order waits on it. After
// AFTER_MS milliseconds: with STOP_MS=0, the stop returns false, and main
// returns at once while the lane still works; with more, it returns true, soon,
// and the challenge is closed. scripts/pebble.sh runs it, the first many times.
import std;
import os;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@bf2d6f471fd79b9391834226e51a39e3b308cf2d";
import http from "github.com/kaitk/goose-http@ebaf7e5746b363c35f2c405aa1518a08b13b5cef";
import http.tls;
import acme from "../../";
import acme.serve;
import check from "../check/";
import client from "../client/";

fn number(name: const u8[:]) -> i64 {
    let n, ok = parse_int(client::setting(name));
    assert(ok);
    return n;
}

fn main() {
    let cache = client::setting("ACME_CACHE");
    let directory = client::setting("PEBBLE_DIRECTORY");
    let ca = client::minica();
    let ms = number("STOP_MS");
    let a, ok = http::address("127.0.0.1");
    let lfd = http::net_listen(a.ip, 5002, 16, 0);
    check::that("a port that never answers", ok && lfd >= 0);
    let table = tls::table();
    let service, why = acme::serve(acme::Plan { directory: directory, cache: cache, ca: ca, .. }, ["acme.test", "www.acme.test"], table);
    check::text("serve", why, "");
    sleep_ms(number("AFTER_MS"));
    let began = http::net_clock_ms();
    let stopped = acme::stop(service, ms);
    check::that(if ms == 0 { "busy" } else { "stopped" }, stopped == (ms > 0));
    check::that("promptly", http::net_clock_ms() - began < 1000);
    if stopped { tls::free(table); }
}
