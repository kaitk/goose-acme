// acme.serve against Pebble with HTTP-01: a thread of its own answers the
// challenges on 127.0.0.1:5002, where Pebble validates them, through
// acme::answer, while a worker serves the certificates on port 5003. Nothing
// listens on 5001, as behind a proxy that ends TLS. bad.test, the first name,
// has no address, so its orders fail, and the others get their certificates.
//
// scripts/pebble.sh runs it twice with one cache: with RESTART=1 and Pebble
// stopped, the certificates kept are served as soon as serve returns.
import std;
import os;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@05807d55ed493c47ff70e686040b8aac9680e09f";
import http from "github.com/kaitk/goose-http@2e41edcb1b0f717c3b00cc63fc1dbe6187587e05";
import http.tls;
import http.client;
import acme from "../../";
import acme.serve;
import check from "../check/";
import client from "../client/";

let PLAIN = 5002;
let TLS = 5003;

thread_fn plain(cfg: http::Config, service: acme::Service) {
    let e = http::serve_epoll(cfg, false) { ev, st, out =>
        if ev.kind == http::REQUEST && !acme::answer(service, ev.req, out) {
            http::respond(out, 404, "text/plain", "the program's");
        }
    };
    http::report(e);
}

// The status and body of a GET of path on the plain port.
fn get(path: const u8[:]) -> u8[>..] {
    var session = http::session(5000);
    let got, e = http::get(session, str("http://127.0.0.1:", PLAIN, path));
    http::free(session);
    guard e.code == 0 else { return str("error ", e.call, " ", e.code); }
    return str(got.status, " ", got.body);
}

fn main() {
    var again: u8[>..] = [];
    let restart = env("RESTART", again);
    let cache = client::setting("ACME_CACHE");
    let directory = client::setting("PEBBLE_DIRECTORY");
    let ca = client::minica();
    let base, no_base = acme::placeholder();
    check::text("placeholder", no_base, "");
    let table = tls::table();
    let service, why = acme::serve(acme::Plan { directory: directory, cache: cache, ca: ca, .. },
                                   ["bad.test", "acme.test", "www.acme.test"], table);
    check::text("serve", why, "");
    let port80 = thread_spawn(plain, http::Config { address: "127.0.0.1", port: PLAIN, workers: 1, .. }, service);
    let server = thread_spawn(client::workers, http::Config { address: "127.0.0.1", port: TLS, tls: true, workers: 1, .. }, base, table);

    // Pebble's root is a new one each time it starts, so the first run keeps it.
    let kept = str(cache, "-root.pem");
    var root: u8[>..] = [];
    if restart { read_file(kept, root); } else { root.append(client::root()); write_file(kept, root); }
    let first = client::next_leaf(TLS, root, "acme.test", "", if restart { 2 } else { 60 });
    check::that("acme.test's certificate", first.len > 0);
    let www = client::next_leaf(TLS, root, "www.acme.test", "", if restart { 2 } else { 60 });
    check::that("www.acme.test's own", www.len > 0 && www != first);
    let bad, alpn = client::leaf(TLS, root, "bad.test", ["http/1.1"]);
    check::that("bad.test, refused", bad.len == 0);
    check::text("the plain port's other paths", get("/"), "404 the program's");
    check::text("a token with no challenge", get("/.well-known/acme-challenge/nothing"), "404 the program's");
    check::eq("the cache, an account and two certificates", client::files(cache), 3);

    http::stop();
    thread_wait(server);
    thread_wait(port80);
    check::that("stopped", acme::stop(service, 2000));
    tls::free(table);
    tls::free(base);
}
