// acme.serve against Pebble with TLS-ALPN-01: two workers on 127.0.0.1:5001,
// where Pebble validates it, serve a certificate for each of two names, which
// the lane gets once HTTP-01, for which nothing listens on port 5002, has
// failed. A client with an open connection keeps it while the lane renews both
// certificates, which last 30 seconds, and a client that sends no name, or
// another, is refused. scripts/pebble.sh runs it.
import std;
import os;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@05807d55ed493c47ff70e686040b8aac9680e09f";
import http from "github.com/kaitk/goose-http@3bf5c0cd92f0201bc9d2088ae4c16ce6562865fb";
import http.tls;
import http.client;
import acme from "../../";
import acme.serve;
import check from "../check/";
import client from "../client/";

let PORT = 5001;

fn main() {
    let cache = client::setting("ACME_CACHE");
    let directory = client::setting("PEBBLE_DIRECTORY");
    let ca = client::minica();
    let base, no_base = acme::placeholder();
    check::text("placeholder", no_base, "");
    let table = tls::table();
    let service, why = acme::serve(acme::Plan { directory: directory, cache: cache, ca: ca, .. }, ["acme.test", "www.acme.test"], table);
    check::text("serve", why, "");
    let server = thread_spawn(client::workers, http::Config { address: "127.0.0.1", port: PORT, tls: true, workers: 2, .. }, base, table);

    let root = client::root();
    let first = client::next_leaf(PORT, root, "acme.test", "", 60);
    check::that("acme.test's certificate, its challenge answered by the workers", first.len > 0);
    let www = client::next_leaf(PORT, root, "www.acme.test", "", 60);
    check::that("www.acme.test's, a certificate of its own", www.len > 0 && www != first);
    let h2cert, h2 = client::leaf(PORT, root, "acme.test", ["h2", "http/1.1"]);
    check::text("ALPN offering h2", h2, "h2");
    let h1cert, h1 = client::leaf(PORT, root, "acme.test", ["http/1.1"]);
    check::text("ALPN offering http/1.1", h1, "http/1.1");
    for name in ["other.test", "127.0.0.1"] {
        let cert, alpn = client::leaf(PORT, root, name, ["h2", "http/1.1"]);
        check::that(str(name, ", refused"), cert.len == 0);
    }
    let done, alpn = client::leaf(PORT, root, "acme.test", ["acme-tls/1"]);
    check::that("no challenge left", done.len == 0);

    var session, trusts = http::session_trusting(root, 10000);
    session.via.append("127.0.0.1");
    let url = str("https://acme.test:", PORT, "/");
    let got, e = http::get(session, url);
    check::that("a request over it", trusts && e.code == 0 && got.status == 200 && got.body == "hello");
    let fd = session.s.fd;
    check::eq("the cache, an account and two certificates", client::files(cache), 3);

    let renewed = client::next_leaf(PORT, root, "acme.test", first, 40);
    check::that("renewed while serving", renewed.len > 0);
    check::that("the other too", client::next_leaf(PORT, root, "www.acme.test", www, 40).len > 0);
    let again, e2 = http::get(session, url);
    check::that("the open connection still answers", e2.code == 0 && again.status == 200 && session.s.fd == fd);
    http::free(session);

    http::stop();
    thread_wait(server);
    check::that("stopped", acme::stop(service, 2000));
    tls::free(table);
    tls::free(base);
}
