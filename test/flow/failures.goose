// The flow's failures against the fake CA: nonces refused as bad and retried,
// a challenge the CA finds invalid, an order the CA refuses, a rate limit, an
// order that turns ready late, a CA that can't be reached, members longer than
// the flow keeps, no domains, a cached certificate and an account key that
// can't be read, and an authorization for a name nobody asked for.
import std;
import os;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@bf2d6f471fd79b9391834226e51a39e3b308cf2d";
import acme from "../../";
import check from "../check/";
import fake from "../fake/";

fn attempt(label: const u8[:], ca: fake::Ca&, site: fake::Site&, s: acme::Settings) {
    print(label, ":");
    let failed = acme::run() {
        let pem, renew = acme::certificate(ca, site, s);
        check::that("a certificate", pem.len > 0);
    };
    for e in failed { print("error: ", e.message); }
    check::eq("challenges still served", site.started - site.ended, 0);
}

fn main() {
    let one = ["example.test"];
    let s = acme::Settings { directory: fake::DIRECTORY, domains: one, .. };
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.authorized = true;
        ca.bad_nonces = 2;
        attempt("two nonces refused, then taken", ca, site, s);
    }
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.authorized = true;
        ca.bad_nonces = 3;
        attempt("three nonces refused", ca, site, s);
    }
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.fail_challenge = true;
        attempt("a challenge found invalid", ca, site, s);
    }
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.refuse_order = true;
        attempt("an order refused", ca, site, s);
    }
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.limited = 7200;
        attempt("a rate limit", ca, site, s);
        check::eq("its Retry-After", acme::retry_after, 7200);
        ca.limited = 0;
        ca.authorized = true;
        ca.order_lag = 2;
        attempt("an order pending for a while after its authorizations are valid", ca, site, s);
        check::eq("no Retry-After", acme::retry_after, 0);
    }
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        attempt("no CA there", ca, site, acme::Settings { directory: "https://elsewhere.test/dir", domains: one, .. });
        attempt("no domains", ca, site, acme::Settings { directory: fake::DIRECTORY, .. });
    }
    for member in ["newNonce", "newOrder", "finalize", "value", "url", "token", "status", "certificate"] {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.authorized = member == "certificate";
        ca.long.append(member);
        attempt(str("a ", member, " of over 2,000 bytes"), ca, site, s);
    }
    {
        let dir = str(resource_dir(), "flow-failures-cache");
        var names: u8[>..] = [];
        if list_dir(dir, names) {
            each_split(names, '\n') { if it.len > 0 { delete_file(str(dir, "/", it)); } };
            delete_dir(dir);
        }
        let cached = acme::Settings { directory: fake::DIRECTORY, domains: one, cache: dir, .. };
        make_dir(dir);
        let path = acme::cache_path(dir, "cert", one, fake::DIRECTORY);
        write_file(path, "-----BEGIN PRIVATE KEY-----\nnot base64\n-----END PRIVATE KEY-----\n");
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.authorized = true;
        let failed = acme::run() {
            let none, zero = acme::cached(cached);
            check::eq("a cached file that can't be read", none.len, 0);
        };
        check::eq("errors", failed.len, 0);
        attempt("ordered in its place", ca, site, cached);
        let failed2 = acme::run() {
            let pem, renew = acme::cached(cached);
            check::that("and cached", pem.len > 0);
        };
        check::eq("errors", failed2.len, 0);
        delete_file(path);
        write_file(acme::cache_path(dir, "account", [], fake::DIRECTORY), "not a key");
        acme::account_made = false;
        attempt("an account key that can't be read, replaced", ca, site, cached);
        check::that("a new account", acme::account_made && ca.accounts == 2);
        check::text("its terms", acme::terms, "https://ca.test/terms");
    }
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.stray = true;
        attempt("an authorization for another name", ca, site, s);
        check::eq("challenges served", site.started, 0);
    }
}
