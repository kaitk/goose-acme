// Both challenge types against the fake CA: HTTP-01 first, whichever type
// succeeded before; TLS-ALPN-01, in a new order, when the CA finds HTTP-01
// invalid or doesn't offer it; no second order after any other failure; types
// disabled; one account for both orders; and how long to wait after a refusal.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@bf2d6f471fd79b9391834226e51a39e3b308cf2d";
import acme from "../../";
import check from "../check/";
import fake from "../fake/";

// An order whose CA fails challenges of the type fails, and offers only the
// type offers, either "" for none.
fn attempt(label: const u8[:], fails: const u8[:], offers: const u8[:], s: acme::Settings) {
    print(label, ":");
    var site = fake::Site { .. };
    var ca = fake::ca(site);
    ca.fail_type.append(fails);
    ca.offer_type.append(offers);
    let failed = acme::run() {
        let pem, renew = acme::certificate(ca, site, s);
        check::that("a certificate", pem.len > 0);
    };
    for e in failed { print("error: ", e.message); }
    check::eq("challenges still served", site.started - site.ended, 0);
    check::eq("accounts", ca.accounts, if ca.jwk.len > 0 { 1 } else { 0 });
    if acme::retry_after > 0 { print("again in ", acme::retry_after, " s at the soonest"); }
    check::that("an account made", acme::account_made == (ca.jwk.len > 0));
    acme::account_made = false;
}

fn main() {
    let one = ["example.test"];
    let s = acme::Settings { directory: fake::DIRECTORY, domains: one, .. };
    let no_http = acme::Settings { directory: fake::DIRECTORY, domains: one, disable_http_challenge: true, .. };
    let no_tls = acme::Settings { directory: fake::DIRECTORY, domains: one, disable_tlsalpn_challenge: true, .. };
    let neither = acme::Settings { directory: fake::DIRECTORY, domains: one, disable_http_challenge: true, disable_tlsalpn_challenge: true, .. };

    attempt("HTTP-01 invalid", "http-01", "", s);
    attempt("again, HTTP-01 still first", "", "", s);
    attempt("only HTTP-01 offered", "", "http-01", s);
    attempt("only TLS-ALPN-01 offered", "", "tls-alpn-01", s);
    attempt("HTTP-01 invalid, TLS-ALPN-01 not offered", "http-01", "http-01", s);
    attempt("HTTP-01 invalid, TLS-ALPN-01 disabled", "http-01", "", no_tls);
    attempt("TLS-ALPN-01 disabled", "", "", no_tls);
    attempt("HTTP-01 disabled", "", "", no_http);
    attempt("both disabled", "", "", neither);

    print("an order refused, with no second one:");
    var site = fake::Site { .. };
    var ca = fake::ca(site);
    ca.refuse_order = true;
    let failed = acme::run() { acme::certificate(ca, site, s); };
    for e in failed { print("error: ", e.message); }
}
