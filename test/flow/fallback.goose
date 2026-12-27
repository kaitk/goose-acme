// Both challenge types against the fake CA: the other one, in a new order,
// when the CA finds the first invalid or doesn't offer it; the type that
// succeeded tried first the next time; no second order after any other
// failure; types disabled; one account for both orders; and how long to wait
// after a refusal.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@v0.0.11";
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
    print("next, ", if acme::preferred_challenge == acme::HTTP_01 { "HTTP-01" } else { "TLS-ALPN-01" }, " first");
}

fn main() {
    let one = ["example.test"];
    let s = acme::Settings { directory: fake::DIRECTORY, domains: one, .. };
    let no_http = acme::Settings { directory: fake::DIRECTORY, domains: one, disable_http_challenge: true, .. };
    let no_tls = acme::Settings { directory: fake::DIRECTORY, domains: one, disable_tlsalpn_challenge: true, .. };
    let neither = acme::Settings { directory: fake::DIRECTORY, domains: one, disable_http_challenge: true, disable_tlsalpn_challenge: true, .. };

    attempt("TLS-ALPN-01 invalid", "tls-alpn-01", "", s);
    attempt("again, HTTP-01 first", "tls-alpn-01", "", s);
    attempt("HTTP-01 invalid", "http-01", "", s);
    attempt("only HTTP-01 offered", "", "http-01", s);
    attempt("only TLS-ALPN-01 offered", "", "tls-alpn-01", s);
    attempt("TLS-ALPN-01 invalid, HTTP-01 not offered", "tls-alpn-01", "tls-alpn-01", s);
    attempt("TLS-ALPN-01 invalid, HTTP-01 disabled", "tls-alpn-01", "", no_http);
    attempt("TLS-ALPN-01 disabled", "", "", no_tls);
    attempt("HTTP-01 preferred, but disabled", "", "", no_http);
    attempt("both disabled", "", "", neither);

    print("an order refused, with no second one:");
    var site = fake::Site { .. };
    var ca = fake::ca(site);
    ca.refuse_order = true;
    let failed = acme::run() { acme::certificate(ca, site, s); };
    for e in failed { print("error: ", e.message); }
}
