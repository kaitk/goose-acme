// HTTP-01 alone against the fake CA: a certificate for two names, each challenge's
// key authorization served at its token while the CA checks it, and the CA
// comparing it with the account key's thumbprint; a challenge the CA finds
// invalid; and tokens that aren't base64url, which could leave the path the
// program serves them at, refused before anything is served.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@b55ecfd414ff4fc7a75abab62f3ddce43b6ab232";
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
    check::eq("key authorizations still served", site.answers.len, 0);
}

fn main() {
    let two = ["example.test", "www.example.test"];
    let s = acme::Settings { directory: fake::DIRECTORY, domains: two, disable_tlsalpn_challenge: true, .. };
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        attempt("two names", ca, site, s);
        check::eq("challenges served and ended", site.started * 10 + site.ended, 22);
    }
    let one = ["example.test"];
    let s1 = acme::Settings { directory: fake::DIRECTORY, domains: one, disable_tlsalpn_challenge: true, .. };
    {
        var site = fake::Site { .. };
        var ca = fake::ca(site);
        ca.fail_challenge = true;
        attempt("a challenge found invalid", ca, site, s1);
    }
    let tokens = [["empty", ""], ["a parent path", "../../etc/passwd"], ["a slash", "a/b"], ["a dot", "a.b"],
                  ["padding", "YQ=="], ["a space", "a b"], ["percent-encoded", "%2e%2e"], ["a query", "a?b"],
                  ["a control byte", "a\x01b"], ["a byte past ASCII", "a\xffb"]];
    for t in tokens { with_token(str("a token: ", t[0]), t[1], s1); }
    var longer: u8[>..] = [];
    push_n(longer, 'a', 257);
    with_token("a token of 257 bytes", longer, s1);
    with_token("a token of 256 bytes", longer[..256], s1);
}

fn with_token(label: const u8[:], token: const u8[:], s: acme::Settings) {
    var site = fake::Site { .. };
    var ca = fake::ca(site);
    ca.token_set = true;
    ca.token.append(token);
    attempt(label, ca, site, s);
}
