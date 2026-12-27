// How long acme.serve's lane waits after each failure in a row, and a plan
// that doesn't say how many workers there are, which it refuses.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@v0.0.11";
import http from "github.com/kaitk/goose-http@v0.8.31";
import http.tls;
import acme from "../../";
import acme.serve;

fn waits(label: const u8[:], least: i64) {
    var out: u8[>..] = [];
    for i in 9 { format(out, " ", acme::retry_wait(i + 1, least)); }
    print(label, ":", out);
}

fn main() {
    waits("a CA that can't be reached", 0);
    waits("a challenge refused", acme::REFUSED_WAIT);
    waits("a Retry-After of two hours", 7200);
    waits("a Retry-After of ten days", 864000);

    var plan = acme::Plan { .. };
    plan.directory.append("https://ca.test/dir");
    var certificates: u8[>..] = [];
    acme::plan_certificate(certificates, ["example.test"]);
    let service, err = acme::serve(plan, certificates);
    print("no workers: ", err);
}
