// A program that imports acme.socket and calls none of the calls that can
// fail compiles: scripts/test.sh checks it. Each such call is generic, so
// goose check doesn't take it as a root outside acme::run.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@05807d55ed493c47ff70e686040b8aac9680e09f";
import http from "github.com/kaitk/goose-http@2e41edcb1b0f717c3b00cc63fc1dbe6187587e05";
import acme from "../../";
import acme.socket;

fn main() {
    let u, ok = http::parse_url(acme::LETS_ENCRYPT);
    print(u.host, " ", ok);
}
