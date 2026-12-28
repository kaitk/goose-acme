// acme::placeholder's context under QUIC, with RFC 9001's ClientHello (Appendix
// A.2), which names example.com and offers the ALPN protocol "alpn": moved to
// the context the table has for the name, the handshake goes on with that one's
// protocols; left on the placeholder, it fails; and refused, the client gets
// unrecognized_name.
import std;
import hash from "github.com/kaitk/goose-hash@v0.0.10";
import tls from "github.com/kaitk/goose-tls@05807d55ed493c47ff70e686040b8aac9680e09f";
import http from "github.com/kaitk/goose-http@2e41edcb1b0f717c3b00cc63fc1dbe6187587e05";
import http.tls;
import acme from "../../";
import acme.serve;
import check from "../check/";

let DCID = "\x83\x94\xc8\xf0\x3e\x51\x57\x08";
let HELLO = "\x01\x00\x00\xed\x03\x03\xeb\xf8\xfa\x56\xf1\x29\x39\xb9\x58\x4a\x38\x96\x47\x2e\xc4\x0b\xb8\x63\xcf\xd3\xe8\x68\x04\xfe\x3a\x47\xf0\x6a\x2b\x69\x48\x4c\x00\x00\x04\x13\x01\x13\x02\x01\x00\x00\xc0\x00\x00\x00\x10\x00\x0e\x00\x00\x0b\x65\x78\x61\x6d\x70\x6c\x65\x2e\x63\x6f\x6d\xff\x01\x00\x01\x00\x00\x0a\x00\x08\x00\x06\x00\x1d\x00\x17\x00\x18\x00\x10\x00\x07\x00\x05\x04\x61\x6c\x70\x6e\x00\x05\x00\x05\x01\x00\x00\x00\x00\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20\x93\x70\xb2\xc9\xca\xa4\x7f\xba\xba\xf4\x55\x9f\xed\xba\x75\x3d\xe1\x71\xfa\x71\xf5\x0f\x1c\xe1\x5d\x43\xe9\x94\xec\x74\xd7\x48\x00\x2b\x00\x03\x02\x03\x04\x00\x0d\x00\x10\x00\x0e\x04\x03\x05\x03\x06\x03\x02\x03\x08\x04\x08\x05\x08\x06\x00\x2d\x00\x02\x01\x01\x00\x1c\x00\x02\x40\x01\x00\x39\x00\x32\x04\x08\xff\xff\xff\xff\xff\xff\xff\xff\x05\x04\x80\x00\xff\xff\x07\x04\x80\x00\xff\xff\x08\x01\x10\x01\x04\x80\x00\x75\x30\x09\x01\x10\x0f\x08\x83\x94\xc8\xf0\x3e\x51\x57\x08\x06\x04\x80\x00\xff\xff";

fn paused(base: tls::Context) -> tls::Conn {
    let c = tls::quic_accept(base, DCID, "");
    check::that("  paused at its ClientHello", tls::ok(c) && tls::quic_crypto(c, tls::QUIC_INITIAL, HELLO) == tls::HELLO);
    return c;
}

fn main() {
    let base, why = acme::placeholder();
    check::text("placeholder", why, "");
    let table = tls::table();
    var pem: u8[>..] = [];
    let failed = tls::run() {
        let k = tls::key_generate(tls::P256);
        format(pem, tls::key_pem(k), "\n", tls::self_signed(k, ["example.com"], 1));
        tls::free(k);
    };
    check::eq("errors", failed.len, 0);

    print("no certificate yet:");
    let refused = paused(base);
    check::that("  nothing to choose", !tls::choose(table, refused));
    tls::refuse(refused);
    check::eq("  refused, the alert", tls::quic_alert(refused), 112);
    tls::free(refused);

    print("with one, as the lane sets it:");
    let unset = acme::run() { acme::publish(table, "example.com", pem, "h3\nalpn\n"); };
    check::eq("  errors", unset.len, 0);
    let moved = paused(base);
    check::that("  chosen", tls::choose(table, moved));
    var out: u8[>..] = [];
    check::that("  the handshake goes on", tls::quic_crypto(moved, tls::QUIC_INITIAL, "") != tls::FAILED);
    check::that("  with a ServerHello", tls::quic_take(moved, out) == tls::QUIC_INITIAL && out.len > 0);
    check::text("  and the ALPN protocol", tls::alpn(moved), "alpn");
    tls::free(moved);

    print("neither moved nor refused:");
    let left = paused(base);
    check::that("  fails", tls::quic_crypto(left, tls::QUIC_INITIAL, "") == tls::FAILED);
    tls::free(left);
    tls::free(table);
    tls::free(base);
}
