// What acme.serve's lane, the thread that orders, shares with the program's
// other threads: a request to stop, its end, and the HTTP-01 challenge that is
// open. Goose's globals are a thread's own, so C holds it (shim/lane.c), and a
// Lane is a handle to it, flat, so it crosses thread_spawn.
//
// One challenge is enough: the lane answers one authorization at a time.
namespace acme;

import std;

struct Lane { id: i64 = 0 }

// What a key authorization may take: a token of up to 256 bytes, a dot, and
// the 43-byte thumbprint.
let MAX_KEY_AUTHORIZATION = 320;

extern fn lane_new_c() -> i64 = "ga_lane_new";
extern fn lane_free_c(id: i64) = "ga_lane_free";
extern fn lane_wait_c(id: i64, ms: i64) -> bool = "ga_lane_wait";
extern fn lane_end_c(id: i64) = "ga_lane_end";
extern fn lane_stop_c(id: i64, ms: i64) -> bool = "ga_lane_stop";
extern fn lane_challenge_c(id: i64, text: const u8[:], token_len: i64) -> bool = "ga_lane_challenge";
extern fn lane_answer_c(id: i64, token: const u8[:], out: u8[:]) -> i64 = "ga_lane_answer";

fn ok(l: Lane) -> bool { l.id != 0 }

// Whether l has been asked to stop, waiting up to ms milliseconds for it.
fn stopping(l: Lane, ms: i64 = 0) -> bool { lane_wait_c(l.id, ms) }
