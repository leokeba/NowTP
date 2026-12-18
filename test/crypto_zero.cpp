// NowTP - transport protocol over ESP-NOW
// SPDX-License-Identifier: MIT
// valgrind harness for crypto's degenerate-length paths, extended from
// test/hkdf_zero.cpp (the same pattern: no behaviour change, a regression
// guard — valgrind only flags *use* of uninitialised values, so these cases
// catch future code that consumes uninitialised stack, not the current code).
// Cases so far: sha256 with len 0. Run:
//   docker run --rm -v <task dir>:<task dir> debian:bookworm sh -c \
//     'apt-get update -qq && apt-get install -y -qq valgrind g++ && \
//      g++ -std=c++11 -O0 -g -I<task dir>/NowTP/src <task dir>/NowTP/test/crypto_zero.cpp \
//        <task dir>/NowTP/src/nowtp/crypto.cpp -o <task dir>/build-crypto-zero/crypto_zero && \
//      valgrind --error-exitcode=9 --track-origins=yes <task dir>/build-crypto-zero/crypto_zero'
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "nowtp/crypto.h"

// Scenario: sha256(data, 0, out) — the empty-input path of the one-shot hash.
// update() with len 0 skips its loop and finish() pads from the reset state;
// no stack byte outside out may be consumed. len 0 means "hash nothing", not
// "write nothing": out must get the empty-string digest, which must equal the
// incremental Sha256's result for the same empty input (no magic constants).
static int case_sha256_len_zero() {
    const uint8_t data[4] = {0x01, 0x02, 0x03, 0x04};
    uint8_t out[nowtp::crypto::kSha256Size];
    uint8_t want[nowtp::crypto::kSha256Size];
    nowtp::crypto::Sha256 s;  // empty input: reset then finish
    s.finish(want);
    nowtp::crypto::sha256(data, 0, out);
    if (std::memcmp(out, want, sizeof(out)) != 0) {
        std::printf("FAIL: sha256(data, 0) != incremental empty digest\n");
        return 1;
    }
    return 0;
}

int main() {
    if (case_sha256_len_zero() != 0) return 1;
    std::printf("ok\n");
    return 0;
}
