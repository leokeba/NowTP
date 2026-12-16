// NowTP - transport protocol over ESP-NOW
// SPDX-License-Identifier: MIT
// valgrind harness for crypto::hkdf with outLen == 0 (the degenerate path):
// `t` in hkdf is only written inside the counter loop, so with outLen == 0
// the loop is skipped and the trailing wipe(t, sizeof(t)) touches stack
// bytes that were never initialised. t is now zero-initialised (crypto.cpp),
// which makes the path unambiguous. Note: no dynamic checker can tell the
// two states apart — wipe overwrites t without consuming its value, so
// valgrind reports 0 errors both before and after the fix (verified with
// cppcheck 2.10 and 2.24-dev too, and the card's expected report at
// crypto.cpp:268 does not reproduce). The harness pins the observable
// contract: the degenerate call returns and writes nothing, and valgrind
// sees no uninitialised value, no leak. Run:
//   docker run --rm -v <task dir>:<task dir> debian:bookworm sh -c \
//     'apt-get update -qq && apt-get install -y -qq valgrind g++ && \
//      g++ -std=c++11 -O0 -g -I<task dir>/NowTP/src <task dir>/NowTP/test/hkdf_zero.cpp \
//        <task dir>/NowTP/src/nowtp/crypto.cpp -o <task dir>/build-hkdf-zero/hkdf_zero && \
//      valgrind --error-exitcode=9 --track-origins=yes <task dir>/build-hkdf-zero/hkdf_zero'
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "nowtp/crypto.h"

int main() {
    const uint8_t salt[32] = {0x0b};
    const uint8_t ikm[32] = {0x0c};
    const uint8_t info[4] = {'i', 'n', 'f', 'o'};
    uint8_t out[8];
    std::memset(out, 0xEE, sizeof(out));
    nowtp::crypto::hkdf(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), out, 0);
    for (size_t i = 0; i < sizeof(out); ++i) {
        if (out[i] != 0xEE) {
            std::printf("FAIL: out[%zu] = %02x\n", i, out[i]);
            return 1;
        }
    }
    std::printf("ok\n");
    return 0;
}
