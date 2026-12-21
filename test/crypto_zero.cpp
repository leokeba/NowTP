// NowTP - transport protocol over ESP-NOW
// SPDX-License-Identifier: MIT
// valgrind harness for crypto's degenerate-length paths (no behaviour
// change, a regression guard — valgrind only flags *use* of uninitialised
// values, so these cases catch future code that consumes uninitialised
// stack, not the current code).
// Cases: sha256 with len 0, hmacSha256 with keyLen 0 and with dataLen 0,
// hkdf with saltLen 0, with infoLen 0, and with outLen 0,
// Sha256::update with empty chunks.
// Run:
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

// Scenario: hmacSha256(key, 0, data, len, out) — the empty-key path of the
// HMAC constructor: keyLen 0 takes neither the hash branch (keyLen > 64) nor
// the copy branch (keyLen > 0), so k stays all zero from its memset and the
// RFC 2104 zero-padded key applies. The key bytes must not be read (the
// pointer is passed with length 0). Reference: an explicit 64-byte zero key
// gives the same digest.
static int case_hmac_key_len_zero() {
    const uint8_t key[8] = {0x0b};
    const uint8_t data[16] = {0xcd};
    const uint8_t zeroKey[64] = {0};  // RFC 2104 pads a shorter key with zeros to the block size
    uint8_t out[nowtp::crypto::kSha256Size];
    uint8_t want[nowtp::crypto::kSha256Size];
    nowtp::crypto::hmacSha256(zeroKey, sizeof(zeroKey), data, sizeof(data), want);
    nowtp::crypto::hmacSha256(key, 0, data, sizeof(data), out);
    if (std::memcmp(out, want, sizeof(out)) != 0) {
        std::printf("FAIL: hmacSha256(key, 0) != HMAC with an explicit zero key\n");
        return 1;
    }
    return 0;
}

// Scenario: hmacSha256(key, keyLen, data, 0, out) — the empty-data path.
// The constructor already pre-loaded the ipad into inner_, so update(data, 0)
// skips its loop and finish() pads from that state. Reference: an incremental
// HmacSha256 constructed the same way and finished without any update.
static int case_hmac_data_len_zero() {
    const uint8_t key[8] = {0x0b};
    const uint8_t data[16] = {0xcd};
    uint8_t out[nowtp::crypto::kSha256Size];
    uint8_t want[nowtp::crypto::kSha256Size];
    nowtp::crypto::HmacSha256 h(key, sizeof(key));  // no update(): the empty-data path
    h.finish(want);
    nowtp::crypto::hmacSha256(key, sizeof(key), data, 0, out);
    if (std::memcmp(out, want, sizeof(out)) != 0) {
        std::printf("FAIL: hmacSha256(..., data, 0) != HMAC finished without an update\n");
        return 1;
    }
    return 0;
}

// Scenario: hkdf with saltLen 0 — RFC 5869 says a missing salt is a string
// of HashLen zeros; the code substitutes a zeroed 32-byte salt. The case
// checks the derivation equals one with an explicit 32-byte zero salt.
static int case_hkdf_salt_len_zero() {
    const uint8_t ikm[32] = {0x0c};
    const uint8_t info[4] = {'i', 'n', 'f', 'o'};
    const uint8_t zeroSalt[32] = {0};  // RFC 5869: absent salt = HashLen zeros
    uint8_t out[48];
    uint8_t want[48];
    nowtp::crypto::hkdf(zeroSalt, sizeof(zeroSalt), ikm, sizeof(ikm), info, sizeof(info), want, sizeof(want));
    nowtp::crypto::hkdf(zeroSalt, 0, ikm, sizeof(ikm), info, sizeof(info), out, sizeof(out));
    if (std::memcmp(out, want, sizeof(out)) != 0) {
        std::printf("FAIL: hkdf(salt, 0) != hkdf with an explicit zero salt\n");
        return 1;
    }
    return 0;
}

// Scenario: hkdf with infoLen 0 — the expand loop still runs and HMACs an
// empty info concatenation. Reference: the RFC 5869 expand step built by hand
// from the public HmacSha256 (T(1) = HMAC(prk, info || 0x01) with empty info,
// T(2) = HMAC(prk, T(1) || info || 0x02)), not from hkdf itself.
static int case_hkdf_info_len_zero() {
    const uint8_t salt[13] = {0x0b};
    const uint8_t ikm[22] = {0x0c};
    uint8_t out[48];
    uint8_t want[48];
    const uint8_t emptyInfo[1] = {0};  // passed with length 0
    // RFC 5869 by hand: prk = HMAC(salt, ikm); T(1) = HMAC(prk, info||0x01),
    // T(2) = HMAC(prk, T(1)||info||0x02), with info empty.
    uint8_t prk[nowtp::crypto::kSha256Size];
    nowtp::crypto::hmacSha256(salt, sizeof(salt), ikm, sizeof(ikm), prk);
    uint8_t counter = 1;
    uint8_t t1[nowtp::crypto::kSha256Size];
    nowtp::crypto::HmacSha256 h1(prk, sizeof(prk));
    h1.update(emptyInfo, 0);  // empty info
    h1.update(&counter, 1);
    h1.finish(t1);
    std::memcpy(want, t1, sizeof(t1));
    counter = 2;
    uint8_t t2[nowtp::crypto::kSha256Size];
    nowtp::crypto::HmacSha256 h2(prk, sizeof(prk));
    h2.update(t1, sizeof(t1));
    h2.update(emptyInfo, 0);  // empty info
    h2.update(&counter, 1);
    h2.finish(t2);
    std::memcpy(want + sizeof(t1), t2, sizeof(want) - sizeof(t1));  // the 48 bytes end inside T(2)
    nowtp::crypto::hkdf(salt, sizeof(salt), ikm, sizeof(ikm), emptyInfo, 0, out, sizeof(out));
    if (std::memcmp(out, want, sizeof(out)) != 0) {
        std::printf("FAIL: hkdf(info, 0) != the RFC 5869 expand step by hand\n");
        return 1;
    }
    return 0;
}

// Scenario: Sha256 incremental update with empty chunks — update(data, 0)
// adds 0 to total_ and skips its loop; the block buffer and padding in
// finish() must be unaffected by the interleaved empty calls. Reference: the
// one-shot sha256 of the same bytes.
static int case_sha256_empty_chunks() {
    const uint8_t data[70] = {0xAB};  // crosses one 64-byte block boundary
    uint8_t out[nowtp::crypto::kSha256Size];
    uint8_t want[nowtp::crypto::kSha256Size];
    nowtp::crypto::sha256(data, sizeof(data), want);
    nowtp::crypto::Sha256 s;
    s.update(data, 0);            // before anything
    s.update(data, 30);           // partial block
    s.update(data + 30, 0);       // between chunks
    s.update(data + 30, 34);      // completes the first block
    s.update(data + 64, 0);       // at a block boundary
    s.update(data + 64, 6);       // remainder
    s.update(data + 64, 0);       // before finish()'s padding
    s.finish(out);
    if (std::memcmp(out, want, sizeof(out)) != 0) {
        std::printf("FAIL: interleaved empty updates changed the digest\n");
        return 1;
    }
    return 0;
}

// Scenario: hkdf with outLen 0 — the counter loop is skipped, so `t` in
// hkdf is only written inside the loop and the trailing wipe(t, sizeof(t))
// touches bytes that were never initialised. t is zero-initialised
// (crypto.cpp), which makes the path unambiguous; no dynamic checker can
// tell the two states apart (wipe overwrites t without consuming its
// value, so valgrind reports 0 errors either way). The case pins the
// observable contract: the call returns and writes nothing.
static int case_hkdf_out_len_zero() {
    const uint8_t salt[32] = {0x0b};
    const uint8_t ikm[32] = {0x0c};
    const uint8_t info[4] = {'i', 'n', 'f', 'o'};
    uint8_t out[8];
    std::memset(out, 0xEE, sizeof(out));
    nowtp::crypto::hkdf(salt, sizeof(salt), ikm, sizeof(ikm), info, sizeof(info), out, 0);
    for (size_t i = 0; i < sizeof(out); ++i) {
        if (out[i] != 0xEE) {
            std::printf("FAIL: hkdf(..., out, 0) wrote out[%zu] = %02x\n", i, out[i]);
            return 1;
        }
    }
    return 0;
}

int main() {
    if (case_sha256_len_zero() != 0) return 1;
    if (case_hmac_key_len_zero() != 0) return 1;
    if (case_hmac_data_len_zero() != 0) return 1;
    if (case_hkdf_salt_len_zero() != 0) return 1;
    if (case_hkdf_info_len_zero() != 0) return 1;
    if (case_sha256_empty_chunks() != 0) return 1;
    if (case_hkdf_out_len_zero() != 0) return 1;
    std::printf("ok\n");
    return 0;
}
