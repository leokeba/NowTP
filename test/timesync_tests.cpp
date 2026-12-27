// Host-side tests for the NowTP protocol engine: time synchronization.

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "heap_limit.h"

#include "nowtp/channel.h"
#include "nowtp/crypto.h"
#include "nowtp/diagnostics.h"
#include "nowtp/credit_book.h"
#include "nowtp/discovery.h"
#include "nowtp/duplicate_filter.h"
#include "nowtp/engine.h"
#include "nowtp/frame_sizes.h"
#include "nowtp/link_monitor.h"
#include "nowtp/peer_table.h"
#include "nowtp/security.h"
#include "nowtp/send_tracker.h"
#include "nowtp/stream.h"
#include "nowtp/table.h"
#include "nowtp/timesync.h"
#include "nowtp/wire.h"
#include "sim.h"

using namespace nowtp;

#include "harness.h"
#include "helpers.h"

namespace {

// The simulator timestamps frames to the millisecond, so an estimate is off by
// up to about a millisecond per hop (well under that on hardware). A step or an
// error beyond these would be a reference change that lost the network time
// (which would be seconds: another node's uptime).
constexpr int64_t kHopUs = 1500;
constexpr int64_t kTwoHopsUs = 2500;

// The largest change of node i's network-time error against `truth` (the
// network time as it should be) between two samples 10 ms apart, and the
// largest error.
struct StepWatch {
    TimeRig& rig;
    size_t node;
    std::function<uint64_t()> truth;
    int64_t last = 0;
    int64_t maxStep = 0;
    int64_t maxError = 0;
    bool first = true;
    void run(uint32_t ms) {
        for (uint32_t t = 0; t < ms; t += 10) {
            rig.net.run(10);
            int64_t e = static_cast<int64_t>(rig.ts[node]->networkTime() - truth());
            if (!first) maxStep = std::max(maxStep, absValue(e - last));
            maxError = std::max(maxError, absValue(e));
            first = false;
            last = e;
        }
    }
};

}  // namespace

namespace {

void putTime(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}

uint64_t getTime(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

}  // namespace

namespace {

// Time requests arrive 2 ms after their "sent" report, responses at once: a
// delay that depends on the direction, which send-time stamps can't see. A
// follower's own rounds then put half of it into its estimate.
void delayTimeRequests(sim::Network& net) {
    net.deliveryDelayMs = [](const sim::Frame& f) -> uint32_t {
        return f.data.size() > 5 && f.data[2] == kTimeSyncPort && f.data[5] == 1 ? 2 : 0;
    };
}

}  // namespace

namespace {

struct CountingGuard : CarrierGuard {
    bool open = true;
    int depth = 0;
    int entered = 0;
    bool enter() override {
        if (!open) return false;
        depth++;
        entered++;
        return true;
    }
    void leave() override { depth--; }
};

}  // namespace

// ---------------------------------------------------------------------------
// Time synchronization
TEST(timesync_estimates_offset_and_drift) {
    TimeRig rig;
    size_t ref = rig.add(true, 5000000000ull, 0), b = rig.add(false, 1234567890ull, 40e-6);
    rig.start();
    CHECK(!rig.ts[b]->synced());
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->synced(); }, 5000));
    CHECK(absValue(rig.error(b, ref)) < 1000);
    CHECK(rig.ts[b]->status().reference == rig.net.mac(ref));
    rig.net.run(60000);
    TimeSyncStatus s = rig.ts[b]->status();
    CHECK(s.synced);
    CHECK(s.rounds >= 10u);
    CHECK(absValue(rig.error(b, ref)) < 1000);
    CHECK(s.driftPpm < -35 && s.driftPpm > -45);  // our clock runs 40 ppm fast
    CHECK(rig.ts[ref]->status().isReference);
    CHECK_EQ(rig.error(ref, ref), 0);
}

TEST(timesync_drift_estimate_bridges_gaps) {
    TimeRig rig;
    size_t ref = rig.add(true, 7000000000ull, 0), b = rig.add(false, 1000000ull, -100e-6);
    rig.start();
    rig.net.run(45000);
    CHECK(absValue(rig.error(b, ref)) < 1000);
    // The reference goes quiet for 30 s: 100 ppm would drift 3 ms uncorrected.
    rig.net.node(ref).online = false;
    rig.net.run(30000);
    CHECK(absValue(rig.error(b, ref)) < 1000);
    CHECK(rig.ts[b]->synced());
    CHECK(rig.ts[b]->status().ageMs >= 29000u);
}

TEST(timesync_converts_both_ways) {
    TimeRig rig;
    rig.add(true, 3000000000ull, 0);
    size_t b = rig.add(false, 1000ull, 25e-6);
    rig.start();
    rig.net.run(20000);
    uint64_t local = rig.net.node(b).clockUs(rig.net.now()) + 500000;
    uint64_t net = rig.ts[b]->toNetwork(local);
    int64_t back = static_cast<int64_t>(rig.ts[b]->toLocal(net) - local);
    CHECK(absValue(back) <= 2);
}

TEST(timesync_explicit_reference_chains) {
    TimeRig rig;
    size_t ref = rig.add(true, 9000000000ull, 0), b = rig.add(false, 4000000000ull, 30e-6),
           c = rig.add(false, 1000ull, -20e-6);
    rig.start();
    rig.ts[c]->setReference(rig.net.mac(b), rig.net.now());  // c only talks to b
    rig.net.run(30000);
    CHECK(rig.ts[c]->synced());
    CHECK(absValue(rig.error(c, ref)) < 2000);
}

TEST(timesync_rejects_outliers_and_follows_a_jump) {
    TimeRig rig;
    size_t ref = rig.add(true, 2000000000ull, 0), b = rig.add(false, 1000ull, 0);
    rig.start();
    rig.net.run(30000);
    CHECK(absValue(rig.error(b, ref)) < 1000);
    // The reference rebooted: its clock restarted from a much smaller value.
    rig.net.node(ref).clockOffsetUs -= 1500000000ull;
    rig.net.run(40000);
    CHECK(absValue(rig.error(b, ref)) < 1000);
}

TEST(timesync_stamps_exchanges_on_air) {
    // The reference's frames wait 4 ms in its driver before going on air: one
    // direction only, so queue-time stamps would be 2 ms off. Stamped when
    // the radio reports them sent, the wait drops out.
    TimeRig rig;
    size_t ref = rig.add(true, 8000000000ull, 0), b = rig.add(false, 1234ull, 35e-6);
    rig.net.node(ref).txQueueMs = 4;
    rig.start();
    rig.net.run(60000);
    CHECK(rig.ts[b]->synced());
    CHECK(absValue(rig.error(b, ref)) < 20);
}

TEST(timesync_works_with_older_responders) {
    // A responder from before on-air stamps: 27-byte responses, queue-time t3.
    TimeRig rig;
    size_t old = rig.add(true, 3000000000ull, 0), b = rig.add(false, 1000ull, -15e-6);
    sim::Node* node = &rig.net.node(old);
    node->txQueueMs = 4;  // with queue-time stamps only, 2 ms of it shows
    rig.net.engine(old).listen(kTimeSyncPort, [&rig, node, old](const Message& m) {
        if (m.len < 11 || m.data[0] != 1) return;
        uint8_t out[27];
        memcpy(out, m.data, 11);
        out[0] = 2;
        uint64_t t2 = m.timestampUs, t3 = node->clockUs(rig.net.now());
        for (int i = 0; i < 8; ++i) {
            out[11 + i] = static_cast<uint8_t>(t2 >> (8 * i));
            out[19 + i] = static_cast<uint8_t>(t3 >> (8 * i));
        }
        rig.net.engine(old).send(m.src, kTimeSyncPort, out, sizeof(out), SendOptions(), CompletionHandler(),
                                 rig.net.now());
    });
    rig.ts[b]->start(rig.net.now());
    rig.disc[b]->start(rig.net.now());
    rig.disc[old]->start(rig.net.now());
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->synced(); }, 10000));
    rig.net.run(30000);
    int64_t e = rig.error(b, old);
    CHECK(e > -2000 - kHopUs && e < -2000 + kHopUs);
    CHECK_EQ(rig.ts[b]->status().calibrations, 0u);  // it never measures us
}

// Found by fuzz_frames: a response's times are the responder's to choose,
// and the round trip (t4 - t1) - (t3 - t2) overflowed int64_t with t3 - t2
// at 2^63, as did the offset ((t2 - t1) + (t3 - t4)) / 2 with t2 and t3
// 2^62 µs ahead. The first two exchanges of every round get such times here
// (the second one looking the fastest); the others are honest, and the round
// goes on without them.
TEST(timesync_drops_exchanges_with_impossible_times) {
    TimeRig rig;
    size_t ref = rig.add(true, 3000000000ull, 0), b = rig.add(false, 1000ull, 10e-6);
    sim::Node* node = &rig.net.node(ref);
    size_t hostile = 0;
    rig.net.engine(ref).listen(kTimeSyncPort, [&rig, &hostile, node, ref](const Message& m) {
        if (m.len < 11 || m.data[0] != 1) return;
        uint8_t out[27];
        memcpy(out, m.data, 11);
        out[0] = 2;
        uint64_t t2 = m.timestampUs, t3 = node->clockUs(rig.net.now());
        if (m.data[2] == 0) {
            t2 = 0;
            t3 = 1ull << 63;
            hostile++;
        } else if (m.data[2] == 1) {
            t2 = getTime(m.data + 3) + (3ull << 61);
            t3 = t2 + 1500;  // held 1.5 ms: the shortest round trip
            hostile++;
        }
        putTime(out + 11, t2);
        putTime(out + 19, t3);
        rig.net.engine(ref).send(m.src, kTimeSyncPort, out, sizeof(out), SendOptions(), CompletionHandler(),
                                 rig.net.now());
    });
    rig.ts[b]->start(rig.net.now());
    rig.disc[b]->start(rig.net.now());
    rig.disc[ref]->start(rig.net.now());
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->synced(); }, 10000));
    rig.net.run(20000);
    CHECK(hostile > 5);
    CHECK(absValue(rig.error(b, ref)) < kHopUs);
}

// The same with send times: the responder reports the send time of the
// exchange itself, 2^63 - 1 µs past the request, and t2 2^62 µs past it, so
// that the offset's two halves overflow int64_t when added. A responder
// whose every stamped exchange is impossible is never followed.
TEST(timesync_drops_stamped_exchanges_with_impossible_times) {
    TimeRig rig;
    size_t ref = rig.add(true, 3000000000ull, 0), b = rig.add(false, 1000ull, 0);
    size_t hostile = 0;
    rig.net.engine(ref).listen(kTimeSyncPort, [&rig, &hostile, ref](const Message& m) {
        if (m.len < 11 || m.data[0] != 1) return;
        uint8_t out[37];
        memcpy(out, m.data, 11);
        out[0] = 2;
        uint64_t t1 = getTime(m.data + 3);
        putTime(out + 11, t1 + (1ull << 62));
        putTime(out + 19, t1 + (1ull << 62));
        out[27] = m.data[1];  // this round,
        out[28] = m.data[2];  // this exchange
        putTime(out + 29, t1 + 0x7FFFFFFFFFFFFFFFull);
        hostile++;
        rig.net.engine(ref).send(m.src, kTimeSyncPort, out, sizeof(out), SendOptions(), CompletionHandler(),
                                 rig.net.now());
    });
    rig.ts[b]->start(rig.net.now());
    rig.disc[b]->start(rig.net.now());
    rig.disc[ref]->start(rig.net.now());
    rig.net.run(10000);
    CHECK(hostile > 20);
    CHECK(!rig.ts[b]->synced());
}

TEST(timesync_calibration_cancels_a_direction_delay) {
    for (bool calibrate : {false, true}) {
        TimeRig rig;
        rig.configure = [calibrate](size_t, TimeSyncConfig& c) { c.calibrationIntervalMs = calibrate ? 10000 : 0; };
        size_t ref = rig.add(true, 8000000000ull, 0), b = rig.add(false, 1234ull, 35e-6);
        delayTimeRequests(rig.net);
        rig.start();
        rig.net.run(90000);
        TimeSyncStatus s = rig.ts[b]->status();
        CHECK(s.synced);
        if (!calibrate) {
            CHECK(rig.error(b, ref) > 900 && rig.error(b, ref) < 1100);  // half the delay
            CHECK_EQ(s.calibrations, 0u);
        } else {
            CHECK(absValue(rig.error(b, ref)) < 50);
            CHECK(s.calibrationUs > 900 && s.calibrationUs < 1100);
            CHECK(s.calibrations >= 5u);
        }
    }
}

// A fake carrier for the case below: a token counter per device, so each
// device's nth datagram leaves with the same token — a carrier whose tokens
// repeat across destinations (the engine's message ids never do). The
// TimeCarrier contract (timesync.h) requires a carrier's tokens to stay unique
// across destinations; uniqueTokens restores the contract for comparison.
namespace {

struct TokenCarrier : TimeCarrier {
    struct Record {
        Mac to;
        uint32_t token;
        std::vector<uint8_t> data;
    };
    struct Counter {
        Mac device;
        uint32_t token;
    };
    std::vector<Record> records;
    bool uniqueTokens = false;
    uint32_t next = 1;
    std::vector<Counter> counters;

    const char* name() const override { return "tokens"; }
    Status send(const Mac& device, const uint8_t* data, size_t len, uint32_t* token) override {
        testing::HeapExempt exempt;  // called from TimeSync
        uint32_t t = next++;
        if (!uniqueTokens) {
            t = 0;
            for (Counter& c : counters) {
                if (c.device == device) {
                    ++c.token;
                    t = c.token;
                    break;
                }
            }
            if (t == 0) {
                counters.push_back(Counter{device, static_cast<uint32_t>(1)});
                t = 1;
            }
        }
        records.push_back(Record{device, t, std::vector<uint8_t>(data, data + len)});
        *token = t;
        return Status::Ok;
    }
    bool reaches(const Mac&) const override { return true; }
};

}  // namespace

// TimeSync::sent() matches a carrier's sent report by (carrier, token) alone —
// an exchange's requestId or an answer slot's messageId; the destination never
// enters the match. EngineTimeCarrier's observer drops the dst the engine's
// SentObserver reports: harmless on the engine, whose message ids are unique
// across all destinations, but the TimeCarrier contract does not promise token
// uniqueness across destinations, and a carrier with per-destination token
// counters would stamp sentUs on the wrong answer's slot: the requester's next
// exchange would carry the other destination's send time, skewing its return
// leg and the calibration built on it. The contract therefore requires a
// carrier's tokens to stay unique across destinations (Leo, 2026-12-19:
// document it; the matching stays). This case pins that, on both sides: the
// same flow on a carrier that repeats tokens and one that keeps them unique.
TEST(timesync_sent_matches_by_token_alone) {
    for (bool uniqueTokens : {false, true}) {
        uint64_t nowUs = 1000000;
        uint32_t nowMs = 1000;
        Mac self = deviceMac(0x01);
        TimeSyncConfig tc;  // respond = true by default
        TokenCarrier carrier;
        carrier.uniqueTokens = uniqueTokens;
        TimeSync responder([&nowUs] { return nowUs; }, tc, self, [&nowMs] { return nowMs; });
        CHECK(responder.addCarrier(carrier) == Status::Ok);
        responder.start(nowMs);  // sent() drops reports while it is not running

        Mac b1 = deviceMac(0xA1), b2 = deviceMac(0xB2);
        // type | round | index | t1: a request, its t1 echoed by the answer.
        uint8_t req[11];
        req[0] = 1;  // kRequest (a private TimeSync::MsgType, timesync.h)
        req[1] = 7;  // round
        req[2] = 3;  // index
        memset(req + 3, 0, 8);
        // b1 asks, then b2: each answer leaves with its device's first token —
        // the same value when the counters run per destination.
        responder.received(carrier, b1, req, sizeof(req), nowUs);
        nowUs += 200;
        nowMs += 1;
        responder.received(carrier, b2, req, sizeof(req), nowUs);
        CHECK_EQ(carrier.records.size(), 2u);
        uint32_t first = carrier.records[0].token, second = carrier.records[1].token;
        CHECK_EQ(first != second, uniqueTokens);  // the contract, or its breach
        // Both answers go out: the first at 5000 µs, the second 4000 µs later.
        responder.sent(carrier, first, 5000);
        responder.sent(carrier, second, 9000);
        // b1 asks again: its answer carries the previous answer's send time
        // (timesync.cpp, handle()'s kRequest branch), stamped into the slot
        // sent() matched.
        nowUs += 300;
        nowMs += 1;
        responder.received(carrier, b1, req, sizeof(req), nowUs);
        CHECK_EQ(carrier.records.size(), 3u);
        // An answer: type | round | index | t1 | t2 | t3 | round | index |
        // send time, 37 bytes; the send time at 29 (kResponseSize in
        // timesync.cpp).
        uint64_t stamped = getTime(carrier.records[2].data.data() + 29);
        if (uniqueTokens) {
            // Each report lands on its own slot: b1's answer carries b1's own
            // previous answer's time.
            CHECK_EQ(stamped, 5000u);
        } else {
            // b2's report matched b1's slot — the first with that token — and
            // overwrote it: b1's answer carries b2's answer's send time, the
            // wrong slot stamped. The sentence in timesync.h exists to keep
            // carriers from doing this.
            CHECK_EQ(stamped, 9000u);
        }
    }
}

TEST(timesync_now_falls_back_to_local_clock) {
    // A standalone TimeSync (on carriers added by hand) built with a local µs
    // Clock but no MsClock and no Engine: its nowMs() has only the µs clock to
    // read, so it returns that clock's milliseconds (timesync.cpp:125-128).
    // Scenario: advance the µs clock across a second boundary and check
    // nowMs() follows it, then again after a round wall of microseconds.
    uint64_t nowUs = 1234000;
    Mac self = deviceMac(0x01);
    TimeSyncConfig tc;  // respond = true by default
    TimeSync ts([&nowUs] { return nowUs; }, tc, self);
    CHECK_EQ(ts.nowMs(), 1234u);
    nowUs = 2500999;
    CHECK_EQ(ts.nowMs(), 2500u);
    nowUs += 999;
    CHECK_EQ(ts.nowMs(), 2501u);
}

TEST(timesync_next_tick_names_a_candidates_takeover) {
    // A candidate with no reference and no carrier yet still has a takeover
    // due: nextTick() names vacantSince + takeoverAfterMs (timesync.cpp:704),
    // so a poller that sleeps until nextTick() wakes and takes over on time.
    // Scenario: a standalone candidate starts with no offers; at t0 it is
    // vacant, and nextTick() asks for the takeover delay.
    uint64_t nowUs = 1000000;
    uint32_t nowMs = 1000;
    Mac self = deviceMac(0x01);
    TimeSyncConfig tc;
    tc.role = TimeRole::Candidate;
    TimeSync ts([&nowUs] { return nowUs; }, tc, self, [&nowMs] { return nowMs; });
    ts.start(nowMs);
    Deadline d(nowMs);
    ts.nextTick(d);
    CHECK(d.set());
    CHECK_EQ(d.delay(), tc.takeoverAfterMs);
}

TEST(timesync_next_tick_names_beacon_deadlines) {
    // A carrier without discovery sends our role as offer beacons and needs a
    // tick when what it says changes (due now, timesync.cpp:717-718) or when
    // the next beacon is due (at nextBeaconMs, timesync.cpp:719-720).
    // Scenario: a lone reference on a token carrier starts, nextTick() asks
    // for a tick now to send its first beacon, tick() sends it, and nextTick()
    // then names the beacon interval, anchored to when the beacon went out.
    uint64_t nowUs = 1000000;
    uint32_t nowMs = 1000;
    Mac self = deviceMac(0x01);
    TimeSyncConfig tc;
    tc.role = TimeRole::Reference;
    TokenCarrier carrier;
    TimeSync ts([&nowUs] { return nowUs; }, tc, self, [&nowMs] { return nowMs; });
    CHECK(ts.addCarrier(carrier) == Status::Ok);
    ts.start(nowMs);
    Deadline first(nowMs);
    ts.nextTick(first);
    CHECK(first.set());
    CHECK_EQ(first.delay(), 0u);  // the role changed since the last beacon: send now
    ts.tick(nowMs);
    CHECK_EQ(carrier.records.size(), 1u);  // the offer beacon went out
    Deadline next(nowMs);
    ts.nextTick(next);
    CHECK(next.set());
    CHECK_EQ(next.delay(), tc.beaconIntervalMs);
    nowMs += 500;
    Deadline later(nowMs);
    ts.nextTick(later);
    CHECK(later.set());
    CHECK_EQ(later.delay(), tc.beaconIntervalMs - 500);
}

TEST(timesync_engine_carrier_applies_its_role_to_a_later_discovery) {
    // A TimeSync on ESP-NOW announces its role to its discovery carrier. If it
    // starts before a discovery is attached, EngineTimeCarrier keeps the last
    // flags and applies them when setDiscovery() supplies one
    // (timesync.cpp:1270-1276): peers then see the acting and synced flags in
    // its announcements.
    // Scenario: a reference starts on an EngineTimeCarrier with no discovery,
    // then setDiscovery() attaches a running discovery; an observer on the
    // same simulated network sees it as the acting, synced reference.
    CarrierRig rig;
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0),
           obs = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    DiscoveryConfig dc;
    dc.name = "ref";
    rig.disc[ref].reset(
        new Discovery(rig.net.engine(ref), dc, 250, [&rig] { return static_cast<uint32_t>(rig.rng()); }));
    EngineTimeCarrier carrier;
    carrier.setClock([&rig] { return rig.net.now(); });
    carrier.setDeviceIds(true);
    CHECK(rig.ts[ref]->addCarrier(carrier) == Status::Ok);
    rig.disc[ref]->start(rig.net.now());
    rig.ts[ref]->start(rig.net.now());  // announces to the carrier, which has no discovery yet
    carrier.setDiscovery(rig.disc[ref].get());
    rig.addRadio(obs);
    rig.disc[obs]->start(rig.net.now());
    rig.ts[obs]->start(rig.net.now());
    const PeerInfo* p = nullptr;
    CHECK(rig.net.runUntil(
        [&] {
            p = rig.disc[obs]->find(rig.net.mac(ref));
            return p && p->timeReference && p->timeSynced;
        },
        5000));
    CHECK(p && p->timeReference && !p->timeCandidate && p->timeSynced);
}

TEST(timesync_calibration_ignores_whatever_memory_held) {
    // Its tables start empty, whatever the memory held: built over garbage, a
    // reference measures only the follower that asked.
    TimeRig rig;
    size_t ref = rig.add(true, 8000000000ull, 0), b = rig.add(false, 1234ull, 35e-6);
    alignas(TimeSync) static unsigned char storage[sizeof(TimeSync)];
    memset(storage, 0xFF, sizeof(storage));  // slots that look heard just now, and due
    TimeSyncConfig tc;
    tc.role = TimeRole::Reference;
    sim::Node* node = &rig.net.node(ref);
    sim::Network* nw = &rig.net;
    TimeSync* dirty = new (storage) TimeSync(rig.net.engine(ref), [node, nw] { return node->clockUs(nw->now()); }, tc,
                                             rig.net.mac(ref));
    struct Destroy {
        TimeSync* t;
        ~Destroy() { t->~TimeSync(); }
    } destroy{dirty};
    rig.ts[ref].reset();
    rig.disc[ref]->onPeerEvent([dirty, &rig](PeerEvent e, const PeerInfo& p) { dirty->onPeerEvent(e, p, rig.net.now()); });
    dirty->setDiscovery(rig.disc[ref].get());
    rig.net.tickers[ref] = sim::Ticker(
        [&rig, ref, dirty](uint32_t now) {
            rig.disc[ref]->tick(now);
            dirty->tick(now);
        },
        [&rig, ref, dirty](Deadline& d) {
            rig.disc[ref]->nextTick(d);
            dirty->nextTick(d);
        },
        ref);
    rig.disc[ref]->start(rig.net.now());
    dirty->start(rig.net.now());
    rig.start(b);
    rig.net.run(60000);
    for (const sim::Frame& f : rig.net.log) {
        if (f.from == ref && f.data.size() > 2 && f.data[2] == kTimeSyncPort) CHECK(f.dst == rig.net.mac(b));
    }
    CHECK(rig.ts[b]->status().calibrations >= 3u);
    rig.disc[ref]->stop(rig.net.now());
}

TEST(timesync_calibration_serves_several_followers) {
    TimeRig rig;
    size_t ref = rig.add(true, 8000000000ull, 0);
    const double skews[] = {20e-6, -30e-6, 45e-6};
    for (double skew : skews) rig.add(false, 1000ull, skew);
    delayTimeRequests(rig.net);
    rig.start();
    rig.net.run(120000);
    for (size_t i = 1; i < 4; ++i) {
        CHECK(absValue(rig.error(i, ref)) < 50);
        CHECK(rig.ts[i]->status().calibrations >= 5u);
    }
}

TEST(timesync_calibration_carries_into_a_takeover) {
    // b corrects its estimate, then takes over: the network time it serves
    // keeps the correction, rather than stepping back by the delay.
    TimeRig rig;
    size_t a = rig.add(TimeRole::Candidate, 5000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 25e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -25e-6);
    delayTimeRequests(rig.net);
    rig.start();
    rig.net.run(90000);
    CHECK(rig.ts[a]->isReference());
    CHECK(absValue(rig.error(b, a)) < 50);
    rig.net.node(a).online = false;
    sim::Node* na = &rig.net.node(a);
    StepWatch wb{rig, b, [&] { return na->clockUs(rig.net.now()); }};
    wb.run(60000);
    CHECK(rig.ts[b]->isReference());
    CHECK_EQ(rig.ts[b]->status().calibrationUs, 0);  // folded into the network time it serves
    CHECK(wb.maxError < 100);
    // c now calibrates against b.
    CHECK(absValue(static_cast<int64_t>(rig.ts[c]->networkTime() - na->clockUs(rig.net.now()))) < 100);
}

TEST(timesync_candidates_agree_on_one_reference) {
    TimeRig rig;
    const double skews[] = {10e-6, -20e-6, 30e-6, -5e-6};
    for (size_t k = 0; k < 4; ++k) rig.add(TimeRole::Candidate, 1000000000ull * (k + 1) + 12345 * k, skews[k]);
    rig.start();
    rig.net.run(4000);
    CHECK_EQ(rig.acting(), 0u);  // listening for an incumbent first
    CHECK(rig.net.runUntil([&] { return rig.acting() == 1 && rig.allSynced(); }, 20000));
    CHECK(rig.ts[0]->isReference());  // the lowest MAC
    rig.net.run(30000);
    CHECK_EQ(rig.acting(), 1u);
    for (size_t k = 0; k < 4; ++k) {
        CHECK(absValue(rig.error(k, 0)) < kHopUs);
        TimeSyncStatus s = rig.ts[k]->status();
        CHECK(s.reference == rig.net.mac(0));
        CHECK(s.role == TimeRole::Candidate);
    }
    const PeerInfo* p = rig.disc[1]->find(rig.net.mac(0));
    CHECK(p && p->timeReference && p->timeCandidate && p->timeSynced);
    p = rig.disc[0]->find(rig.net.mac(1));
    CHECK(p && !p->timeReference && p->timeCandidate && p->timeSynced);
}

TEST(timesync_takeover_keeps_network_time) {
    TimeRig rig;
    size_t a = rig.add(TimeRole::Candidate, 5000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 40e-6),
           c = rig.add(TimeRole::Candidate, 3000000ull, -30e-6);
    rig.start();
    rig.net.run(40000);
    CHECK(rig.ts[a]->isReference());
    // The reference goes away for good; the network time is its clock, still.
    rig.net.node(a).online = false;
    sim::Node* na = &rig.net.node(a);
    StepWatch wb{rig, b, [&] { return na->clockUs(rig.net.now()); }};
    StepWatch wc{rig, c, [&] { return na->clockUs(rig.net.now()); }};
    for (int i = 0; i < 600; ++i) {
        wb.run(50);
        wc.run(50);
        CHECK(!rig.ts[c]->isReference());
    }
    CHECK(rig.ts[b]->isReference());  // synchronized, then the lower MAC
    CHECK(rig.ts[c]->status().reference == rig.net.mac(b));
    CHECK(rig.ts[c]->synced());
    CHECK(wb.maxError < kHopUs);
    CHECK(wc.maxError < kTwoHopsUs);
    CHECK(wb.maxStep < kHopUs);
    CHECK(wc.maxStep < kHopUs);
}

TEST(timesync_late_candidate_follows_the_incumbent) {
    TimeRig rig;
    size_t low = rig.add(TimeRole::Candidate, 9000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 20e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -20e-6);
    rig.start(b);
    rig.start(c);
    rig.net.run(20000);
    CHECK(rig.ts[b]->isReference());
    // A lower MAC boots later: it follows instead of resetting everyone's time.
    rig.start(low);
    StepWatch w{rig, c, [&] { return rig.net.node(b).clockUs(rig.net.now()); }};
    w.run(20000);
    CHECK(rig.ts[b]->isReference());
    CHECK_EQ(rig.acting(), 1u);
    CHECK(rig.ts[low]->synced());
    CHECK(absValue(rig.error(low, b)) < kHopUs);
    CHECK(w.maxError < kHopUs);
}

TEST(timesync_split_references_merge_on_the_lowest_mac) {
    TimeRig rig;
    size_t a = rig.add(TimeRole::Candidate, 4000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 15e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -15e-6);
    bool split = true;
    rig.net.linkModel = [&](size_t from, size_t to, PhyRate, float) {
        return split && ((from == a) != (to == a)) ? 1.0 : 0.0;
    };
    rig.start();
    rig.net.run(20000);
    CHECK(rig.ts[a]->isReference());
    CHECK(rig.ts[b]->isReference());
    CHECK(rig.ts[c]->status().reference == rig.net.mac(b));
    split = false;
    rig.net.run(20000);
    CHECK_EQ(rig.acting(), 1u);
    CHECK(rig.ts[a]->isReference());
    CHECK(absValue(rig.error(b, a)) < kHopUs);
    CHECK(absValue(rig.error(c, a)) < kHopUs);
}

TEST(timesync_skips_a_candidate_that_never_acks) {
    // The bench board de3c: its frames arrive, but its radio never answers a
    // unicast (a one-way link). It has the lowest MAC, so the election follows
    // it: every round to it fails, and the followers keep retrying it (12-21
    // messages a minute on the bench, about 20% of channel 7's airtime). A
    // candidate whose rounds get no answer is skipped after a few failed
    // rounds: b, the lower MAC of the two that remain, takes over as the
    // reference, c follows b, and nobody follows a.
    TimeRig rig;
    size_t a = rig.add(TimeRole::Candidate, 4000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 15e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -15e-6);
    // One-way: frames to a are lost (its radio receives poorly); everything
    // from a reaches everyone.
    rig.net.linkModel = [a](size_t, size_t to, PhyRate, float) { return to == a ? 1.0 : 0.0; };
    rig.start();
    // b follows a at first (the lowest MAC): its rounds never answer, so after
    // a few failed rounds b drops a and takes over.
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->isReference(); }, 40000));
    CHECK(rig.net.runUntil([&] { return rig.ts[c]->synced(); }, 10000));
    CHECK(rig.ts[c]->status().reference == rig.net.mac(b));
    CHECK(rig.ts[b]->status().reference != rig.net.mac(a));
    CHECK(rig.ts[c]->status().reference != rig.net.mac(a));
    CHECK(absValue(rig.error(c, b)) < kHopUs);
    // Never back to a: running on, the reference stays b.
    rig.net.run(30000);
    CHECK(rig.ts[b]->isReference());
    CHECK(rig.ts[c]->status().reference == rig.net.mac(b));
    CHECK(rig.ts[c]->synced());
}

TEST(timesync_sends_no_rounds_to_a_skipped_one_way_peer) {
    // The bench fix (7500a28) pinned as a regression: once a candidate whose
    // rounds never answer is skipped, the followers send it no time rounds at
    // all. Before the fix the symptom was 12-21 messages a minute to de3c
    // (~20% of channel 7's airtime, nowtp-airtime-board report): every
    // follower kept retrying the one-way peer for as long as it stayed in the
    // election. Scenario (as in timesync_skips_a_candidate_that_never_acks):
    // a, the lowest MAC, is one-way — its radio never answers a unicast, and
    // everything it sends reaches everyone. b follows a at first; after
    // kMaxRefFailRounds unanswered rounds b skips a and takes over, and a
    // stays skipped for kRefSkipMs (10 minutes), longer than the window below.
    // Count the frames sent to a: while b follows a they grow at the round
    // rate; the count snapshotted at the skip must not grow in a further
    // window (zero new time rounds to the skipped one-way peer).
    TimeRig rig;
    size_t a = rig.add(TimeRole::Candidate, 4000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 15e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -15e-6);
    // One-way: frames to a are lost (its radio receives poorly); everything
    // from a reaches everyone.
    rig.net.linkModel = [a](size_t, size_t to, PhyRate, float) { return to == a ? 1.0 : 0.0; };
    // The counted frames are the unicast ones sent to a — in this rig exactly
    // TimeSync's rounds — via the sim's per-frame hook, not the linkModel:
    // the linkModel is asked once per receiver of a broadcast too, so a
    // counter there also counts Discovery's announcements (measured: +30
    // frames in the 30 s window after the skip, b and c at the 2000 ms
    // announce interval). Discovery announces by broadcast; nothing else in
    // the rig unicasts to a.
    size_t toA = 0;
    Mac macA = rig.net.mac(a);
    rig.net.dropIf = [&toA, macA](const sim::Frame& f) {
        if (f.dst == macA) ++toA;
        return false;  // not force-dropped: the linkModel still loses them
    };
    rig.start();
    // b follows a at first (the lowest MAC): its rounds never answer, so after
    // a few failed rounds b drops a and takes over.
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->isReference(); }, 40000));
    CHECK(rig.net.runUntil([&] { return rig.ts[c]->synced(); }, 10000));
    CHECK(rig.ts[c]->status().reference == rig.net.mac(b));
    CHECK(rig.ts[b]->status().reference != rig.net.mac(a));
    // The skip has happened: rounds did go out while b followed a. Snapshot
    // the count and run a further window (a stays skipped for kRefSkipMs, 10
    // minutes): no new frames to the skipped one-way peer.
    size_t atSkip = toA;
    CHECK(atSkip > 0);
    rig.net.run(30000);
    CHECK_EQ(toA, atSkip);
    // Never back to a: running on, the reference stays b.
    CHECK(rig.ts[b]->isReference());
    CHECK(rig.ts[c]->status().reference == rig.net.mac(b));
    CHECK(rig.ts[c]->synced());
}

TEST(timesync_drops_a_reference_that_turns_one_way) {
    // A configured reference that is healthy, then its link turns one-way (its
    // frames still arrive, but it stops answering a unicast, as a
    // poor-receiving radio does). The followers drop it after a few failed
    // rounds and elect the next candidate, keeping the network time it served.
    TimeRig rig;
    size_t a = rig.add(TimeRole::Reference, 6000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 20e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -20e-6);
    bool oneWay = false;
    rig.net.linkModel = [&](size_t, size_t to, PhyRate, float) { return oneWay && to == a ? 1.0 : 0.0; };
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.allSynced(); }, 20000));
    CHECK(rig.ts[b]->status().reference == rig.net.mac(a));
    CHECK(absValue(rig.error(b, a)) < kHopUs);
    // The reference's link turns one-way: its announcements still arrive, but
    // it no longer answers a unicast.
    oneWay = true;
    // b drops a after a few failed rounds and takes over. The network time
    // stays a's clock (b carried its estimate over), so there is no step.
    StepWatch wb{rig, b, [&] { return rig.net.node(a).clockUs(rig.net.now()); }};
    bool took = false;
    for (int i = 0; i < 1500 && !took; ++i) {  // up to 15 s
        wb.run(10);
        took = rig.ts[b]->isReference();
    }
    CHECK(took);  // dropped within a few rounds, not retried forever
    CHECK(rig.net.runUntil([&] { return rig.ts[c]->synced() && rig.ts[c]->status().reference == rig.net.mac(b); }, 10000));
    CHECK(rig.ts[b]->status().reference != rig.net.mac(a));
    CHECK(rig.ts[c]->status().reference != rig.net.mac(a));
    CHECK(wb.maxStep < kHopUs);    // no jump of seconds at the takeover
    CHECK(wb.maxError < kTwoHopsUs);  // and the served time stayed a's clock
    // It stays dropped: running on, b is the reference and c keeps its time.
    rig.net.run(20000);
    CHECK(rig.ts[b]->isReference());
    CHECK(rig.ts[c]->status().reference == rig.net.mac(b));
    CHECK(absValue(rig.error(c, a)) < kTwoHopsUs);
}

TEST(timesync_a_skipped_reference_that_answers_again_is_followed_again) {
    // A configured reference is one-way for a while: b drops it and takes
    // over. Once it answers again, the skip ends (10 minutes): b gives way to
    // it and the network has one time base again, not two for good (a would
    // keep serving its own followers meanwhile, and a candidate gives way only
    // to a reference it doesn't skip).
    TimeRig rig;
    size_t a = rig.add(TimeRole::Reference, 6000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 20e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -20e-6);
    bool oneWay = false;
    rig.net.linkModel = [&](size_t, size_t to, PhyRate, float) { return oneWay && to == a ? 1.0 : 0.0; };
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.allSynced(); }, 20000));
    oneWay = true;
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->isReference(); }, 15000));
    oneWay = false;  // it answers again
    // Still skipped for a while: b stays the reference.
    rig.net.run(60000);
    CHECK(rig.ts[b]->isReference());
    // The skip ends: b gives way, and both follow a.
    CHECK(rig.net.runUntil([&] { return !rig.ts[b]->isReference() && rig.ts[b]->status().reference == rig.net.mac(a) &&
                                        rig.ts[c]->status().reference == rig.net.mac(a); },
                           11 * 60000));
    // b's estimate ran on its own for ten minutes: a's rounds correct it.
    CHECK(rig.net.runUntil([&] { return rig.allSynced() && absValue(rig.error(b, a)) < kHopUs &&
                                        absValue(rig.error(c, a)) < kHopUs; },
                           60000));
}

TEST(timesync_rebooted_reference_hands_over_to_a_synced_candidate) {
    TimeRig rig;
    size_t a = rig.add(TimeRole::Candidate, 6000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 25e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -25e-6);
    rig.start();
    rig.net.run(30000);
    CHECK(rig.ts[a]->isReference());
    // The network time is a's clock before the reboot, which restarts it at 2 s.
    uint64_t base = rig.net.node(a).clockUs(rig.net.now());
    uint32_t at = rig.net.now();
    auto truth = [&] { return base + static_cast<uint64_t>(rig.net.now() - at) * 1000; };
    rig.reboot(a, 2000000);
    StepWatch w{rig, c, truth};
    w.run(30000);
    // a has the lowest MAC, but lost the time: b, synchronized, took over.
    CHECK(rig.ts[b]->isReference());
    CHECK_EQ(rig.acting(), 1u);
    CHECK(rig.ts[a]->synced());
    CHECK(rig.ts[a]->status().reference == rig.net.mac(b));
    CHECK(absValue(static_cast<int64_t>(rig.ts[a]->networkTime() - truth())) < kTwoHopsUs);
    CHECK(w.maxError < kTwoHopsUs);
    CHECK(w.maxStep < kHopUs);
}

TEST(timesync_configured_reference_wins_over_candidates) {
    TimeRig rig;
    size_t a = rig.add(TimeRole::Candidate, 3000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 10e-6),
           r = rig.add(TimeRole::Follow, 2000ull, -10e-6);
    rig.start();
    rig.net.run(20000);
    CHECK(rig.ts[a]->isReference());
    CHECK(rig.ts[r]->status().reference == rig.net.mac(a));
    // Made the reference at runtime: it keeps the network time it had.
    StepWatch w{rig, b, [&] { return rig.net.node(a).clockUs(rig.net.now()); }};
    w.run(1000);
    rig.ts[r]->setRole(TimeRole::Reference, rig.net.now());
    CHECK(rig.ts[r]->isReference());
    CHECK(absValue(rig.error(r, a)) < kHopUs);
    w.run(20000);
    CHECK_EQ(rig.acting(), 1u);  // the candidate gave way
    CHECK(rig.ts[a]->status().reference == rig.net.mac(r));
    CHECK(rig.ts[b]->status().reference == rig.net.mac(r));
    CHECK(w.maxStep < kTwoHopsUs);
    CHECK(w.maxError < kTwoHopsUs);
    CHECK(absValue(rig.apart(a, r)) < kHopUs);  // r serves its estimate of a's clock
    CHECK(absValue(rig.apart(b, r)) < kHopUs);
}

TEST(timesync_roles_and_reference_change_at_runtime) {
    TimeRig rig;
    size_t a = rig.add(TimeRole::Reference, 3000000000ull, 0), b = rig.add(TimeRole::Follow, 1000ull, 10e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, 0);
    rig.start();
    rig.net.run(10000);
    CHECK(rig.allSynced());
    // Explicit reference: c follows b, and stops offering itself.
    rig.ts[c]->setReference(rig.net.mac(b), rig.net.now());
    rig.net.run(5000);
    TimeSyncStatus s = rig.ts[c]->status();
    CHECK(s.explicitReference && s.reference == rig.net.mac(b) && s.synced);
    const PeerInfo* p = rig.disc[a]->find(rig.net.mac(c));
    CHECK(p && !p->timeCandidate && p->timeSynced);
    rig.ts[c]->clearReference(rig.net.now());
    rig.net.run(5000);
    s = rig.ts[c]->status();
    CHECK(!s.explicitReference && s.reference == rig.net.mac(a));
    p = rig.disc[a]->find(rig.net.mac(c));
    CHECK(p && p->timeCandidate);
    // Off: the local clock, nothing announced.
    rig.ts[b]->setRole(TimeRole::Off, rig.net.now());
    CHECK(!rig.ts[b]->synced());
    CHECK_EQ(rig.ts[b]->networkTime(), rig.net.node(b).clockUs(rig.net.now()));
    rig.net.run(3000);
    p = rig.disc[a]->find(rig.net.mac(b));
    CHECK(p && !p->timeSynced && !p->timeCandidate && !p->timeReference);
    rig.ts[b]->setRole(TimeRole::Follow, rig.net.now());
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->synced(); }, 5000));
    CHECK(absValue(rig.error(b, a)) < kHopUs);
    // The configured reference steps down to a candidate; c, synchronized,
    // and with a higher MAC, is next in line, and keeps a's time.
    rig.ts[a]->setRole(TimeRole::Follow, rig.net.now());
    rig.ts[a]->setInterval(1000);
    sim::Node* na = &rig.net.node(a);
    StepWatch w{rig, b, [&] { return na->clockUs(rig.net.now()); }};
    w.run(15000);
    CHECK(rig.ts[c]->isReference());
    CHECK_EQ(rig.acting(), 1u);
    CHECK(w.maxStep < kHopUs);
    CHECK(w.maxError < kTwoHopsUs);
}

// ---------------------------------------------------------------------------
// Time synchronization over several carriers
TEST(timesync_refuses_a_fifth_carrier) {
    // Four carriers is all a TimeSync keeps; the fifth is refused, and the
    // first four still carry it.
    CarrierRig rig;
    FakeWire& w1 = rig.wire("w1");
    FakeWire& w2 = rig.wire("w2");
    FakeWire& w3 = rig.wire("w3");
    FakeWire& w4 = rig.wire("w4");
    FakeWire& w5 = rig.wire("w5");
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    for (FakeWire* wp : {&w1, &w2, &w3, &w4}) {
        wp->join(ref, *rig.ts[ref]);
        wp->join(f, *rig.ts[f]);
    }
    // A carrier object on the fifth wire, not added to f's TimeSync.
    if (w5.at.size() <= f) {
        w5.at.resize(f + 1);
        w5.unplugged.resize(f + 1);
        w5.silent.resize(f + 1);
    }
    w5.at[f].reset(new FakeCarrier());
    w5.at[f]->wire = &w5;
    w5.at[f]->node = f;
    CHECK_EQ(rig.ts[f]->addCarrier(*w5.at[f]), Status::InvalidState);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 10000));
    CHECK(rig.carrier(f) == "w1");  // the first, still preferred
    CHECK(absValue(rig.error(f, ref)) < kHopUs);
}

TEST(timesync_renumbers_carriers_when_ranks_run_out) {
    // Carrier ranks are bytes; after enough remove/add changes they would
    // wrap to 0 and steal the preference. Past 253 in use (kUnused - 1, with
    // kMaxCarriers = 4 already added), the carriers in use are numbered
    // again: w1 ends up last, behind w2, w3 and w4.
    CarrierRig rig;
    FakeWire& w1 = rig.wire("w1");
    FakeWire& w2 = rig.wire("w2");
    FakeWire& w3 = rig.wire("w3");
    FakeWire& w4 = rig.wire("w4");
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    for (FakeWire* wp : {&w1, &w2, &w3, &w4}) {
        wp->join(ref, *rig.ts[ref]);
        wp->join(f, *rig.ts[f]);
    }
    for (int i = 0; i < 260; ++i) {
        rig.ts[f]->removeCarrier(*w1.at[f], rig.net.now());
        CHECK_EQ(rig.ts[f]->addCarrier(*w1.at[f]), Status::Ok);
    }
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 10000));
    CHECK(rig.carrier(f) == "w2");  // renumbered first, not wrapped to the front
    CHECK(absValue(rig.error(f, ref)) < kHopUs);
}

TEST(timesync_a_withdrawn_reference_yields_to_the_next_candidate) {
    // The carriers report that the acting reference has withdrawn, and its
    // beacons stop arriving. The next candidate takes over after the full
    // takeover delay, the remaining follower follows it, and the time keeps
    // the withdrawn reference's clock.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp");
    const double skews[] = {10e-6, -20e-6, 30e-6};
    for (size_t k = 0; k < 3; ++k) {
        size_t i = rig.add(TimeRole::Candidate, 1000000000ull * (k + 1) + 12345 * k, skews[k]);
        udp.join(i, *rig.ts[i]);
    }
    const size_t a = 0, b = 1, c = 2;  // ascending MACs: a acts first
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.acting() == 1 && rig.allSynced(); }, 30000));
    CHECK(rig.ts[a]->isReference());

    uint32_t t0 = rig.net.now();
    udp.silent[a] = true;  // a's beacons stop arriving; the link still reaches
    rig.ts[b]->withdraw(*udp.at[b], rig.ids[a], t0);
    rig.ts[c]->withdraw(*udp.at[c], rig.ids[a], t0);
    CHECK(!rig.ts[b]->isReference());  // not immediate: the delay gives a's time to settle

    uint32_t took = 0;
    CHECK(rig.net.runUntil([&] {
        if (rig.ts[b]->isReference()) {
            took = rig.net.now();
            return true;
        }
        return false;
    }, 10000));
    CHECK(took >= t0 + 5000);   // the takeover delay, no earlier
    CHECK(took <= t0 + 5002);   // and not later: the next tick after it

    CHECK(rig.net.runUntil([&] {
        return rig.ts[c]->status().reference == rig.ids[b] && rig.ts[c]->synced();
    }, 10000));
    CHECK(!rig.ts[c]->isReference());  // b, the lower MAC, beat c to it
    CHECK(rig.ts[a]->isReference());   // a never heard its own withdrawal
    CHECK(rig.watch(c, a, 5000) < 2 * kHopUs);  // continuity against a's clock
}

// Below every MAC the sim assigns (02:00:00:00:00:xx).
Mac lowMac(uint8_t last) {
    Mac m;
    const uint8_t b[6] = {0x01, 0xde, 0xad, 0xbe, 0xef, last};
    memcpy(m.bytes, b, sizeof(b));
    return m;
}

TEST(timesync_the_offers_table_keeps_the_candidates_in_line) {
    // Sixteen offers is all a TimeSync tracks. A new one gets in only if it
    // is acting or lower than the largest non-acting offer, which is the
    // victim; which one was evicted shows in when the candidate takes over:
    // after the takeover delay times one plus the candidates ahead of it —
    // synchronized offers count whatever their MAC, the others only below
    // its own.
    auto found = [](TimeRig& rig, size_t me, const Mac& mac, bool candidate, bool synced) {
        PeerInfo p;
        p.mac = mac;
        p.timeCandidate = candidate;
        p.timeSynced = synced;
        rig.ts[me]->onPeerEvent(PeerEvent::Found, p, rig.net.now());
    };
    // Fills the table with seven candidates below self and nine above.
    auto fill = [&](TimeRig& rig) -> size_t {
        size_t me = rig.add(TimeRole::Candidate, 1234ull, 0);
        rig.start();
        for (uint8_t k = 1; k <= 7; ++k) found(rig, me, lowMac(k), true, false);
        for (uint8_t k = 0x41; k <= 0x49; ++k) found(rig, me, deviceMac(k), true, false);
        return me;
    };
    // How long after the table is full the candidate takes over.
    auto tookMs = [](TimeRig& rig, size_t me) {
        uint32_t t0 = rig.net.now();
        uint32_t took = 0;
        bool ok = rig.net.runUntil([&] {
            if (rig.ts[me]->isReference()) {
                took = rig.net.now();
                return true;
            }
            return false;
        }, 60000);
        // Signed: the ms clock wraps within the run.
        return ok ? static_cast<int64_t>(static_cast<int32_t>(took - t0)) : -1ll;
    };

    // Seven ahead: the takeover is after eight delays.
    {
        TimeRig rig;
        int64_t took = tookMs(rig, fill(rig));
        CHECK(took >= 8ll * 5000 && took <= 8ll * 5000 + 2);
    }

    // A synchronized offer above the largest is dropped: still eight.
    {
        TimeRig rig;
        size_t me = fill(rig);
        found(rig, me, deviceMac(0x50), true, true);
        int64_t took = tookMs(rig, me);
        CHECK(took >= 8ll * 5000 && took <= 8ll * 5000 + 2);
    }

    // A synchronized offer below the largest evicts the largest non-acting
    // one and counts as ahead: nine. Had it evicted a lower-MAC candidate
    // instead, the takeover would still be at eight.
    {
        TimeRig rig;
        size_t me = fill(rig);
        found(rig, me, deviceMac(0x21), true, true);
        int64_t took = tookMs(rig, me);
        CHECK(took >= 9ll * 5000 && took <= 9ll * 5000 + 2);
    }
}

TEST(timesync_an_acting_offer_is_never_the_offers_table_victim) {
    // The table is full and a new offer arrives: the acting reference in it
    // is never evicted, even though its MAC is the largest of all.
    TimeRig rig;
    size_t me = rig.add(TimeRole::Candidate, 1234ull, 0);
    rig.start();
    const Mac r = deviceMac(0x7F);  // the acting reference, largest MAC of all
    auto found = [&](const Mac& mac, bool candidate, bool synced, bool reference = false) {
        PeerInfo p;
        p.mac = mac;
        p.timeReference = reference;
        p.timeCandidate = candidate;
        p.timeSynced = synced;
        rig.ts[me]->onPeerEvent(PeerEvent::Found, p, rig.net.now());
    };
    found(r, false, true, true);
    for (uint8_t k = 1; k <= 7; ++k) found(lowMac(k), true, false);
    for (uint8_t k = 0x41; k <= 0x48; ++k) found(deviceMac(k), true, false);
    CHECK(rig.ts[me]->status().reference == r);

    // The table is full: the newcomer evicts the largest non-acting offer,
    // not the acting one.
    found(deviceMac(0x21), true, true);
    CHECK(rig.ts[me]->status().reference == r);
    // r is not on the network: its rounds never answer. After a few failed
    // rounds it is skipped and dropped, and me — a candidate — takes over.
    // The eight candidates ahead of it (seven lower MACs and the synchronized
    // 0x21) hold the takeover to nine delays, 45 s.
    CHECK(rig.net.runUntil([&] { return rig.ts[me]->isReference(); }, 60000));
}

TEST(timesync_elects_and_synchronizes_over_beacons) {
    // No discovery on the carrier: offers go out as beacons. Four candidates
    // agree on one reference, the lowest MAC, and keep its time when it goes.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp");
    const double skews[] = {10e-6, -20e-6, 30e-6, -5e-6};
    for (size_t k = 0; k < 4; ++k) {
        size_t i = rig.add(TimeRole::Candidate, 1000000000ull * (k + 1) + 12345 * k, skews[k]);
        udp.join(i, *rig.ts[i]);
    }
    rig.start();
    rig.net.run(4000);
    CHECK_EQ(rig.acting(), 0u);  // listening for an incumbent first
    CHECK(rig.net.runUntil([&] { return rig.acting() == 1 && rig.allSynced(); }, 30000));
    CHECK(rig.ts[0]->isReference());
    rig.net.run(30000);
    CHECK_EQ(rig.acting(), 1u);
    for (size_t k = 1; k < 4; ++k) {
        CHECK(absValue(rig.error(k, 0)) < kHopUs);
        TimeSyncStatus s = rig.ts[k]->status();
        CHECK(s.reference == rig.ids[0]);
        CHECK(std::string(s.carrier) == "udp");
    }
    CHECK(std::string(rig.ts[0]->status().carrier).empty());
    // Beacons every 2 s from the four (all candidates), and the exchanges:
    // nothing like a flood.
    size_t before = udp.sentCount;
    rig.net.run(10000);
    CHECK(udp.sentCount - before < 250);

    // The reference goes for good: the next one keeps its network time.
    udp.unplugged[0] = true;
    sim::Node* n0 = &rig.net.node(0);
    int64_t worst = 0;
    for (int i = 0; i < 3000; ++i) {
        rig.net.run(10);
        worst = std::max(worst, absValue(static_cast<int64_t>(rig.ts[2]->networkTime() - n0->clockUs(rig.net.now()))));
    }
    CHECK(rig.ts[1]->isReference());
    CHECK_EQ(rig.acting(), 2u);  // node 0 still acts, alone
    CHECK(rig.ts[2]->status().reference == rig.ids[1]);
    CHECK(rig.ts[3]->synced());
    CHECK(worst < kTwoHopsUs);
}

TEST(timesync_fails_over_between_carriers) {
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp", 1);
    FakeWire& radio = rig.wire("radio", 3);
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    for (size_t i : {ref, f}) {
        udp.join(i, *rig.ts[i]);  // first: preferred
        radio.join(i, *rig.ts[i]);
    }
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 5000));
    rig.net.run(20000);
    CHECK(rig.carrier(f) == "udp");
    CHECK(absValue(rig.error(f, ref)) < kHopUs);

    // Unplugged: the next round goes by radio, from the same estimate.
    udp.unplugged[f] = true;
    CHECK(rig.watch(f, ref, 30000) < kHopUs);
    CHECK(rig.carrier(f) == "radio");
    CHECK(rig.ts[f]->status().reference == rig.ids[ref]);
    // Back on the preferred carrier at the next round.
    udp.unplugged[f] = false;
    CHECK(rig.watch(f, ref, 12000) < kHopUs);
    CHECK(rig.carrier(f) == "udp");

    // Silent, though it still reaches it: a round without an answer moves it,
    // and the carrier gets another chance later.
    udp.silent[f] = true;
    CHECK(rig.watch(f, ref, 15000) < kHopUs);
    CHECK(rig.carrier(f) == "radio");
    udp.silent[f] = false;
    CHECK(rig.watch(f, ref, 40000) < kHopUs);
    CHECK(rig.carrier(f) == "udp");

    // Left out of the order: radio only, at once.
    const char* order[] = {"radio"};
    CHECK_EQ(rig.ts[f]->setCarrierOrder(order, 1, rig.net.now()), 1u);
    CHECK(rig.watch(f, ref, 12000) < kHopUs);
    CHECK(rig.carrier(f) == "radio");
    const char* both[] = {"radio", "udp"};
    CHECK_EQ(rig.ts[f]->setCarrierOrder(both, 2, rig.net.now()), 2u);
    rig.net.run(12000);
    CHECK(rig.carrier(f) == "radio");  // preferred now
    // Removed: what came through it goes too.
    rig.ts[f]->removeCarrier(*radio.at[f], rig.net.now());
    CHECK(rig.watch(f, ref, 12000) < kHopUs);
    CHECK(rig.carrier(f) == "udp");
}

TEST(timesync_a_one_way_reference_is_kept_while_another_carrier_reaches_it) {
    // A reference one-way on one carrier but reachable on another is *kept*:
    // the carrier-level skip (pickLink, timesync.cpp:234, a carrier whose last
    // round got no answer is passed over 30 s) and the offer-level skip
    // (failRef, timesync.cpp:908, three consecutive unanswered rounds skip the
    // reference for kRefSkipMs) interact. Rounds on the working carrier
    // succeed and reset failedRounds (endRound, timesync.cpp:944), so the
    // reference must never be skipped while any carrier answers it.
    //
    // Scenario: candidates a (lowest MAC, acts), b and c; two wires, w2 joined
    // first (preferred) and w1. w2 is one-way for a from the start (silent:
    // every packet touching a is lost there, reaches() still says yes), w1 is
    // healthy. The first round goes by w2 and gets no answer: w2 fails for
    // 30 s and failedRounds reaches 1; the next round by w1 answers and the
    // count starts over. Running on, w2 is retried every 30 s and fails
    // again, and w1 keeps the reference alive: a is never skipped, b never
    // takes over, and c stays synchronized to a.
    CarrierRig rig;
    FakeWire& w2 = rig.wire("w2", 1);
    FakeWire& w1 = rig.wire("w1", 1);
    size_t a = rig.add(TimeRole::Candidate, 4000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 15e-6),
           c = rig.add(TimeRole::Candidate, 2000ull, -15e-6);
    for (size_t i : {a, b, c}) {
        w2.join(i, *rig.ts[i]);
        w1.join(i, *rig.ts[i]);
    }
    w2.silent[a] = true;
    rig.start();
    // The first round goes by w2 (preferred, joined first) and gets no answer:
    // w2 is passed over 30 s and the offer's failedRounds reaches 1. The next
    // round goes by w1 and answers: b and c follow a, the lowest MAC, and the
    // count starts over.
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->synced() && rig.ts[c]->synced(); }, 10000));
    CHECK(rig.ts[b]->status().reference == rig.ids[a]);
    CHECK(rig.ts[c]->status().reference == rig.ids[a]);
    CHECK(absValue(rig.error(b, a)) < kHopUs);
    CHECK(rig.carrier(b) == "w1");
    // Running on: w2 is retried every 30 s and fails again, and every w1 round
    // resets the count -- a is never skipped, b never takes over. Had the w1
    // successes not reset failedRounds, w2's failures (the first at the start,
    // then at ~30 s and ~60 s) would have skipped a and b would have taken
    // over inside this window.
    CHECK(rig.watch(b, a, 90000) < kTwoHopsUs);
    CHECK(!rig.ts[b]->isReference());
    CHECK(rig.ts[b]->status().reference == rig.ids[a]);
    CHECK(rig.ts[c]->status().reference == rig.ids[a]);
    CHECK(rig.ts[c]->synced());
    CHECK(absValue(rig.error(c, a)) < kTwoHopsUs);
    CHECK(rig.carrier(b) == "w1");
}

TEST(timesync_a_reference_one_way_on_every_carrier_is_skipped) {
    // When *every* carrier to the reference is one-way, the offer-level skip
    // does fire: three consecutive unanswered rounds (kMaxRefFailRounds,
    // timesync.cpp:911) mark the offer skipped (failRef, timesync.cpp:908),
    // bestActing() finds no reference to follow, the node goes vacant, and as
    // the only candidate left it takes over after the takeover delay. This is
    // the other side of the interaction the case above covers: one silent
    // carrier is not enough (the healthy one resets failedRounds), all of them
    // are.
    //
    // Scenario: candidates a (lowest MAC, acts) and b, on a discovery carrier
    // (the engine, as on a board) and a fake wire. b follows a; then both
    // carriers go one-way for a: the radio drops every frame to it (linkModel)
    // and the wire goes silent. a's own announcements still reach b over the
    // radio, so a's offer stays heard and cannot expire or be lost -- the only
    // way b can stop following a is the skip.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp", 1);
    size_t a = rig.add(TimeRole::Candidate, 4000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 15e-6);
    rig.addRadio(a);
    rig.addRadio(b);
    udp.join(a, *rig.ts[a]);
    udp.join(b, *rig.ts[b]);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->synced(); }, 10000));
    CHECK(rig.ts[b]->status().reference == rig.ids[a]);
    rig.net.linkModel = [a](size_t, size_t to, PhyRate, float) { return to == a ? 1.0 : 0.0; };
    udp.silent[a] = true;
    // b's rounds fail -- one carrier, then the other -- and after three
    // consecutive failures a is skipped: b finds no reference to follow, goes
    // vacant, and as the only candidate left takes over after the takeover
    // delay (5 s).
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->isReference(); }, 20000));
    CHECK(rig.ts[b]->status().reference != rig.ids[a]);
    // The skip is per follower: a's frames to b are fine and b's are dropped,
    // so a has heard nothing new and keeps acting for itself -- two time
    // bases, as the election comments describe.
    CHECK(rig.ts[a]->isReference());
    // And it stays the reference: running on, nothing brings a back (a skipped
    // offer is only tried again after kRefSkipMs, 10 minutes).
    rig.net.run(15000);
    CHECK(rig.ts[b]->isReference());
    CHECK(rig.ts[b]->status().reference != rig.ids[a]);
}

TEST(timesync_a_one_way_pair_on_a_single_wire) {
    // FakeWire's per-node flags drop everything a node touches, both ways
    // (silent), so a link one-way for a single pair -- a follower hears the
    // reference's offer beacons, but every request it sends is lost -- was not
    // expressible on one wire: the skip-interaction cases split it over the
    // radio (linkModel) and a wire. The per-pair loss hook expresses it on one
    // wire: packets from the follower to the reference are dropped at
    // delivery, everything else arrives. reaches() and send() do not see the
    // hook, so the follower's carrier still reports its sends, as on a link
    // that receives poorly.
    //
    // Scenario (as timesync_a_reference_one_way_on_every_carrier_is_skipped,
    // on the wire alone): candidates a (lowest MAC) and b on one wire. b
    // follows a on a's offer beacons; every request b sends a is lost, so its
    // rounds never answer: after kMaxRefFailRounds (3) unanswered rounds b
    // skips a (for kRefSkipMs, 10 minutes) and, hearing no other reference,
    // takes over after the takeover delay (5 s). a hears nothing from b --
    // every b->a packet is lost, b's beacons included -- and keeps acting for
    // itself: two time bases, as the election comments describe.
    //
    // The counters tell the skip's cause apart from an expired offer: b's
    // rounds went out and were lost (lost), while a's beacons kept arriving
    // (heard) -- the offer b skipped was heard to the end, never expired.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp", 1);
    size_t a = rig.add(TimeRole::Candidate, 4000000000ull, 0), b = rig.add(TimeRole::Candidate, 1000ull, 15e-6);
    udp.join(a, *rig.ts[a]);
    udp.join(b, *rig.ts[b]);
    size_t lost = 0, heard = 0;
    udp.loss = [&](size_t from, size_t to) {
        if (from == b && to == a) { ++lost; return true; }
        if (from == a && to == b) ++heard;
        return false;
    };
    rig.start();
    // The candidates listen first: a (lowest MAC, no offer ahead of it) acts
    // after the takeover delay (5 s); b waits twice that (an offer -- a's --
    // is ahead of it). b follows a on a's acting beacon; its rounds are lost
    // and never answer.
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->status().reference == rig.ids[a]; }, 10000));
    CHECK(heard > 0);  // a's beacons arrived: following a needs a heard offer
    // The failed rounds skip a and b takes over (vacant again, nothing ahead
    // of it now: the takeover delay, 5 s).
    CHECK(rig.net.runUntil([&] { return rig.ts[b]->isReference(); }, 20000));
    CHECK(lost > 0);  // b's rounds went out and were lost: the skip is from failed rounds
    CHECK(rig.ts[b]->status().reference != rig.ids[a]);
    CHECK(rig.ts[a]->isReference());  // a hears nothing from b and keeps acting
    // It stays: running on, a keeps beaconing (heard grows -- the skipped
    // offer never expires on b's side) and b's beacons stay lost (lost grows).
    size_t heardAt = heard, lostAt = lost;
    rig.net.run(15000);
    CHECK(rig.ts[b]->isReference());
    CHECK(rig.ts[a]->isReference());
    CHECK(heard > heardAt);
    CHECK(lost > lostAt);
}

TEST(timesync_a_refused_send_retries_instead_of_failing_the_link) {
    // A carrier that refuses a send -- a status other than Ok or QueueFull,
    // e.g. LinkError because the destination is unknown -- must not hold the
    // round open: per the TimeCarrier::send contract (timesync.h:116-120)
    // anything other than Ok means "not sent", so sendRequest() retries
    // shortly and records nothing, as it does for QueueFull. It used to
    // record an Exchange for any status but QueueFull: the round waited out
    // kRoundGraceMs (300 ms) for an answer that could never come, endRound()
    // saw answered == 0, failed the link for kLinkRetryMs (30 s) and, after
    // three such rounds, skipped the reference for kRefSkipMs.
    //
    // Scenario: the follower's only carrier refuses its sends (LinkError,
    // e.g. the destination is unknown to it) while reaches() still says
    // true. It must keep retrying -- the wire sees the attempts -- and once
    // the carrier takes sends again the follower synchronizes and stays
    // accurate.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp");
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    for (size_t i : {ref, f}) udp.join(i, *rig.ts[i]);
    rig.start();
    udp.refuse[f] = true;
    rig.net.run(1000);
    // Hundreds of attempts in the second: the refused request is retried, not
    // recorded. Before the fix one round's eight requests went out, then the
    // round sat out its grace period for an answer that can never come and
    // failed the link (and, after three such rounds, skipped the reference).
    CHECK(udp.at[f]->attempts > 100);
    // The carrier takes sends again: the open round goes through at once.
    udp.refuse[f] = false;
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 5000));
    CHECK(rig.watch(f, ref, 10000) < kHopUs);
}

TEST(timesync_retries_when_no_carrier_is_usable) {
    // A follower with a configured reference whose carriers are all left out
    // of the order has no usable carrier: pickLink() skips every link whose
    // rank is kUnused (timesync.cpp:238) and returns -1, and the round start
    // retries after kFastIntervalMs (:672-673) instead of running rounds
    // nobody can carry. The configured reference stays -- evaluate() re-adopts
    // it every tick (:477-479) -- so the node neither drops it nor asks every
    // second of a reference it cannot reach.
    //
    // reaches() is not what gates this: a carrier that does not reach the
    // reference is still picked, demoted (pickLink's rank, :241-246), so the
    // round goes out and fails -- the one-way cases cover that. kUnused, set
    // by setCarrierOrder() when a carrier is left out of the order, is the
    // way to make pickLink() return -1.
    //
    // Scenario (as timesync_an_excluded_carrier_stops_counting_its_offers and
    // timesync_a_refused_send_retries_instead_of_failing_the_link, same rig):
    // a reference and a follower on one wire, the follower configured on the
    // reference (setReference); it syncs. Then the follower's only carrier is
    // left out of the order (setCarrierOrder naming no carrier): nothing goes
    // through it any more. No request may go out while no carrier is usable,
    // and the reference stays. Back in the order: the rounds resume and the
    // sync stays accurate.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp");
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    for (size_t i : {ref, f}) udp.join(i, *rig.ts[i]);
    rig.start();
    rig.ts[f]->setReference(rig.ids[ref], rig.net.now());
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 10000));
    // Left out of the order: nothing goes through the wire any more, and the
    // configured reference stays.
    CHECK_EQ(rig.ts[f]->setCarrierOrder(nullptr, 0, rig.net.now()), 0u);
    const size_t attempts = udp.at[f]->attempts;
    rig.net.run(5000);
    CHECK_EQ(udp.at[f]->attempts, attempts);  // no round went out: no carrier is usable
    CHECK(rig.ts[f]->status().reference == rig.ids[ref]);  // the reference stays
    // Back in the order: the next round goes out and the sync stays accurate.
    const char* order[] = {"udp"};
    CHECK_EQ(rig.ts[f]->setCarrierOrder(order, 1, rig.net.now()), 1u);
    CHECK(rig.net.runUntil([&] { return udp.at[f]->attempts > attempts; }, 5000));
    CHECK(rig.watch(f, ref, 10000) < kHopUs);
}

TEST(timesync_retries_the_round_when_the_heap_cannot_hold_it) {
    // A round's exchanges -- samples × sizeof(Exchange) -- are allocated at
    // the first round start; a short heap there must not break the round:
    // the node defers it and tries again after kFastIntervalMs
    // (timesync.cpp:678-683).
    //
    // Scenario: a reference and a follower on one wire, the follower
    // configured on the reference (setReference, so it has one without a
    // round). A heap limit one byte short of the exchanges' size is in place
    // when the follower's first round-start tick runs: the allocation is
    // refused (heapRefusals counts it) and holds nothing, no request goes
    // out, the follower does not sync; with the heap free again the deferred
    // round goes out and the sync stays accurate.
    //
    // The limit phase ticks the follower directly from the test thread: the
    // rig's tickers run inside the sim's exempt scope (sim_network.h:190,
    // 251), where heap::allocate bypasses the limit; a direct call counts.
    const size_t before = testing::heapUsed();
    const size_t refusals = testing::heapRefusals();
    {
        CarrierRig rig;
        FakeWire& udp = rig.wire("udp");
        size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
        for (size_t i : {ref, f}) udp.join(i, *rig.ts[i]);
        rig.start();
        rig.ts[f]->setReference(rig.ids[ref], rig.net.now());
        // A round's exchanges: config_.samples (the default, 8, timesync.h:45) ×
        // sizeof(Exchange) (private, timesync.h:250-256 -- uint32 + bool +
        // 6 × uint64, padded to 56 bytes) = 448. One byte short of it: the
        // rig holds everything else it needs, the round's exchanges do not.
        constexpr size_t kExchanges = 8 * 56;
        const size_t held = testing::heapUsed();
        {
            testing::HeapLimit limit(kExchanges - 1);
            // The follower's first round-start tick, counted: the exchanges_
            // allocation is refused and the round deferred (timesync.cpp:680-683).
            rig.ts[f]->tick(rig.net.now());
        }
        CHECK_EQ(testing::heapUsed(), held);  // the refused allocation held nothing
        CHECK(testing::heapRefusals() > refusals);  // it met the limit
        CHECK_EQ(udp.at[f]->attempts, 0u);  // no round went out
        CHECK(!rig.ts[f]->synced());
        CHECK(rig.ts[f]->status().reference == rig.ids[ref]);  // the reference stays
        // The heap frees: the deferred round goes out and the sync stays
        // accurate.
        CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 10000));
        CHECK(rig.watch(f, ref, 10000) < kHopUs);
    }
    // The rounds' exchanges are held until the TimeSync ends -- its destructor
    // is the only release (timesync.cpp:120-123) -- and with the rig gone the
    // heap is back to what the test started with.
    CHECK_EQ(testing::heapUsed(), before);
}

TEST(timesync_an_excluded_carrier_stops_counting_its_offers) {
    // A carrier left out of the order goes out of the election: setCarrierOrder()
    // drops what it carried ("nothing goes through it any more"). The transport
    // keeps delivering its discovery events (the carrier stays attached and
    // tick() still polls it), and those must not bring the offers back: the node
    // would follow a reference none of its carriers reaches, asking it every
    // second of one that can't, and a candidate would never take over.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp", 1);
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    rig.addRadio(ref);
    EngineTimeCarrier& c = rig.addRadio(f);
    udp.join(ref, *rig.ts[ref]);
    udp.join(f, *rig.ts[f]);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 10000));
    // Left out: what it carried goes with it, the reference stays (it is on udp too).
    const char* order[] = {"udp"};
    CHECK_EQ(rig.ts[f]->setCarrierOrder(order, 1, rig.net.now()), 1u);
    CHECK(rig.ts[f]->status().reference == rig.ids[ref]);
    // An acting reference with a lower MAC than the one followed, heard only
    // through the excluded carrier's discovery.
    Mac x;
    const uint8_t xb[6] = {0x01, 0x00, 0x00, 0x00, 0x00, 0x01};
    memcpy(x.bytes, xb, sizeof(x.bytes));
    PeerInfo p;
    p.mac = Mac{{0x02, 0, 0, 0, 0, 0x55}};  // its ESP-NOW address
    p.deviceId = x;                         // the device id the other carriers name it by
    p.timeReference = true;
    c.peerEvent(PeerEvent::Found, p);
    rig.ts[f]->tick(rig.net.now());
    CHECK(rig.ts[f]->status().reference == rig.ids[ref]);  // x's offer did not come back
}

TEST(timesync_answers_on_the_carrier_asked) {
    // One reference serves a follower on each carrier.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp", 1);
    FakeWire& radio = rig.wire("radio", 2);
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), a = rig.add(TimeRole::Follow, 1234ull, 30e-6),
           b = rig.add(TimeRole::Follow, 99999ull, -25e-6);
    udp.join(ref, *rig.ts[ref]);
    radio.join(ref, *rig.ts[ref]);
    udp.join(a, *rig.ts[a]);
    radio.join(b, *rig.ts[b]);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.allSynced(); }, 10000));
    rig.net.run(30000);
    CHECK(rig.carrier(a) == "udp");
    CHECK(rig.carrier(b) == "radio");
    CHECK(absValue(rig.error(a, ref)) < kHopUs);
    CHECK(absValue(rig.error(b, ref)) < kHopUs);
    CHECK(absValue(rig.apart(a, b)) < kTwoHopsUs);
}

TEST(timesync_calibration_is_kept_per_carrier) {
    // Requests wait 2 ms after their stamps on udp, none on radio: each
    // carrier has its own correction, and a failover doesn't carry one over.
    CarrierRig rig;
    rig.configure = [](size_t, TimeSyncConfig& c) { c.calibrationIntervalMs = 10000; };
    FakeWire& udp = rig.wire("udp", 1);
    FakeWire& radio = rig.wire("radio", 1);
    udp.requestDelayMs = 2;
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 35e-6);
    for (size_t i : {ref, f}) {
        udp.join(i, *rig.ts[i]);
        radio.join(i, *rig.ts[i]);
    }
    rig.start();
    rig.net.run(90000);
    TimeSyncStatus s = rig.ts[f]->status();
    CHECK(std::string(s.carrier) == "udp");
    CHECK(absValue(rig.error(f, ref)) < 50);
    CHECK(s.calibrationUs > 900 && s.calibrationUs < 1100);

    udp.unplugged[f] = true;
    CHECK(rig.watch(f, ref, 60000) < 300);
    s = rig.ts[f]->status();
    CHECK(std::string(s.carrier) == "radio");
    CHECK(absValue(s.calibrationUs) < 50);
    CHECK(s.calibrations >= 3u);

    udp.unplugged[f] = false;  // its correction is still there
    CHECK(rig.watch(f, ref, 30000) < 300);
    s = rig.ts[f]->status();
    CHECK(std::string(s.carrier) == "udp");
    CHECK(s.calibrationUs > 900 && s.calibrationUs < 1100);
}

TEST(timesync_one_clock_over_nowtp_and_udp) {
    // The reference on both, with ESP-NOW sending from another address than
    // its device id (its soft-AP's): one follower on each, both on its time.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp", 1);
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0, deviceMac(0x10)),
           a = rig.add(TimeRole::Follow, 1234ull, 30e-6), b = rig.add(TimeRole::Follow, 99999ull, -25e-6);
    rig.addRadio(ref);
    udp.join(ref, *rig.ts[ref]);
    rig.addRadio(a);
    udp.join(b, *rig.ts[b]);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.allSynced(); }, 10000));
    rig.net.run(30000);
    CHECK(rig.carrier(a) == "nowtp");
    CHECK(rig.carrier(b) == "udp");
    CHECK(rig.ts[a]->status().reference == deviceMac(0x10));
    CHECK(rig.ts[b]->status().reference == deviceMac(0x10));
    CHECK(absValue(rig.error(a, ref)) < kHopUs);
    CHECK(absValue(rig.error(b, ref)) < kHopUs);
    const PeerInfo* p = rig.disc[a]->find(rig.net.mac(ref));
    CHECK(p && p->deviceId == deviceMac(0x10) && p->timeReference);

    // A follower on both, with the reference named the same on each: one
    // reference, followed over the first carrier, then the other.
    size_t c = rig.add(TimeRole::Candidate, 5555ull, 10e-6);
    udp.join(c, *rig.ts[c]);
    rig.addRadio(c);
    rig.disc[c]->start(rig.net.now());
    rig.ts[c]->start(rig.net.now());
    CHECK(rig.net.runUntil([&] { return rig.ts[c]->synced(); }, 10000));
    rig.net.run(20000);
    CHECK(rig.carrier(c) == "udp");
    CHECK(rig.ts[c]->status().reference == deviceMac(0x10));
    CHECK(!rig.ts[c]->isReference());
    udp.unplugged[c] = true;
    CHECK(rig.watch(c, ref, 20000) < kHopUs);
    CHECK(rig.carrier(c) == "nowtp");
}

TEST(timesync_engine_carrier_queues_for_another_task) {
    // The TimeSync of node f takes what ESP-NOW brings in its own tick().
    CarrierRig rig;
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    rig.addRadio(ref);
    EngineTimeCarrier& c = rig.addRadio(f);
    CountingGuard guard;
    int wakes = 0;
    CHECK(c.setQueued([&wakes] { wakes++; }));
    c.setGuard(&guard);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 10000));
    rig.net.run(20000);
    CHECK(absValue(rig.error(f, ref)) < kHopUs);
    CHECK(rig.carrier(f) == "nowtp");
    CHECK(wakes > 20);
    CHECK(guard.entered > 20);
    CHECK_EQ(guard.depth, 0);
    CHECK_EQ(c.dropped(), 0u);

    // Queued, then not delivered until the TimeSync ticks.
    c.peerEvent(PeerEvent::Lost, *rig.disc[f]->find(rig.net.mac(ref)));
    CHECK(c.pending());
    Deadline d(rig.net.now());
    rig.ts[f]->nextTick(d);
    CHECK(d.set() && d.delay() == 0);

    // Detached (the transport ended): its offers go, and nothing more is sent.
    c.attach(nullptr, nullptr);
    guard.open = false;
    rig.ts[f]->tick(rig.net.now());
    CHECK(!c.pending());
    CHECK(std::string(rig.carrier(f)).empty());
    CHECK(!c.reaches(rig.ids[ref]));
    uint32_t token = 0;
    const uint8_t ping[1] = {0};
    CHECK(c.send(rig.ids[ref], ping, 1, &token) == Status::InvalidState);
    CHECK(rig.ts[f]->synced());  // the estimate stays until it goes stale
}

TEST(timesync_a_full_inbox_drops_and_flushes_its_reset) {
    // The queued carrier's inbox holds fifteen reports; a sixteenth is
    // dropped and counted. Detaching queues a reset that makes the core
    // forget what the carrier reported, and if the inbox is full when it
    // would go in, the reset waits — carried, in order, by the next report
    // to arrive.
    CarrierRig rig;
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    rig.addRadio(ref);
    EngineTimeCarrier& c = rig.addRadio(f);
    CHECK(c.setQueued(nullptr));
    rig.start();

    PeerInfo x;
    x.mac = deviceMac(0x60);
    x.deviceId = x.mac;  // the carrier names peers by device id
    x.timeReference = true;  // acting, so following it is visible
    auto found = [&](const Mac& mac) {
        PeerInfo p = x;
        p.mac = mac;
        p.deviceId = mac;
        c.peerEvent(PeerEvent::Found, p);
    };

    // Fifteen fit, the sixteenth is dropped.
    for (int k = 0; k < 16; ++k) found(x.mac);
    CHECK_EQ(c.dropped(), 1u);
    CHECK(c.pending());

    // Detaching queues a reset; the inbox is full, so it has to wait.
    c.attach(nullptr, nullptr);
    CHECK_EQ(c.dropped(), 2u);
    // And another report can't go in either: the reset stays waiting.
    found(x.mac);
    CHECK_EQ(c.dropped(), 3u);

    // The tick drains what was queued: f follows the offered reference.
    rig.ts[f]->tick(rig.net.now());
    CHECK(!c.pending());
    CHECK(rig.ts[f]->status().reference == x.mac);
    CHECK(!rig.carrier(f).empty());

    // The next report carries the reset ahead of itself: it clears x, and
    // the candidate that follows does not bring the reference back. The
    // status keeps naming x (the estimate stays until it goes stale), but
    // nothing is followed any more.
    PeerInfo y;
    y.mac = deviceMac(0x70);
    y.deviceId = y.mac;
    y.timeCandidate = true;
    c.peerEvent(PeerEvent::Found, y);
    CHECK_EQ(c.dropped(), 3u);
    rig.ts[f]->tick(rig.net.now());
    CHECK(!c.pending());
    CHECK(rig.carrier(f).empty());
}

TEST(timesync_an_offer_lost_to_a_full_inbox_is_made_up_for) {
    // f's TimeSync is held up while a big network answers: the inbox is full
    // when the reference is found. Discovery reports it once, so the carrier
    // has to ask it again.
    CarrierRig rig;
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 30e-6);
    rig.addRadio(ref);
    EngineTimeCarrier& c = rig.addRadio(f);
    CountingGuard guard;
    CHECK(c.setQueued(nullptr));
    c.setGuard(&guard);
    rig.start();
    auto fill = [&] {
        for (uint8_t k = 0; k < 15; ++k) {
            PeerInfo p;
            p.mac = p.deviceId = deviceMac(static_cast<uint8_t>(0x80 + k));
            c.peerEvent(PeerEvent::Found, p);
        }
    };
    auto offered = [&] {
        const PeerInfo* p = rig.disc[f]->find(rig.net.mac(ref));
        return p && p->timeReference && p->timeSynced;
    };
    for (int i = 0; i < 5000 && !offered(); ++i) {
        fill();
        rig.net.run(1);
    }
    CHECK(offered());
    CHECK(c.dropped() > 0);
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 10000));

    // Lost in the same way: it is no longer followed.
    rig.net.node(ref).online = false;
    for (int i = 0; i < 60000 && rig.disc[f]->find(rig.net.mac(ref)); ++i) {
        fill();
        rig.net.run(1);
    }
    CHECK(rig.disc[f]->find(rig.net.mac(ref)) == nullptr);
    rig.net.run(10);
    CHECK(rig.carrier(f).empty());
    CHECK(!c.pending());
    CHECK_EQ(guard.depth, 0);
}

TEST(timesync_network_time_reads_from_another_task) {
    // Rounds update the estimate while another thread converts: every read
    // sees one whole estimate (a torn one, mixing two rounds, would be off by
    // the drift over the seconds between them). A smoke test: on the host,
    // even an unguarded copy is rarely caught mid-write.
    CarrierRig rig;
    FakeWire& udp = rig.wire("udp");
    size_t ref = rig.add(TimeRole::Reference, 8000000000ull, 0), f = rig.add(TimeRole::Follow, 1234ull, 40e-6);
    udp.join(ref, *rig.ts[ref]);
    udp.join(f, *rig.ts[f]);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 5000));
    uint64_t local = rig.net.node(f).clockUs(rig.net.now()) + 5000000;
    std::atomic<bool> done{false};
    std::atomic<uint32_t> reads{0}, torn{0};
    TimeSync* t = rig.ts[f].get();
    std::thread reader([&] {
        while (!done.load()) {
            // Two calls: compared only when no round changed the estimate between them.
            uint64_t n = t->toNetwork(local);
            int64_t back = static_cast<int64_t>(t->toLocal(n) - local);
            if (t->toNetwork(local) == n && (back > 2 || back < -2)) torn++;
            if (!t->isReference() && t->role() != TimeRole::Follow) torn++;
            reads++;
        }
    });
    rig.net.run(60000);
    done = true;
    reader.join();
    CHECK_EQ(torn.load(), 0u);
    CHECK(reads.load() > 1000u);
    CHECK(absValue(rig.error(f, ref)) < kHopUs);
}

// The names are what operators read in logs: every value has one, no two share it.
TEST(time_role_names_are_non_empty_and_unique) {
    const TimeRole values[] = {TimeRole::Off, TimeRole::Follow, TimeRole::Candidate, TimeRole::Reference};
    for (const TimeRole r : values) CHECK(std::strlen(toString(r)) > 0);
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        for (size_t j = i + 1; j < sizeof(values) / sizeof(values[0]); ++j)
            CHECK(std::strcmp(toString(values[i]), toString(values[j])) != 0);
    CHECK(std::strcmp(toString(static_cast<TimeRole>(255)), "?") == 0);
}

// A follower gone for good is measured until it has been silent for 30 s, not
// again from 2^31 ms (24.8 days) later on, when its last request would seem
// to lie ahead.
TEST(timesync_does_not_measure_a_follower_gone_for_weeks) {
    TimeRig rig;
    size_t ref = rig.add(true, 8000000000ull, 0), f = rig.add(false, 1234ull, 30e-6);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.ts[f]->synced(); }, 20000));
    rig.net.run(20000);
    auto measured = [&] {
        size_t n = 0;
        for (const sim::Frame& fr : rig.net.log) {
            if (fr.from == ref && fr.dst == rig.net.mac(f) && fr.data.size() > 5 && fr.data[2] == kTimeSyncPort &&
                fr.data[5] == 1) {
                n++;
            }
        }
        return n;
    };
    CHECK(measured() > 0);  // its rounds are what this is about
    rig.net.node(f).online = false;
    uint32_t gone = rig.net.now();
    rig.net.run(60000);
    size_t before = measured();
    rig.net.skipDays(24);
    rig.net.skip(gone + 0x80000000u - rig.net.now());
    rig.net.run(120000);
    CHECK_EQ(measured(), before);
}
