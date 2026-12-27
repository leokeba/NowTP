// Host-side tests for the NowTP protocol engine: gates, deadlines and heap sweeps.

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

constexpr size_t kHeapSweepMax = 24 * 1024;
constexpr size_t kHeapSweepStep = 512;

// NowTP's work on behalf of the test (send(), service ticks) is counted.
template <class F>
void counted(F f) {
    testing::HeapCounted nowtp;
    f();
}

}  // namespace

// ---------------------------------------------------------------------------
// Application callbacks without the lock (CallbackGate)
TEST(gate_brackets_application_callbacks_only) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    TestGate ga, gb;
    net.engine(a).setCallbackGate(&ga);
    net.engine(b).setCallbackGate(&gb);
    int appRx = -1, serviceRx = -1, appDone = -1, serviceDone = -1;
    net.engine(b).listen(1, [&](const Message&) { appRx = gb.depth; });
    net.engine(b).listen(kStreamPort, [&](const Message&) { serviceRx = gb.depth; });
    auto msg = pattern(600);
    net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), reliable(), [&](Status) { appDone = ga.depth; },
                       net.now());
    net.engine(a).send(net.mac(b), kStreamPort, msg.data(), msg.size(), reliable(),
                       [&](Status) { serviceDone = ga.depth; }, net.now());
    CHECK(net.runUntil([&] { return appDone >= 0 && serviceDone >= 0; }));
    CHECK_EQ(appRx, 1);
    CHECK_EQ(appDone, 1);
    CHECK_EQ(serviceRx, 0);  // NowTP's own services keep the lock
    CHECK_EQ(serviceDone, 0);
}


// ---------------------------------------------------------------------------
// Deadlines: when tick() has work next, so that a poller can sleep until then
// (EspNowTransport::pollDelayMs()). NOWTP_SPARSE_TICKS=1 runs every test
// ticking only then; these check that idle nodes do sleep.
TEST(deadline_takes_the_earliest_time) {
    Deadline d(1000);
    CHECK(!d.set());
    CHECK_EQ(d.delay(), UINT32_MAX);
    CHECK_EQ(d.delay(250), 250u);
    d.at(1500);
    CHECK_EQ(d.delay(), 500u);
    d.in(20);
    d.at(1600);
    CHECK_EQ(d.delay(), 20u);
    d.at(900);  // already past: due now
    CHECK_EQ(d.delay(), 0u);
    Deadline w(0xFFFFFFF0u);
    w.at(0x10);  // across the wrap
    CHECK_EQ(w.delay(), 0x20u);
}


// The event queue orders times as int32 differences: a frame the driver holds
// in its queue long enough to cross the ms clock's wrap must still go on air,
// and be reported sent, late. (Under NOWTP_CLOCK_START=0xFFFFF000 it used to
// drain at the next millisecond.)
TEST(sim_reports_a_queued_frame_after_the_clock_wrap) {
    sim::Network net;
    // The engine must not give up on the frame (frame sent report, message
    // timeout) before the driver's 40 s queue has done with it.
    Config cfg;
    cfg.sendTimeoutMs = 60000;
    cfg.frameSentTimeoutMs = 60000;
    size_t a = net.addNode();
    size_t b = net.addNode(cfg);
    net.node(b).txQueueMs = 40000;
    uint32_t t = net.now();
    bool done = false;
    uint32_t at = 0;
    std::vector<uint8_t> data = {1, 2, 3};
    net.engine(b).send(net.mac(a), 1, data.data(), data.size(), SendOptions(),
                       [&](Status) {
                           done = true;
                           at = net.now();
                       },
                       t);
    CHECK(net.runUntil([&] { return done; }, 50000));
    CHECK_EQ(at, t + 40001u);  // on air after the queue, reported one ms later
}


TEST(idle_services_sleep_between_their_timers) {
    TimeRig rig;
    rig.net.sparse = true;
    size_t ref = rig.add(true, 5000000000ull, 0), b = rig.add(false, 1234567890ull, 20e-6);
    rig.add(false, 777000000ull, -15e-6);
    rig.start();
    rig.net.run(30000);  // synchronized, past the fast first rounds
    CHECK(rig.allSynced());
    size_t run = rig.net.ticksRun, skipped = rig.net.ticksSkipped;
    rig.net.run(60000);
    CHECK(rig.allSynced());
    CHECK(absValue(rig.error(b, ref)) < 2000);
    run = rig.net.ticksRun - run;
    skipped = rig.net.ticksSkipped - skipped;
    std::printf("    3 nodes, 60 s idle: %zu of %zu ticks run\n", run, run + skipped);
    CHECK(run * 20 < run + skipped);
}


// ---------------------------------------------------------------------------
// Short heaps. Each test runs a scenario at every heap size from 0 to 24 KB
// above what is held, in 512-byte steps. Only what NowTP takes counts; the
// simulator and the test's own memory are exempt. An operator new past the
// limit aborts the test program, as it would abort the device; NowTP's
// malloc() fails softly there and must be handled. Afterwards the limit is
// lifted, traffic must flow again, and everything NowTP took must be back.
TEST(heap_engine_survives_any_heap_size) {
    size_t refusals = testing::heapRefusals();
    for (size_t above = 0; above <= kHeapSweepMax; above += kHeapSweepStep) {
        size_t before = testing::heapUsed();
        {
            testing::HeapExempt test;
            sim::Network net(static_cast<uint32_t>(above));
            net.airLoss = 0.05;
            Config cfg;
            cfg.maxMessageSize = 4096;
            size_t a = net.addNode(cfg), b = net.addNode(cfg), c = net.addNode(cfg);
            Inbox inbox;
            net.engine(b).listen(1, inbox.handler());
            // Captures past std::function's own buffer: copying it would take heap.
            uint64_t state[6] = {};
            net.engine(b).listen(2, [state](const Message& m) { m.refused = m.len % 2 == state[0]; });
            auto big = pattern(3000), small = pattern(100), medium = pattern(600), odd = pattern(601);
            {
                testing::HeapLimit limit(above);
                for (int round = 0; round < 6; ++round) {
                    const std::vector<uint8_t>& refusedOrNot = round % 2 ? odd : medium;
                    counted([&] {
                        for (size_t from : {a, c}) {
                            Engine& e = net.engine(from);
                            e.send(net.mac(b), 1, big.data(), big.size(), reliable(), nullptr, net.now());
                            e.send(net.mac(b), 1, small.data(), small.size(), reliable(), nullptr, net.now());
                            e.send(net.mac(b), 1, medium.data(), medium.size(), latest(), nullptr, net.now());
                            e.send(net.mac(b), 2, refusedOrNot.data(), refusedOrNot.size(), reliable(), nullptr,
                                   net.now());
                            e.send(Mac::broadcast(), 1, medium.data(), medium.size(), SendOptions(), nullptr,
                                   net.now());
                        }
                    });
                    net.run(250);
                }
                net.run(2500);  // everything queued finishes or times out
            }
            Outcome out;
            net.engine(a).send(net.mac(b), 1, big.data(), big.size(), reliable(), out.handler(), net.now());
            CHECK(net.runUntil([&] { return out.done; }));
            CHECK(out.status == Status::Ok);
        }
        CHECK_EQ(testing::heapUsed(), before);
    }
    CHECK(testing::heapRefusals() > refusals);
}


TEST(heap_security_survives_any_heap_size) {
    for (size_t above = 0; above <= kHeapSweepMax; above += kHeapSweepStep) {
        size_t before = testing::heapUsed();
        {
            testing::HeapExempt test;
            SecureRig rig;
            size_t a = rig.add(testKey()), b = rig.add(testKey()), stranger = rig.add(pattern(32, 3));
            Inbox inbox;
            rig.net.engine(b).listen(1, inbox.handler());
            auto big = pattern(3000), small = pattern(100);
            {
                testing::HeapLimit limit(above);
                for (int round = 0; round < 4; ++round) {
                    counted([&] {
                        for (size_t from : {a, stranger}) {
                            Engine& e = rig.net.engine(from);
                            e.send(rig.net.mac(b), 1, big.data(), big.size(), reliable(), nullptr, rig.net.now());
                            e.send(rig.net.mac(b), 1, small.data(), small.size(), reliable(), nullptr,
                                   rig.net.now());
                            e.send(Mac::broadcast(), 1, small.data(), small.size(), SendOptions(), nullptr,
                                   rig.net.now());
                        }
                    });
                    rig.net.run(300);
                }
                rig.net.run(2500);
            }
            CHECK(rig.sendWait(a, b, 1, big, reliable()) == Status::Ok);
            CHECK(inbox.meta.back().authenticated);
        }
        CHECK_EQ(testing::heapUsed(), before);
    }
}


TEST(heap_discovery_survives_any_heap_size) {
    for (size_t above = 0; above <= kHeapSweepMax; above += kHeapSweepStep) {
        size_t before = testing::heapUsed();
        {
            testing::HeapExempt test;
            DiscoveryRig rig;
            DiscoveryConfig cfg;
            cfg.announceIntervalMs = 300;
            cfg.peerTimeoutMs = 1000;
            for (int i = 0; i < 4; ++i) {
                cfg.metadata = pattern(40 + 30 * static_cast<size_t>(i), static_cast<uint32_t>(i));
                rig.add("a node with a long name " + std::to_string(i), cfg);  // past std::string's own buffer
            }
            auto drive = [&](uint32_t ms) {
                for (uint32_t t = 0; t < ms; ++t) {
                    rig.net.step();
                    counted([&] {
                        for (auto& d : rig.nodes) d->tick(rig.net.now());
                    });
                }
            };
            {
                testing::HeapLimit limit(above);
                // start() and stop() are the application's set-up, not counted;
                // what the others do on hearing them is.
                for (auto& d : rig.nodes) d->start(rig.net.now());
                drive(1500);
                uint8_t meta[100] = {9};
                rig.nodes[1]->setMetadata(meta, sizeof(meta), rig.net.now());
                rig.nodes[2]->stop(rig.net.now());
                drive(500);
                rig.nodes[2]->start(rig.net.now());
                drive(1500);
            }
            drive(1500);
            for (auto& d : rig.nodes) CHECK_EQ(d->peers().size(), 3u);
        }
        CHECK_EQ(testing::heapUsed(), before);
    }
}


// The responder answers whatever a peer asks; the procedures are the
// application's (not counted), but what they do on received frames is.
TEST(heap_diagnostics_survives_any_heap_size) {
    for (size_t above = 0; above <= kHeapSweepMax; above += kHeapSweepStep) {
        size_t before = testing::heapUsed();
        {
            testing::HeapExempt test;
            DiagRig rig;
            size_t a = rig.add(), b = rig.add();
            rig.startDiscovery();
            std::vector<ProbeStep> steps = {ProbeStep(PhyRate::B1M, 0), ProbeStep(PhyRate::G24M, 15)};
            {
                testing::HeapLimit limit(above);
                std::vector<ProbeResult> fwd, rev;
                rig.diag[a]->ping(rig.net.mac(b));
                rig.diag[a]->measure(rig.net.mac(b), steps, 5, &fwd, &rev);
                rig.net.run(500);
            }
            CHECK(rig.diag[a]->ping(rig.net.mac(b)) == Status::Ok);
            std::vector<ProbeResult> fwd, rev;
            CHECK(rig.diag[a]->measure(rig.net.mac(b), steps, 5, &fwd, &rev) == Status::Ok);
            CHECK_EQ(rev.size(), 2u);
            CHECK_EQ(rev[0].received, 5);
            // The responder's radio is back to normal.
            CHECK(rig.net.node(b).radio.bcast == PhyRate::Default);
            CHECK(rig.net.node(b).radio.power == 20.0f);
        }
        CHECK_EQ(testing::heapUsed(), before);
    }
}


TEST(heap_streams_survive_any_heap_size) {
    std::vector<uint8_t> data = pattern(30000, 4);
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    StreamOptions o;
    o.chunkSize = 2000;
    o.window = 3;  // chunks arrive early and are held
    o.header = pattern(50);
    o.progress = [](uint32_t, uint32_t) {};
    for (size_t above = 0; above <= kHeapSweepMax; above += kHeapSweepStep) {
        size_t before = testing::heapUsed();
        {
            testing::HeapExempt test;
            StreamRig rig;
            rig.net.airLoss = 0.03;
            rig.net.appLoss = 0.05;  // a chunk left incomplete while the next one completes
            size_t a = rig.add(), b = rig.add();
            {
                testing::HeapLimit limit(above);
                Received& r = rig.receiver();
                rig.st[b]->onIncoming(collectInto(r));
                Outcome& out = rig.outcome();
                rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(), o,
                                rig.net.now());
                rig.net.runUntil([&] { return out.done; }, 20000);
            }
            Received& r = rig.receiver();
            rig.st[b]->onIncoming(collectInto(r));
            Outcome& out = rig.outcome();
            CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(), o,
                                  rig.net.now()) == Status::Ok);
            CHECK(rig.net.runUntil([&] { return out.done; }, 60000));
            CHECK(out.status == Status::Ok);
            CHECK(r.data == data);
        }
        CHECK_EQ(testing::heapUsed(), before);
    }
}

// A message held by a throttle can't go before the window is over: the engine
// names that time, or the message's deadline, never "now". A poller asked to
// come back at once would spin for as long as the message waits.
TEST(throttled_message_names_no_immediate_deadline) {
    sim::Network net{7};
    size_t a = net.addNode(), b = net.addNode();
    net.engine(a).throttle(net.mac(b), net.now() + 1000);
    static const uint8_t data[2] = {9, 9};
    Outcome out;
    net.engine(a).send(net.mac(b), 1, data, 2, SendOptions(), out.handler(), net.now());
    net.engine(a).tick(net.now());
    CHECK(net.log.empty());  // held
    Deadline d(net.now());
    net.engine(a).nextTick(d);
    CHECK(d.set());
    CHECK_EQ(d.delay(), 1000u);
    // And it goes when the window is over.
    CHECK(net.runUntil([&] { return out.done; }, 1100));
    CHECK(out.status == Status::Ok);
}
