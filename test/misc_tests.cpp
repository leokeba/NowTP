// Host-side tests for the NowTP protocol engine: streams, gates, deadlines and heap sweeps.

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

struct Received {
    std::vector<uint8_t> data;
    bool done = false;
    Status status = Status::Ok;
    StreamInfo info;
};

struct StreamRig {
    sim::Network net{13};
    std::mt19937 rng{2};
    // Before `st`: a stream still open when a test returns reports to its
    // receiver and sender as the Streams go.
    std::deque<Received> receivers;
    std::deque<Outcome> outcomes;
    std::vector<std::unique_ptr<Streams>> st;

    Received& receiver() {
        receivers.emplace_back();
        return receivers.back();
    }
    Outcome& outcome() {
        outcomes.emplace_back();
        return outcomes.back();
    }

    size_t add(Config cfg = Config()) {
        size_t i = net.addNode(cfg);
        st.emplace_back(new Streams(net.engine(i), [this] { return static_cast<uint32_t>(rng()); }));
        st[i]->start();
        net.tickers.push_back(
            sim::Ticker([this, i](uint32_t now) { st[i]->tick(now); }, [this, i](Deadline& d) { st[i]->nextTick(d); }, i));
        return i;
    }
};

StreamAcceptor collectInto(Received& r, bool accept = true, size_t failAt = SIZE_MAX) {
    // The application's memory, not NowTP's.
    return [&r, accept, failAt](const StreamInfo& info, StreamSink& sink) {
        testing::HeapExempt app;
        r.info = info;
        if (!accept) return false;
        sink.write = [&r, failAt](uint32_t offset, const uint8_t* d, size_t n) {
            testing::HeapExempt app;
            if (offset != r.data.size() || r.data.size() + n > failAt) return false;
            r.data.insert(r.data.end(), d, d + n);
            return true;
        };
        sink.done = [&r](Status s) {
            r.done = true;
            r.status = s;
        };
        return true;
    };
}

}  // namespace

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
// Streams
TEST(stream_transfers_large_data_under_loss) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    rig.net.airLoss = 0.05;
    rig.net.appLoss = 0.02;
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    std::vector<uint8_t> data = pattern(300 * 1024, 11);
    uint32_t lastRead = 0;
    bool inOrder = true;
    uint32_t progressCalls = 0;
    StreamOptions o;
    o.topic = 7;
    o.header = {1, 2, 3};
    o.progress = [&](uint32_t, uint32_t) { progressCalls++; };
    Outcome& out = rig.outcome();
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              inOrder = inOrder && offset == lastRead;
                              lastRead = offset + static_cast<uint32_t>(n);
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return out.done; }, 120000));
    if (out.status != Status::Ok) std::printf("    stream: %s after %u of %u bytes, receiver %s\n", toString(out.status), (unsigned)r.data.size(), (unsigned)data.size(), r.done ? toString(r.status) : "busy");
    CHECK(out.status == Status::Ok);
    CHECK(r.done);
    CHECK(r.status == Status::Ok);
    CHECK(r.data == data);
    CHECK(inOrder);
    CHECK_EQ(r.info.topic, 7);
    CHECK((r.info.header == std::vector<uint8_t>{1, 2, 3}));
    CHECK_EQ(r.info.size, data.size());
    CHECK_EQ(progressCalls, (data.size() + o.chunkSize - 1) / o.chunkSize);
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

TEST(stream_refused_or_aborted_by_receiver) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data = pattern(20000);
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    Received& refused = rig.receiver();
    rig.st[b]->onIncoming(collectInto(refused, false));
    Outcome& out = rig.outcome();
    rig.st[a]->send(rig.net.mac(b), 20000, reader, out.handler(), StreamOptions(), rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Rejected);

    Received& failing = rig.receiver();
    rig.st[b]->onIncoming(collectInto(failing, true, 9000));  // e.g. a flash write error
    Outcome& out2 = rig.outcome();
    rig.st[a]->send(rig.net.mac(b), 20000, reader, out2.handler(), StreamOptions(), rig.net.now());
    CHECK(rig.net.runUntil([&] { return out2.done; }));
    CHECK(out2.status == Status::Rejected);
    CHECK(failing.done);
    CHECK(failing.status == Status::Rejected);

    // Nobody listening for streams at all.
    rig.st[b]->stop();
    Outcome& out3 = rig.outcome();
    rig.st[a]->send(rig.net.mac(b), 100, reader, out3.handler(), StreamOptions(), rig.net.now());
    CHECK(rig.net.runUntil([&] { return out3.done; }));
    CHECK(out3.status == Status::Rejected);
}

// The sender's reader fails mid-transfer (e.g. a flash read error): unlike a
// failing sink, which the receiver reports as Rejected, the sender aborts and
// both sides end Cancelled.
TEST(stream_reader_failure_mid_transfer) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data = pattern(20000);
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    Outcome& out = rig.outcome();
    const uint32_t failAt = 2 * StreamOptions().chunkSize;  // after two whole chunks
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        if (offset >= failAt) return false;
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(), StreamOptions(),
                         rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Cancelled);
    CHECK(rig.net.runUntil([&] { return r.done; }));  // the abort reaches it after chunk 1
    CHECK(r.status == Status::Cancelled);
    CHECK(r.data.size() == failAt);  // the chunks read before the failure arrived in order
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

TEST(stream_cancel_and_vanishing_peers) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data(100000, 3);
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    Outcome& out = rig.outcome();
    uint32_t id = 0;
    rig.st[a]->send(rig.net.mac(b), 100000, reader, out.handler(), StreamOptions(), rig.net.now(), &id);
    rig.net.run(100);
    CHECK(rig.st[a]->cancel(id, rig.net.now()) == Status::Ok);
    CHECK(out.done);
    CHECK(out.status == Status::Cancelled);
    CHECK(rig.net.runUntil([&] { return r.done; }));
    CHECK(r.status == Status::Cancelled);

    // The receiver disappears halfway.
    Received& r2 = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r2));
    Outcome& out2 = rig.outcome();
    rig.st[a]->send(rig.net.mac(b), 100000, reader, out2.handler(), StreamOptions(), rig.net.now());
    rig.net.runUntil([&] { return r2.data.size() > 30000; });
    rig.net.node(b).online = false;
    CHECK(rig.net.runUntil([&] { return out2.done; }, 30000));
    CHECK(out2.status != Status::Ok);
    CHECK(rig.net.runUntil([&] { return r2.done; }, 40000));  // idle timeout on the receiver
    CHECK(r2.status == Status::Timeout);
}

TEST(stream_validates_options) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    auto reader = [](uint32_t, uint8_t*, size_t) { return true; };
    StreamOptions big;
    big.chunkSize = 64 * 1024;
    CHECK(rig.st[a]->send(rig.net.mac(b), 10, reader, nullptr, big, 0) == Status::TooLarge);
    CHECK(rig.st[a]->send(Mac::broadcast(), 10, reader, nullptr, StreamOptions(), 0) == Status::InvalidArgument);
    StreamOptions header;
    header.header.resize(Streams::kMaxHeader + 1);
    CHECK(rig.st[a]->send(rig.net.mac(b), 10, reader, nullptr, header, 0) == Status::InvalidArgument);
}

// The engine's queue is already full for the destination (an absent peer's
// messages still pending): the offer cannot even be queued. send() reports
// the engine's status through its return value and leaves no stream behind;
// once the queue drains, the service sends as usual.
TEST(stream_send_refused_when_the_offer_cannot_be_queued) {
    StreamRig rig;
    Config cfg;  // a small device: two queued messages per destination
    cfg.maxTxMessagesPerPeer = 2;
    size_t a = rig.add(cfg), b = rig.add();
    rig.net.node(b).online = false;  // the pending messages below stay in a's queue
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));

    std::vector<uint8_t> filler(64, 9);
    Outcome f1, f2;
    CHECK(rig.net.engine(a).send(rig.net.mac(b), 1, filler.data(), filler.size(), reliable(), f1.handler(),
                                 rig.net.now()) == Status::Ok);
    CHECK(rig.net.engine(a).send(rig.net.mac(b), 1, filler.data(), filler.size(), reliable(), f2.handler(),
                                 rig.net.now()) == Status::Ok);

    std::vector<uint8_t> data(100, 5);
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    Outcome& out = rig.outcome();
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(), StreamOptions(),
                          rig.net.now()) == Status::QueueFull);
    CHECK_EQ(rig.st[a]->outgoing(), 0u);  // the Out was removed again
    CHECK_EQ(rig.st[b]->incoming(), 0u);
    CHECK(!r.done);
    CHECK(r.data.empty());

    // The absent peer's messages give up, then the service sends as usual.
    CHECK(rig.net.runUntil([&] { return f1.done && f2.done; }));
    CHECK(f1.status != Status::Ok);
    CHECK(f2.status != Status::Ok);
    rig.net.node(b).online = true;
    Outcome& out2 = rig.outcome();
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out2.handler(), StreamOptions(),
                          rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return out2.done && r.done; }));
    CHECK(out2.status == Status::Ok);
    CHECK(r.status == Status::Ok);
    CHECK_EQ(r.data.size(), 100u);
}

// The engine refuses the end after every chunk was acknowledged (here: no
// heap left for it). Unlike a QueueFull, which tick() retries by time, any
// other refusal ends the stream at once with the engine's status; the
// receiver, holding all the bytes but never told, gives up on its idle timeout.
TEST(stream_end_refused_by_a_short_heap) {
    size_t before = testing::heapUsed();
    {
        testing::HeapExempt test;  // the test's memory, not NowTP's
        std::vector<uint8_t> data = pattern(10000, 19);
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        Received& r = rig.receiver();
        rig.st[b]->onIncoming(collectInto(r));
        Outcome& out = rig.outcome();
        bool squeezed = false;
        StreamOptions o;
        o.progress = [&](uint32_t done, uint32_t total) {
            if (!squeezed && done == total) {
                squeezed = true;
                testing::setHeapLimit(testing::heapUsed() + 16);  // not even the end's buffer fits
            }
        };
        CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                              [&](uint32_t offset, uint8_t* buf, size_t n) {
                                  memcpy(buf, data.data() + offset, n);
                                  return true;
                              },
                              out.handler(), o, rig.net.now()) == Status::Ok);
        CHECK(rig.net.runUntil([&] { return out.done; }));
        testing::setHeapLimit(0);  // before the checks below may allocate on failure
        CHECK(out.status == Status::NoMemory);
        CHECK(r.data.size() == data.size());  // every chunk was acknowledged
        CHECK(!r.done);
        CHECK(rig.net.runUntil([&] { return r.done; }, 40000));  // its idle timeout, no end coming
        CHECK(r.status == Status::Timeout);
        CHECK_EQ(rig.st[a]->outgoing(), 0u);
        CHECK_EQ(rig.st[b]->incoming(), 0u);
    }
    CHECK_EQ(testing::heapUsed(), before);
}

// The QueueFull twin of stream_end_refused_by_a_short_heap: the engine's tx
// queue is full for the destination when the last chunk is acknowledged (the
// offer case above fills it the same way, with filler messages), so the first
// end send is refused with QueueFull. pump() then sets a retry deadline
// (now + kRetryMs) instead of ending the stream, tick() retries by time once
// the queue drains, and the stream completes Ok on both sides. The retry is
// what this case proves: gcovr must no longer list the end branch's QueueFull
// lines (src/nowtp/stream.cpp) once it passes.
TEST(stream_end_refused_when_the_tx_queue_is_full) {
    Config cfg;  // a small device: two queued messages per destination
    cfg.maxTxMessagesPerPeer = 2;
    StreamRig rig;
    size_t a = rig.add(cfg), b = rig.add();
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    std::vector<uint8_t> data = pattern(10000, 23);
    std::vector<uint8_t> filler(64, 9);  // the test's memory, alive for the whole case
    Outcome f1, f2;
    StreamOptions o;
    o.window = 1;  // one chunk in flight: the fillers' two slots are the queue's only pressure
    // Recorded, checked below: CHECK returns on failure, so never inside the callback.
    bool filled = false, fill1Ok = false, fill2Ok = false;
    o.progress = [&](uint32_t done, uint32_t total) {
        if (!filled && done == total) {  // the last chunk is acknowledged: fill the queue before the end can go out
            filled = true;
            fill1Ok = rig.net.engine(a).send(rig.net.mac(b), 1, filler.data(), filler.size(), reliable(),
                                             f1.handler(), rig.net.now()) == Status::Ok;
            fill2Ok = rig.net.engine(a).send(rig.net.mac(b), 1, filler.data(), filler.size(), reliable(),
                                             f2.handler(), rig.net.now()) == Status::Ok;
        }
    };
    Outcome& out = rig.outcome();
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now()) == Status::Ok);
    // The first end went out only after the fillers were refused (no listener
    // on port 1 at b) and the queue drained; tick() retried it by time.
    CHECK(rig.net.runUntil([&] { return out.done && r.done && f1.done && f2.done; }));
    CHECK(filled);
    CHECK(fill1Ok);
    CHECK(fill2Ok);
    CHECK(out.status == Status::Ok);  // the refused end was retried and completed
    CHECK(r.done);
    CHECK(r.status == Status::Ok);
    CHECK(r.data == data);
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// An offer whose chunk is near 2^32 is refused as too large on every
// architecture: `chunk + kDataHeader` in a 32-bit size_t (the ESP32) wrapped to
// a small sum and accepted it.
TEST(stream_offer_chunk_near_2pow32) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    Received& r = rig.receiver();
    rig.st[a]->onIncoming(collectInto(r));

    const uint32_t id = 0x42;
    std::vector<uint8_t> offer(15);
    offer[0] = 1;  // kOffer
    wire::putU32(offer.data() + 1, id);
    wire::putU32(offer.data() + 5, 100);
    wire::putU32(offer.data() + 9, 0xFFFFFFF7u);  // chunk: wraps with kDataHeader on 32-bit
    offer[14] = 1;  // window

    auto frameOf = [](uint16_t messageId, const std::vector<uint8_t>& payload) {
        wire::Header h;
        h.port = kStreamPort;
        h.messageId = messageId;
        std::vector<uint8_t> f(wire::kCommonHeaderSize + payload.size());
        size_t off = wire::encodeHeader(h, f.data());
        memcpy(f.data() + off, payload.data(), payload.size());
        return f;
    };
    auto dataAt = [&](uint32_t offset, uint32_t n) {
        std::vector<uint8_t> d(9 + n);
        d[0] = 4;  // kData
        wire::putU32(d.data() + 1, id);
        wire::putU32(d.data() + 5, offset);
        for (uint32_t i = 0; i < n; ++i) d[9 + i] = static_cast<uint8_t>(offset + i);
        return d;
    };
    auto countFromA = [&](uint8_t type) {
        int n = 0;
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != a) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.port == kStreamPort && f.data[off] == type) n++;
        }
        return n;
    };

    rig.net.inject(a, rig.net.mac(b), frameOf(9, offer));
    rig.net.run(2);

    CHECK_EQ(rig.st[a]->incoming(), 0u);
    CHECK_EQ(countFromA(3), 1);  // kReject
    rig.net.inject(a, rig.net.mac(b), frameOf(10, dataAt(0, 10)));
    rig.net.run(2);
    CHECK_EQ(countFromA(7), 1);  // kAbort
    CHECK(r.data.empty());
}

// An offer's size field was never checked against any limit (only chunk,
// window and header were). A peer could declare size = 0xFFFFFFFF and hold one
// of the four incoming slots forever by sending one small valid chunk every
// <30 s — each data frame refreshes lastActivity, so the idle timeout never
// fires, and new streams from other peers got rejected busy. The offer is now
// refused when its size is beyond the cap (kMaxStreamSize, stream.h).
TEST(stream_offer_oversized_size_is_refused) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    Received& r = rig.receiver();
    rig.st[a]->onIncoming(collectInto(r));

    const uint32_t id = 0x43;
    std::vector<uint8_t> offer(15);
    offer[0] = 1;  // kOffer
    wire::putU32(offer.data() + 1, id);
    wire::putU32(offer.data() + 5, 0xFFFFFFFFu);  // size: the whole uint32 range
    wire::putU32(offer.data() + 9, 64);           // chunk: valid
    offer[14] = 1;                                // window: valid

    auto frameOf = [](uint16_t messageId, const std::vector<uint8_t>& payload) {
        wire::Header h;
        h.port = kStreamPort;
        h.messageId = messageId;
        std::vector<uint8_t> f(wire::kCommonHeaderSize + payload.size());
        size_t off = wire::encodeHeader(h, f.data());
        memcpy(f.data() + off, payload.data(), payload.size());
        return f;
    };
    auto fromA = [&](uint8_t type, uint8_t* reasonOut) {
        int n = 0;
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != a) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.port == kStreamPort && f.data[off] == type) {
                n++;
                if (reasonOut) *reasonOut = f.data[off + 5];
            }
        }
        return n;
    };
    auto dataAt = [&](uint32_t offset, uint32_t len) {
        std::vector<uint8_t> d(9 + len);
        d[0] = 4;  // kData
        wire::putU32(d.data() + 1, id);
        wire::putU32(d.data() + 5, offset);
        for (uint32_t i = 0; i < len; ++i) d[9 + i] = static_cast<uint8_t>(offset + i);
        return d;
    };

    rig.net.inject(a, rig.net.mac(b), frameOf(9, offer));
    rig.net.run(2);

    CHECK_EQ(rig.st[a]->incoming(), 0u);  // no slot held
    uint8_t reason = 0;
    CHECK_EQ(fromA(3, &reason), 1);  // kReject
    CHECK_EQ(reason, 1);             // kTooLarge (Reject reason 1, stream.cpp)
    CHECK(r.data.empty());

    // The attacker's keep-alive chunk: with no stream state it is aborted, so
    // it cannot hold the slot open the way chunks of an accepted stream do.
    rig.net.inject(a, rig.net.mac(b), frameOf(10, dataAt(0, 10)));
    rig.net.run(2);
    CHECK_EQ(fromA(7, nullptr), 1);  // kAbort
    CHECK(r.data.empty());
}

// One peer cannot take all four incoming slots: an offer from a peer already
// holding the per-sender maximum (kMaxRxStreamsPerSender, types.h, mirroring
// Config::maxRxMessagesPerSender for engine reassembly) is refused busy, while
// an offer from another peer still gets through. Before the fix both gates in
// Streams::handle's kOffer case counted the total only
// (in_.size() >= kMaxIncoming), so one peer could open four streams (distinct
// ids) and hold every slot: the idle timeout fires only after 30 s of silence,
// and new streams from other peers got rejected busy without any oversized size.
//
// Scenario (StreamRig, three nodes):
//   a injects two valid offers (distinct ids, chunk 64, window 1, size within
//     the cap) at c: both accepted, incoming() == 2.
//   a injects a third offer: must be refused kReject/kBusy.
//   b injects an offer: still accepted, incoming() == 3 — below kMaxIncoming,
//     so the total cap must not interfere.
// Fails before the fix: a's third offer is accepted (incoming() == 3).
TEST(stream_one_peer_cannot_take_all_incoming_slots) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add(), c = rig.add();
    Received& r = rig.receiver();
    rig.st[c]->onIncoming(collectInto(r));

    auto frameOf = [](uint16_t messageId, const std::vector<uint8_t>& payload) {
        wire::Header h;
        h.port = kStreamPort;
        h.messageId = messageId;
        std::vector<uint8_t> f(wire::kCommonHeaderSize + payload.size());
        size_t off = wire::encodeHeader(h, f.data());
        memcpy(f.data() + off, payload.data(), payload.size());
        return f;
    };
    auto offerOf = [](uint32_t id) {
        std::vector<uint8_t> offer(15);
        offer[0] = 1;  // kOffer
        wire::putU32(offer.data() + 1, id);
        wire::putU32(offer.data() + 5, 1000);  // size: within the cap
        wire::putU32(offer.data() + 9, 64);    // chunk: valid
        offer[14] = 1;                         // window: valid
        return offer;
    };
    auto rejectsFromC = [&](uint8_t* reasonOut) {
        int n = 0;
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != c) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.port == kStreamPort && f.data[off] == 3) {  // kReject
                n++;
                if (reasonOut) *reasonOut = f.data[off + 5];
            }
        }
        return n;
    };

    // a holds two slots: both offers accepted.
    rig.net.inject(c, rig.net.mac(a), frameOf(9, offerOf(0x61)));
    rig.net.inject(c, rig.net.mac(a), frameOf(10, offerOf(0x62)));
    rig.net.run(2);
    CHECK_EQ(rig.st[c]->incoming(), 2u);

    // a's third offer: over the per-sender cap even though slots remain
    // (2 < kMaxIncoming 4), so it must be refused busy — before the fix it is
    // accepted and holds a third slot.
    rig.net.inject(c, rig.net.mac(a), frameOf(11, offerOf(0x63)));
    rig.net.run(2);
    uint8_t reason = 0;
    CHECK_EQ(rejectsFromC(&reason), 1);
    CHECK_EQ(reason, 2);  // kBusy
    CHECK_EQ(rig.st[c]->incoming(), 2u);

    // A fresh sender still gets through: the total cap (4) is not reached.
    rig.net.inject(c, rig.net.mac(b), frameOf(12, offerOf(0x64)));
    rig.net.run(2);
    CHECK_EQ(rig.st[c]->incoming(), 3u);
}

// The size cap (e2952f7) stopped absurd offers, but an accepted stream's slot
// survived anyway: the kData case refreshes lastActivity before its validity
// check (stream.cpp), so empty, oversized or stale chunks — frames the
// receiver never processes — kept the 30 s idle timeout from firing. Only
// chunks that are actually delivered may count as activity: this stream ends
// with Timeout at its first idle deadline, as with plain silence.
TEST(stream_idle_timeout_ignores_invalid_chunks) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));

    const uint32_t id = 0x51;
    auto frameOf = [](uint16_t messageId, const std::vector<uint8_t>& payload) {
        wire::Header h;
        h.port = kStreamPort;
        h.messageId = messageId;
        std::vector<uint8_t> f(wire::kCommonHeaderSize + payload.size());
        size_t off = wire::encodeHeader(h, f.data());
        memcpy(f.data() + off, payload.data(), payload.size());
        return f;
    };
    auto dataAt = [&](uint32_t offset, uint32_t len) {
        std::vector<uint8_t> d(9 + len);
        d[0] = 4;  // kData
        wire::putU32(d.data() + 1, id);
        wire::putU32(d.data() + 5, offset);
        for (uint32_t i = 0; i < len; ++i) d[9 + i] = static_cast<uint8_t>(offset + i);
        return d;
    };

    // A valid offer — chunk 64, window 1, size within the cap — is accepted,
    // so the slot exists and lastActivity is set at accept time.
    std::vector<uint8_t> offer(15);
    offer[0] = 1;  // kOffer
    wire::putU32(offer.data() + 1, id);
    wire::putU32(offer.data() + 5, 1000);  // size: within the cap
    wire::putU32(offer.data() + 9, 64);    // chunk: valid
    offer[14] = 1;                         // window: valid
    rig.net.inject(b, rig.net.mac(a), frameOf(9, offer));
    rig.net.run(2);
    CHECK_EQ(rig.st[b]->incoming(), 1u);  // accepted, a slot is held

    // One real chunk at offset 0, so offset 0 is stale afterwards: this is
    // the last data the stream ever receives, and the time it is timed from.
    rig.net.inject(b, rig.net.mac(a), frameOf(10, dataAt(0, 64)));
    rig.net.run(2);
    CHECK_EQ(r.data.size(), 64u);

    // Then only frames the kData case refuses — empty (len 0), oversized
    // (len 100 > chunk 64) and stale (offset 0 < expected 64) — one round
    // every 20 s, under the 30 s idle timeout, so each used to refresh
    // lastActivity and keep the slot alive.
    for (int round = 0; round < 3; ++round) {
        rig.net.inject(b, rig.net.mac(a), frameOf(11 + round, dataAt(0, 0)));     // empty
        rig.net.inject(b, rig.net.mac(a), frameOf(12 + round, dataAt(64, 100)));  // oversized
        rig.net.inject(b, rig.net.mac(a), frameOf(13 + round, dataAt(0, 10)));    // stale
        rig.net.run(20000);
    }

    // 60 s in: the idle deadline passed 30 s after the last real chunk, so
    // the receiver has given up with Timeout, as with plain silence. Before
    // the fix the stream was still there at this point.
    CHECK(rig.net.runUntil([&] { return r.done; }, 1000));
    CHECK(r.status == Status::Timeout);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// The counterpart of the offer cap, on the sending side: send() validated
// chunkSize against maxMessageSize but never size against the stream cap
// (kMaxStreamSize, stream.h), so a local app could queue an offer any
// receiver now refuses — an outgoing slot plus up to 5 offer retries spent
// on a doomed stream. send() must refuse size > kMaxStreamSize with
// TooLarge, and the cap is inclusive: exactly kMaxStreamSize still queues.
TEST(stream_send_beyond_the_size_cap_is_refused) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data(64, 5);
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    const uint32_t kCap = static_cast<uint32_t>(Streams::kMaxStreamSize);
    CHECK(rig.st[a]->send(rig.net.mac(b), kCap + 1, reader, nullptr, StreamOptions(), rig.net.now()) ==
          Status::TooLarge);
    rig.net.run(10);  // time for an offer to go out, had one been queued
    CHECK_EQ(rig.st[a]->outgoing(), 0u);  // no slot spent on a doomed stream
    CHECK(rig.net.log.empty());           // nothing reaches the wire
    // The cap is inclusive: exactly kMaxStreamSize is a stream the receiver
    // would accept, so it still queues.
    CHECK(rig.st[a]->send(rig.net.mac(b), kCap, reader, nullptr, StreamOptions(), rig.net.now()) ==
          Status::Ok);
    CHECK_EQ(rig.st[a]->outgoing(), 1u);
}

// The end message is a step like the chunks: it can fail (the receiver went
// away, or stopped listening) and be retried until the sender gives up.
TEST(stream_sender_gives_up_on_the_end) {
    for (int variant = 0; variant < 2; ++variant) {
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        std::vector<uint8_t> data = pattern(4096, 7);
        Received& r = rig.receiver();
        rig.st[b]->onIncoming(collectInto(r));
        Outcome& out = rig.outcome();
        StreamOptions o;
        o.chunkSize = 1024;
        o.timeoutMs = 200;  // each failed end message reports quickly
        o.progress = [&](uint32_t done, uint32_t) {
            if (done != data.size()) return;  // everything acknowledged: the end goes out now
            if (variant == 0) rig.net.node(b).online = false;  // it vanishes
            else rig.st[b]->stop();  // or stops listening for streams
        };
        CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                              [&](uint32_t offset, uint8_t* buf, size_t n) {
                                  memcpy(buf, data.data() + offset, n);
                                  return true;
                              },
                              out.handler(), o, rig.net.now()) == Status::Ok);
        CHECK(rig.net.runUntil([&] { return out.done; }, 30000));
        auto countEnds = [&] {
            int n = 0;
            for (const sim::Frame& f : rig.net.log) {
                if (f.from != a) continue;
                wire::Header h;
                size_t off;
                if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
                if (h.port == kStreamPort && f.data[off] == 5) n++;  // kEnd
            }
            return n;
        };
        CHECK(r.data == data);
        CHECK_EQ(rig.st[a]->outgoing(), 0u);
        if (variant == 0) {
            CHECK(out.status == Status::Timeout);
            CHECK(countEnds() >= 5);  // one end message per attempt, each retried on air
            CHECK(!r.done);
            CHECK(rig.net.runUntil([&] { return r.done; }, 40000));  // the receiver's idle timeout
            CHECK(r.status == Status::Timeout);
        } else {
            CHECK(out.status == Status::Rejected);
            CHECK_EQ(countEnds(), 1);
            CHECK(r.done);
            CHECK(r.status == Status::Cancelled);
        }
        CHECK_EQ(rig.st[b]->incoming(), 0u);
    }
}

// A repeat offer for a stream we already accepted gets another accept, not an
// error: our first one may simply have been lost.
TEST(stream_offer_again_for_an_accepted_stream) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data = pattern(16384, 9);
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    Outcome& out = rig.outcome();
    StreamOptions o;
    uint32_t id = 0;
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now(), &id) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return r.data.size() > 0; }));

    // The same offer again, from the same peer, as if our accept had been lost.
    std::vector<uint8_t> offer(15);
    offer[0] = 1;  // kOffer
    wire::putU32(offer.data() + 1, id);
    wire::putU32(offer.data() + 5, data.size());
    wire::putU32(offer.data() + 9, o.chunkSize);
    offer[14] = o.window;
    wire::Header h;
    h.port = kStreamPort;
    h.messageId = 77;  // a's engine ids are far from this one here
    std::vector<uint8_t> frame(wire::kCommonHeaderSize + offer.size());
    size_t off = wire::encodeHeader(h, frame.data());
    memcpy(frame.data() + off, offer.data(), offer.size());
    rig.net.inject(b, rig.net.mac(a), frame);

    CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 30000));
    CHECK(out.status == Status::Ok);
    CHECK(r.status == Status::Ok);
    CHECK(r.data == data);
    int accepts = 0;
    for (const sim::Frame& f : rig.net.log) {
        if (f.from != b) continue;
        wire::Header hh;
        size_t off2;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), hh, off2)) continue;
        if (hh.port == kStreamPort && f.data[off2] == 2) accepts++;  // kAccept
    }
    CHECK_EQ(accepts, 2);  // the original and the answer to the repeat
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// A started receiver with no acceptor refuses the offer itself, as "refused",
// not with the engine's "no listener" rejection.
TEST(stream_offer_without_an_acceptor) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();  // b is started, but never onIncoming()
    std::vector<uint8_t> data = pattern(1000);
    Received& r = rig.receiver();
    Outcome& out = rig.outcome();
    rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                    [&](uint32_t offset, uint8_t* buf, size_t n) {
                        memcpy(buf, data.data() + offset, n);
                        return true;
                    },
                    out.handler(), StreamOptions(), rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Rejected);
    CHECK(!r.done);
    CHECK(r.data.empty());
    int refused = 0;
    for (const sim::Frame& f : rig.net.log) {
        if (f.from != b) continue;
        wire::Header h;
        size_t off;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
        if (h.port == kStreamPort && f.data[off] == 3 && f.data[off + 5] == 0) refused++;  // kReject, kRefused
    }
    CHECK_EQ(refused, 1);
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// A chunk that reaches the receiver while another task is still in its sink's
// write is refused (Busy), so the sender can send it again; the stream goes on.
TEST(stream_chunk_refused_while_the_sink_is_writing) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    // Wide enough links that a chunk is one whole frame, so a copy of it
    // reaches the stream handler as a message rather than a lone fragment.
    rig.net.node(a).link.mtu = 2048;
    rig.net.node(b).link.mtu = 2048;
    std::vector<uint8_t> data = pattern(16384, 11);
    TestGate gate;
    rig.net.engine(b).setCallbackGate(&gate);
    Received& r = rig.receiver();
    StreamAcceptor accept = collectInto(r);
    uint32_t id = 0;
    bool foundFrame = false;
    rig.st[b]->onIncoming([&](const StreamInfo& info, StreamSink& sink) {
        bool ok = accept(info, sink);
        std::function<bool(uint32_t, const uint8_t*, size_t)> write = sink.write;
        sink.write = [&, write](uint32_t offset, const uint8_t* d, size_t n) {
            testing::HeapExempt app;
            if (offset == 0 && !gate.meanwhile) {
                gate.meanwhile = [&, offset] {
                    // The chunk being written is in flight: its frame is the
                    // newest data one from a. Deliver an exact copy of it now,
                    // under a fresh message id (a same-id copy would be a
                    // duplicate), while this write still runs.
                    for (auto it = rig.net.log.rbegin(); it != rig.net.log.rend(); ++it) {
                        if (it->from != a) continue;
                        wire::Header h;
                        size_t off;
                        if (!wire::decodeHeader(it->data.data(), it->data.size(), h, off)) continue;
                        if (h.port != kStreamPort || it->data[off] != 4) continue;  // kData
                        if (wire::getU32(it->data.data() + off + 1) != id) continue;
                        if (wire::getU32(it->data.data() + off + 5) != offset) continue;
                        h.messageId = 77;  // unused by a
                        std::vector<uint8_t> f(it->data.size());
                        size_t noff = wire::encodeHeader(h, f.data());
                        memcpy(f.data() + noff, it->data.data() + off, it->data.size() - off);
                        rig.net.inject(b, rig.net.mac(a), f);
                        foundFrame = true;
                        break;
                    }
                };
            }
            return write(offset, d, n);
        };
        return ok;
    });
    Outcome& out = rig.outcome();
    StreamOptions o;
    o.chunkSize = 1024;  // with the wide links above, one chunk is one frame
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now(), &id) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 30000));
    CHECK(foundFrame);
    CHECK(out.status == Status::Ok);
    CHECK(r.status == Status::Ok);
    CHECK(r.data == data);
    CHECK(rig.net.engine(b).stats().messagesRefused >= 1);
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// The end twin of the case above: an End that reaches the receiver while
// another task is still in its sink's write of the last chunk is refused
// (Busy), so a sender holding such an end sends it again. A well-behaved
// sender never has its own end in flight then (it sends one only after the
// last chunk's answer), so a copy is injected, as in that case.
TEST(stream_end_refused_while_the_sink_is_writing) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    // Wide enough links that a chunk is one whole frame.
    rig.net.node(a).link.mtu = 2048;
    rig.net.node(b).link.mtu = 2048;
    std::vector<uint8_t> data = pattern(16384, 11);
    TestGate gate;
    rig.net.engine(b).setCallbackGate(&gate);
    Received& r = rig.receiver();
    StreamAcceptor accept = collectInto(r);
    uint32_t id = 0;
    bool foundEnd = false;
    rig.st[b]->onIncoming([&](const StreamInfo& info, StreamSink& sink) {
        bool ok = accept(info, sink);
        std::function<bool(uint32_t, const uint8_t*, size_t)> write = sink.write;
        sink.write = [&, write](uint32_t offset, const uint8_t* d, size_t n) {
            testing::HeapExempt app;
            if (offset + static_cast<uint32_t>(n) == data.size() && !gate.meanwhile) {
                gate.meanwhile = [&] {
                    // The last chunk is still being written: deliver an end for
                    // the stream now, under a fresh message id (a same-id copy
                    // would be a duplicate), while this write still runs. Its
                    // checksum is the true one; it is refused before it is
                    // ever checked.
                    wire::Header h;
                    h.type = wire::Type::Single;
                    h.flags = wire::kFlagReliable;
                    h.port = kStreamPort;
                    h.messageId = 77;  // unused by a
                    std::vector<uint8_t> f(wire::kCommonHeaderSize + 9);
                    size_t off = wire::encodeHeader(h, f.data());
                    f[off] = 5;  // kEnd
                    wire::putU32(f.data() + off + 1, id);
                    wire::putU32(f.data() + off + 5, wire::crc32(data.data(), data.size()));
                    rig.net.inject(b, rig.net.mac(a), f);
                    foundEnd = true;
                };
            }
            return write(offset, d, n);
        };
        return ok;
    });
    Outcome& out = rig.outcome();
    StreamOptions o;
    o.chunkSize = 1024;  // with the wide links above, one chunk is one frame
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now(), &id) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 30000));
    CHECK(foundEnd);
    CHECK(out.status == Status::Ok);
    CHECK(r.status == Status::Ok);
    CHECK(r.data == data);
    int busy = 0, results = 0;
    for (const sim::Frame& f : rig.net.log) {
        wire::Header hh;
        size_t off2;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), hh, off2)) continue;
        if (hh.port != kStreamPort) continue;
        if (f.from == b && hh.type == wire::Type::Ack &&
            f.data[off2] == static_cast<uint8_t>(wire::AckStatus::Busy)) {
            busy++;  // the refusal's answer on the wire
        }
        if (f.from == b && f.data[off2] == 6 && f.data[off2 + 5] == 0) results++;  // kResult, kResultOk
    }
    CHECK(busy >= 1);
    CHECK_EQ(results, 1);
    CHECK(rig.net.engine(b).stats().messagesRefused >= 1);
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// A well-behaved sender never reads ahead of its window, so the receiver's
// reorder buffer (window - 1 slots) can fill only with in-window early chunks;
// a chunk that arrives when it is already full comes from a sender outrunning
// its window. The receiver must not grow the buffer: it aborts the stream,
// which ends Rejected on both sides.
TEST(stream_held_buffer_full_aborts_the_stream) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    // Wide enough links that a chunk is one whole frame.
    rig.net.node(a).link.mtu = 2048;
    rig.net.node(b).link.mtu = 2048;
    std::vector<uint8_t> data = pattern(4096, 17);
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    bool droppedFirst = false;
    rig.net.dropIf = [&](const sim::Frame& f) {
        if (f.from != a || droppedFirst) return false;
        wire::Header h;
        size_t off;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) return false;
        if (h.port != kStreamPort || f.data[off] != 4) return false;  // kData
        if (wire::getU32(f.data.data() + off + 5) != 0) return false;
        droppedFirst = true;  // the first chunk is lost once: its retry gets through
        return true;
    };
    // True once b acknowledged the chunk at `offset`: a held chunk is delivered,
    // so it is acknowledged.
    auto chunkAcked = [&](uint32_t offset) {
        uint16_t mid = 0;
        bool found = false;
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != a) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.port != kStreamPort || f.data[off] != 4) continue;  // kData
            if (wire::getU32(f.data.data() + off + 5) != offset) continue;
            mid = h.messageId;
            found = true;
            break;
        }
        if (!found) return false;
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != b) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.type == wire::Type::Ack && h.port == kStreamPort && h.messageId == mid) return true;
        }
        return false;
    };
    Outcome& out = rig.outcome();
    StreamOptions o;
    o.chunkSize = 1024;
    o.window = 3;  // room for two held chunks
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now()) == Status::Ok);
    // The first chunk is lost after its MAC ack, so the next two arrive early
    // and fill the reorder buffer (window - 1 = 2 slots) while it is retried.
    CHECK(rig.net.runUntil([&] { return chunkAcked(2 * o.chunkSize); }, 5000));

    // Now outrun the window: hand-inject a third early chunk from a's MAC, as
    // a buggy sender would. It must abort the stream, not overflow held[].
    const sim::Frame* second = nullptr;
    for (const sim::Frame& f : rig.net.log) {
        if (f.from != a) continue;
        wire::Header h;
        size_t off;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
        if (h.port != kStreamPort || f.data[off] != 4) continue;  // kData
        if (wire::getU32(f.data.data() + off + 5) == o.chunkSize) {
            second = &f;
            break;
        }
    }
    CHECK(second);
    wire::Header h;
    size_t off;
    CHECK(wire::decodeHeader(second->data.data(), second->data.size(), h, off));
    h.messageId = 77;  // unused by a: a same-id copy would be a duplicate
    std::vector<uint8_t> f(second->data.size());
    size_t noff = wire::encodeHeader(h, f.data());
    memcpy(f.data() + noff, second->data.data() + off, second->data.size() - off);
    wire::putU32(f.data() + noff + 5, 3 * o.chunkSize);  // one chunk past the window
    rig.net.inject(b, rig.net.mac(a), f);

    CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 5000));
    CHECK(out.status == Status::Rejected);
    CHECK(r.status == Status::Rejected);
    CHECK(r.data.empty());
    int aborts = 0;
    for (const sim::Frame& f : rig.net.log) {
        if (f.from != b) continue;
        wire::Header h2;
        size_t off2;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h2, off2)) continue;
        if (h2.port == kStreamPort && f.data[off2] == 7) aborts++;  // kAbort
    }
    CHECK(aborts >= 1);  // the retry of the lost first chunk finds no stream: another one
    rig.net.run(200);  // let the rest settle
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// Holding an early chunk copies its bytes while they wait for the missing
// earlier ones; on a nearly full heap that copy can fail. The receiver must
// refuse the chunk - no ack, nothing dropped or grown - and the sender's
// retry must carry the transfer to completion.
TEST(stream_recovers_when_a_held_copy_is_refused) {
    size_t before = testing::heapUsed();
    {
        testing::HeapExempt test;  // the test's memory, not NowTP's
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        // Wide enough links that a chunk is one whole frame: on receipt it has
        // no buffer of its own, so holding it must copy.
        rig.net.node(a).link.mtu = 2048;
        rig.net.node(b).link.mtu = 2048;
        std::vector<uint8_t> data = pattern(3072, 29);
        Received& r = rig.receiver();
        rig.st[b]->onIncoming(collectInto(r));
        bool droppedFirst = false;
        rig.net.dropIf = [&](const sim::Frame& f) {
            if (f.from != a || droppedFirst) return false;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) return false;
            if (h.port != kStreamPort || f.data[off] != 4) return false;  // kData
            if (wire::getU32(f.data.data() + off + 5) != 0) return false;
            droppedFirst = true;  // the first chunk is lost once: its retry gets through
            return true;
        };
        Outcome& out = rig.outcome();
        StreamOptions o;
        o.chunkSize = 1024;
        o.window = 2;  // the first chunk plus one held slot
        // True once the second chunk is on the air (sent, not yet delivered).
        auto secondOnAir = [&] {
            for (const sim::Frame& f : rig.net.log) {
                if (f.from != a) continue;
                wire::Header h;
                size_t off;
                if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
                if (h.port == kStreamPort && f.data[off] == 4 &&  // kData
                    wire::getU32(f.data.data() + off + 5) == o.chunkSize)
                    return true;
            }
            return false;
        };
        CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                              [&](uint32_t offset, uint8_t* buf, size_t n) {
                                  memcpy(buf, data.data() + offset, n);
                                  return true;
                              },
                              out.handler(), o, rig.net.now()) == Status::Ok);
        // The first chunk is lost after its MAC ack, so the second arrives early
        // while the first is retried.
        CHECK(rig.net.runUntil(secondOnAir, 5000));

        size_t refusals = testing::heapRefusals();
        {
            testing::HeapLimit limit(512);  // room for small frames, not a 1 KB copy
            rig.net.run(2);  // the second is delivered; its held copy is refused
        }
        CHECK_EQ(testing::heapRefusals() - refusals, 1u);  // the copy, and nothing else
        CHECK(!out.done);  // mid-transfer: the first chunk is still missing
        CHECK(r.data.empty());

        CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 30000));
        CHECK(out.status == Status::Ok);
        CHECK(r.status == Status::Ok);
        CHECK(r.data == data);
        rig.net.run(200);  // let the rest settle
        CHECK_EQ(rig.st[a]->outgoing(), 0u);
        CHECK_EQ(rig.st[b]->incoming(), 0u);
    }
    CHECK_EQ(testing::heapUsed(), before);
}

// An end with bytes still missing is a failure, not an Ok: the receiver says
// "incomplete" and the sender reports Rejected. Here the last chunk was lost
// after its MAC ack, so the sender believed it delivered; confirming that one
// by hand lets the transfer reach its end.
TEST(stream_ends_with_bytes_missing) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data = pattern(4096, 13);
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    StreamOptions o;
    o.chunkSize = 1024;  // four chunks
    uint16_t lostId = 0;  // the wire id of the last chunk, dropped after its MAC ack
    rig.net.dropIf = [&](const sim::Frame& f) {
        if (f.from != a) return false;
        wire::Header h;
        size_t off;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) return false;
        if (h.port != kStreamPort || f.data[off] != 4) return false;  // kData
        if (wire::getU32(f.data.data() + off + 5) != data.size() - o.chunkSize) return false;
        lostId = h.messageId;
        return true;
    };
    Outcome& out = rig.outcome();
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return r.data.size() == data.size() - o.chunkSize && lostId != 0; }, 5000));

    wire::Header h;
    h.type = wire::Type::Ack;
    h.port = kStreamPort;
    h.messageId = lostId;
    std::vector<uint8_t> ack(wire::kCommonHeaderSize + 1);
    size_t off = wire::encodeHeader(h, ack.data());
    ack[off] = 0;  // Complete
    rig.net.inject(a, rig.net.mac(b), ack);

    CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 30000));
    CHECK(out.status == Status::Rejected);
    CHECK(r.status == Status::Rejected);
    CHECK_EQ(r.data.size(), data.size() - o.chunkSize);
    int incomplete = 0, ends = 0;
    for (const sim::Frame& f : rig.net.log) {
        wire::Header hh;
        size_t off2;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), hh, off2)) continue;
        if (hh.port != kStreamPort) continue;
        if (f.from == b && f.data[off2] == 6 && f.data[off2 + 5] == 2) incomplete++;  // kResult, kResultIncomplete
        if (f.from == a && f.data[off2] == 5) ends++;  // kEnd
    }
    CHECK_EQ(incomplete, 1);
    CHECK(ends >= 1);
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// An end whose checksum does not match the chunks' is a failure on both
// sides: the receiver answers "checksum" and neither side reports Ok. The
// engine gives single-frame messages no integrity of their own, so an end
// can arrive corrupted; one is injected with its checksum's top bit flipped.
TEST(stream_end_with_a_mismatching_checksum_is_rejected) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data = pattern(4096, 13);
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    uint32_t id = 0;
    Outcome& out = rig.outcome();
    StreamOptions o;
    o.chunkSize = 1024;  // four chunks
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now(), &id) == Status::Ok);
    // All the chunks are written now; the sender's own end cannot be in
    // flight yet (its last answer is still on its way), so this corrupted
    // one is answered first.
    CHECK(rig.net.runUntil([&] { return r.data.size() == data.size(); }, 5000));
    wire::Header h;
    h.type = wire::Type::Single;
    h.flags = wire::kFlagReliable;
    h.port = kStreamPort;
    h.messageId = 77;  // unused by a
    std::vector<uint8_t> end(wire::kCommonHeaderSize + 9);
    size_t off = wire::encodeHeader(h, end.data());
    end[off] = 5;  // kEnd
    wire::putU32(end.data() + off + 1, id);
    wire::putU32(end.data() + off + 5, wire::crc32(data.data(), data.size()) ^ 0x80000000u);
    rig.net.inject(b, rig.net.mac(a), end);
    CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 30000));
    CHECK(out.status == Status::Rejected);
    CHECK(r.status == Status::Rejected);
    int checksums = 0;
    for (const sim::Frame& f : rig.net.log) {
        wire::Header hh;
        size_t off2;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), hh, off2)) continue;
        if (hh.port != kStreamPort || f.from != b) continue;
        if (f.data[off2] == 6 && f.data[off2 + 5] == 1) checksums++;  // kResult, kResultChecksum
    }
    CHECK_EQ(checksums, 1);
    rig.net.run(200);  // let the rest settle
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// A stream message whose type byte matches none of the known ones is
// ignored: no answer, no state touched. It arrives mid-transfer here, so
// the case shows it disturbs nothing an active stream is doing.
TEST(stream_message_with_an_unknown_type_is_ignored) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data = pattern(4096, 13);
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    uint32_t id = 0;
    Outcome& out = rig.outcome();
    StreamOptions o;
    o.chunkSize = 1024;  // four chunks
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                          [&](uint32_t offset, uint8_t* buf, size_t n) {
                              memcpy(buf, data.data() + offset, n);
                              return true;
                          },
                          out.handler(), o, rig.net.now(), &id) == Status::Ok);
    CHECK(id != 0x7777);  // the id the unknown message below pretends to be for
    // Mid-transfer: the first chunk is written, the rest is in flight.
    CHECK(rig.net.runUntil([&] { return r.data.size() >= o.chunkSize; }, 5000));
    wire::Header h;
    h.type = wire::Type::Single;
    h.flags = wire::kFlagReliable;
    h.port = kStreamPort;
    h.messageId = 77;  // unused by a
    std::vector<uint8_t> unknown(wire::kCommonHeaderSize + 5);
    size_t off = wire::encodeHeader(h, unknown.data());
    unknown[off] = 0x7F;  // not kOffer..kAbort
    wire::putU32(unknown.data() + off + 1, 0x7777);
    rig.net.inject(b, rig.net.mac(a), unknown);
    CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 30000));
    CHECK(out.status == Status::Ok);
    CHECK(r.status == Status::Ok);
    CHECK(r.data == data);
    int replies = 0, engineAcks = 0;
    for (const sim::Frame& f : rig.net.log) {
        wire::Header hh;
        size_t off2;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), hh, off2)) continue;
        if (hh.port != kStreamPort || f.from != b) continue;
        uint8_t t = f.data[off2];
        if ((t == 3 || t == 6 || t == 7) && wire::getU32(f.data.data() + off2 + 1) == 0x7777) {
            replies++;  // a kReject, kResult or kAbort for the unknown message's id
        }
        if (hh.type == wire::Type::Ack && hh.messageId == 77 && f.data[off2] == 0) {
            engineAcks++;  // the engine's Complete: it took the message, as any accepted one gets
        }
    }
    CHECK_EQ(replies, 0);
    CHECK_EQ(engineAcks, 1);
    CHECK(rig.net.engine(b).stats().messagesRefused == 0);
    CHECK_EQ(rig.st[a]->outgoing(), 0u);
    CHECK_EQ(rig.st[b]->incoming(), 0u);
}

// A receiver whose heap can't hold a big window's reorder blocks refuses the
// offer as busy, before it has told the sender anything else.
TEST(stream_offer_refused_when_the_heap_cant_hold_its_blocks) {
    size_t before = testing::heapUsed();
    {
        testing::HeapExempt test;
        std::vector<uint8_t> data = pattern(20000, 13);
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        Received& r = rig.receiver();
        rig.st[b]->onIncoming(collectInto(r));
        Outcome& out = rig.outcome();
        StreamOptions o;
        o.chunkSize = 100;
        o.window = 255;  // (window - 1) reorder blocks, more than the limit holds
        {
            testing::HeapLimit limit(1024);  // room for the offer's state, not its blocks
            CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                                  [&](uint32_t offset, uint8_t* buf, size_t n) {
                                      memcpy(buf, data.data() + offset, n);
                                      return true;
                                  },
                                  out.handler(), o, rig.net.now()) == Status::Ok);
            CHECK(rig.net.runUntil([&] { return out.done; }, 30000));
        }
        CHECK(out.status == Status::Rejected);
        CHECK(!r.done);
        CHECK(r.data.empty());
        int busy = 0;
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != b) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.port == kStreamPort && f.data[off] == 3 && f.data[off + 5] == 2) busy++;  // kReject, kBusy
        }
        CHECK_EQ(busy, 1);
        rig.net.run(100);  // let the rest settle
        CHECK_EQ(rig.st[a]->outgoing(), 0u);
        CHECK_EQ(rig.st[b]->incoming(), 0u);
    }
    CHECK_EQ(testing::heapUsed(), before);
}

TEST(stream_over_secured_link) {
    SecureRig rig;
    size_t a = rig.add(testKey()), b = rig.add(testKey());
    // Before the Streams, which report to them as they go.
    Received r;
    std::vector<uint8_t> data = pattern(50000, 5);
    Outcome out;
    Streams sa(rig.net.engine(a), [] { return 77u; }), sb(rig.net.engine(b), [] { return 78u; });
    sa.start();
    sb.start();
    rig.net.tickers.push_back(sim::Ticker(
        [&](uint32_t now) {
            sa.tick(now);
            sb.tick(now);
        },
        [&](Deadline& d) {
            sa.nextTick(d);
            sb.nextTick(d);
        }));
    sb.onIncoming(collectInto(r));
    sa.send(rig.net.mac(b), 50000,
            [&](uint32_t offset, uint8_t* buf, size_t n) {
                memcpy(buf, data.data() + offset, n);
                return true;
            },
            out.handler(), StreamOptions(), rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }, 60000));
    CHECK(out.status == Status::Ok);
    CHECK(r.data == data);
    rig.net.tickers.pop_back();
}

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

TEST(stream_survives_being_finished_while_callbacks_run) {
    std::vector<uint8_t> data = pattern(40000, 5);
    // Sender: another task cancels the stream while the reader runs, or pumps it.
    for (int variant = 0; variant < 2; ++variant) {
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        TestGate gate;
        rig.net.engine(a).setCallbackGate(&gate);
        Received& r = rig.receiver();
        rig.st[b]->onIncoming(collectInto(r));
        Outcome& out = rig.outcome();
        uint32_t id = 0, reads = 0, next = 0;
        bool inOrder = true;
        auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
            inOrder = inOrder && offset == next;
            next = offset + static_cast<uint32_t>(n);
            memcpy(buf, data.data() + offset, n);
            if (++reads == 3) {
                gate.meanwhile = [&, variant] {
                    if (variant == 0) {
                        rig.st[a]->cancel(id, rig.net.now());
                    } else {
                        rig.st[a]->tick(rig.net.now());  // must not read again meanwhile
                    }
                };
            }
            return true;
        };
        CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(),
                              StreamOptions(), rig.net.now(), &id) == Status::Ok);
        CHECK(rig.net.runUntil([&] { return out.done; }, 30000));
        CHECK(inOrder);
        if (variant == 0) {
            CHECK(out.status == Status::Cancelled);
        } else {
            CHECK(out.status == Status::Ok);
            CHECK(r.data == data);
        }
        CHECK_EQ(rig.st[a]->outgoing(), 0u);
    }

    // Receiver: another task stops streams (ends the transport) while the sink
    // writes, and while the acceptor decides.
    for (int variant = 0; variant < 2; ++variant) {
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        TestGate gate;
        rig.net.engine(b).setCallbackGate(&gate);
        Received& r = rig.receiver();
        StreamAcceptor accept = collectInto(r);
        rig.st[b]->onIncoming([&, variant](const StreamInfo& info, StreamSink& sink) {
            bool ok = accept(info, sink);
            std::function<bool(uint32_t, const uint8_t*, size_t)> write = sink.write;
            if (variant == 0) {
                gate.meanwhile = [&] { rig.st[b]->stop(); };
            } else {
                sink.write = [&, write](uint32_t offset, const uint8_t* d, size_t n) {
                    testing::HeapExempt app;
                    if (offset > 0 && !gate.meanwhile) gate.meanwhile = [&] { rig.st[b]->stop(); };
                    return write(offset, d, n);
                };
            }
            return ok;
        });
        Outcome& out = rig.outcome();
        rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                        [&](uint32_t offset, uint8_t* buf, size_t n) {
                            memcpy(buf, data.data() + offset, n);
                            return true;
                        },
                        out.handler(), StreamOptions(), rig.net.now());
        CHECK(rig.net.runUntil([&] { return out.done && r.done; }, 30000));
        CHECK(out.status != Status::Ok);
        CHECK(r.status == Status::Cancelled);
        CHECK_EQ(rig.st[b]->incoming(), 0u);
    }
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

// An outgoing stream that has been offered but not yet answered names the
// moment tick() gives up on the answer: no later than that it is done with
// Timeout, one millisecond before it is still waiting. A part with nothing
// due names no deadline at all.
TEST(stream_waits_for_the_answer_until_its_deadline) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add(), c = rig.add();  // c stays idle
    std::vector<uint8_t> data = pattern(100);
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    // b accepts, but its answer never reaches a: the offer completes and the
    // stream waits for an accept that is dropped. (kAccept = 2, kReject = 3;
    // the engine's Ack frames pass.)
    rig.net.dropIf = [&](const sim::Frame& f) {
        if (f.from != b || f.dst != rig.net.mac(a)) return false;
        wire::Header h;
        size_t off;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) return false;
        return h.type == wire::Type::Single && h.port == kStreamPort && (f.data[off] == 2 || f.data[off] == 3);
    };
    {
        Deadline d(rig.net.now());
        rig.st[c]->nextTick(d);
        CHECK(!d.set());  // idle part: nothing due, the poller may sleep on
    }                      // whatever else it is told.
    Outcome& out = rig.outcome();
    StreamOptions o;
    o.timeoutMs = 400;
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(), o,
                          rig.net.now()) == Status::Ok);
    auto offerAcked = [&] {
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != b) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.type == wire::Type::Ack && h.port == kStreamPort) return true;
        }
        return false;
    };
    CHECK(rig.net.runUntil(offerAcked));
    rig.net.run(1);  // a processes the acknowledgement: its deadline is now for the answer.
    Deadline d(rig.net.now());
    rig.st[a]->nextTick(d);
    CHECK(d.set());
    CHECK_EQ(d.delay(), 400u);  // one timeout, not the offer's two: the answer is due
    uint32_t due = rig.net.now() + d.delay();
    rig.net.run(due - rig.net.now() - 1);
    CHECK(!out.done);  // one millisecond before the deadline: still waiting
    Deadline early(rig.net.now());
    rig.st[a]->nextTick(early);
    CHECK_EQ(early.delay(), 1u);
    rig.net.run(1);  // at the deadline, tick() gives up.
    CHECK(out.done);
    CHECK(out.status == Status::Timeout);
    CHECK(r.data.empty());  // nothing was ever sent: it never got the accept
    {
        Deadline d2(rig.net.now());
        rig.st[a]->nextTick(d2);
        CHECK(!d2.set());  // the part is idle again
    }
}

// timeoutMs = 0 means "the default" (kDefaultStreamTimeoutMs), not "now": a
// stream sent with it waits the full step deadline for the answer, like one
// with a nonzero timeout, instead of giving up at its first tick. The engine's
// SendOptions::timeoutMs already treats 0 as "Config::sendTimeoutMs".
TEST(stream_zero_timeout_uses_the_default_step_deadline) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data = pattern(100);
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    // b accepts, but its answer never reaches a: the offer completes and the
    // stream waits for an accept that is dropped. (kAccept = 2, kReject = 3;
    // the engine's Ack frames pass.)
    rig.net.dropIf = [&](const sim::Frame& f) {
        if (f.from != b || f.dst != rig.net.mac(a)) return false;
        wire::Header h;
        size_t off;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) return false;
        return h.type == wire::Type::Single && h.port == kStreamPort && (f.data[off] == 2 || f.data[off] == 3);
    };
    Outcome& out = rig.outcome();
    StreamOptions o;
    o.timeoutMs = 0;  // "the default", as for SendOptions::timeoutMs
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(), o,
                          rig.net.now()) == Status::Ok);
    auto offerAcked = [&] {
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != b) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.type == wire::Type::Ack && h.port == kStreamPort) return true;
        }
        return false;
    };
    CHECK(rig.net.runUntil(offerAcked));
    rig.net.run(1);  // a processes the acknowledgement: its deadline is now for the answer.
    Deadline d(rig.net.now());
    rig.st[a]->nextTick(d);
    CHECK_EQ(d.delay(), kDefaultStreamTimeoutMs);  // the default step deadline, not "now"
    uint32_t due = rig.net.now() + d.delay();
    // A second after the offer was acknowledged: still running...
    rig.net.run(1000);
    CHECK(!out.done);
    CHECK_EQ(rig.st[a]->outgoing(), 1u);
    // ...and it gives up exactly at the default deadline, not before.
    rig.net.run(due - rig.net.now() - 1);
    CHECK(!out.done);
    Deadline early(rig.net.now());
    rig.st[a]->nextTick(early);
    CHECK_EQ(early.delay(), 1u);
    rig.net.run(1);  // at the deadline, tick() gives up.
    CHECK(out.done);
    CHECK(out.status == Status::Timeout);
    CHECK(r.data.empty());  // nothing was ever sent: it never got the accept
    CHECK(!r.done);
}

// A nonzero timeoutMs is used as is in the same dropped-accept scenario: the
// stream gives up at the chosen deadline, not the default one.
TEST(stream_nonzero_timeout_is_used_as_is_when_the_answer_is_dropped) {
    StreamRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<uint8_t> data = pattern(100);
    auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
        memcpy(buf, data.data() + offset, n);
        return true;
    };
    Received& r = rig.receiver();
    rig.st[b]->onIncoming(collectInto(r));
    // b accepts, but its answer never reaches a (kAccept = 2, kReject = 3; the
    // engine's Ack frames pass).
    rig.net.dropIf = [&](const sim::Frame& f) {
        if (f.from != b || f.dst != rig.net.mac(a)) return false;
        wire::Header h;
        size_t off;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) return false;
        return h.type == wire::Type::Single && h.port == kStreamPort && (f.data[off] == 2 || f.data[off] == 3);
    };
    Outcome& out = rig.outcome();
    StreamOptions o;
    o.timeoutMs = 500;  // a chosen deadline: it must not be replaced by the default
    CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(), o,
                          rig.net.now()) == Status::Ok);
    auto offerAcked = [&] {
        for (const sim::Frame& f : rig.net.log) {
            if (f.from != b) continue;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
            if (h.type == wire::Type::Ack && h.port == kStreamPort) return true;
        }
        return false;
    };
    CHECK(rig.net.runUntil(offerAcked));
    rig.net.run(1);  // a processes the acknowledgement: its deadline is now for the answer.
    Deadline d(rig.net.now());
    rig.st[a]->nextTick(d);
    CHECK_EQ(d.delay(), o.timeoutMs);  // the chosen timeout, not kDefaultStreamTimeoutMs
    uint32_t due = rig.net.now() + d.delay();
    rig.net.run(due - rig.net.now() - 1);
    CHECK(!out.done);
    rig.net.run(1);  // at the deadline, tick() gives up.
    CHECK(out.done);
    CHECK(out.status == Status::Timeout);
}

// A receiver that is offline from the start never answers the offer: at twice
// the timeout the sender's own tick gives up on the stream, before the engine
// could report the lost offer and finish it itself. The test ends with the
// sender done with Timeout and no state left on either side.
TEST(stream_offer_deadline_fires_with_an_offline_receiver) {
    size_t before = testing::heapUsed();
    {
        testing::HeapExempt test;  // the test's memory, not NowTP's
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        rig.net.node(b).online = false;  // offline from the start: it never answers
        std::vector<uint8_t> data = pattern(100);
        auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
            memcpy(buf, data.data() + offset, n);
            return true;
        };
        Received& r = rig.receiver();
        rig.st[b]->onIncoming(collectInto(r));
        Outcome& out = rig.outcome();
        StreamOptions o;
        o.timeoutMs = 400;
        CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()), reader, out.handler(), o,
                              rig.net.now()) == Status::Ok);
        // The offer's frames fail on a receiver that is off: the engine gives up
        // on them after frameRetries + 1 failures, each reported failLatencyMs
        // later. One millisecond before that report...
        uint32_t lostAt = (rig.net.engine(a).config().frameRetries + 1) * rig.net.failLatencyMs;
        rig.net.run(lostAt - 1);
        CHECK(!out.done);  // still waiting: the answer is due at twice the timeout
        Deadline d(rig.net.now());
        rig.st[a]->nextTick(d);
        CHECK_EQ(d.delay(), 2 * o.timeoutMs + 1 - lostAt);  // the offer's deadline, not a retry time
        rig.st[a]->tick(rig.net.now() + d.delay());  // at twice the timeout, tick() gives up
        CHECK(out.done);
        CHECK(out.status == Status::Timeout);
        CHECK(r.data.empty());  // the receiver never heard anything
        CHECK(!r.done);
        {
            Deadline d2(rig.net.now());
            rig.st[a]->nextTick(d2);
            CHECK(!d2.set());  // nothing left waiting on the sender
        }
        rig.net.run(1000);  // the engine's late reports find no stream to finish
        CHECK(out.status == Status::Timeout);
    }
    CHECK_EQ(testing::heapUsed(), before);  // no state left on either side
}

// A receiver that answers the end with a result the air drops: the engine
// reports the end delivered, so the sender waits one timeout for the result,
// and tick() gives up on it with Timeout although the receiver finished.
TEST(stream_end_result_deadline_receiver_stays_online) {
    size_t before = testing::heapUsed();
    {
        testing::HeapExempt test;  // the test's memory, not NowTP's
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        std::vector<uint8_t> data = pattern(4096, 7);
        Received& r = rig.receiver();
        rig.st[b]->onIncoming(collectInto(r));
        // b answers the end with the result, which we drop (kResult = 6; the
        // answer-deadline test drops kAccept the same way). The engine still
        // reports Ok for the end: nothing was lost on the way.
        rig.net.dropIf = [&](const sim::Frame& f) {
            if (f.from != b || f.dst != rig.net.mac(a)) return false;
            wire::Header h;
            size_t off;
            if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) return false;
            return h.type == wire::Type::Single && h.port == kStreamPort && f.data[off] == 6;
        };
        Outcome& out = rig.outcome();
        StreamOptions o;
        o.chunkSize = 1024;
        o.timeoutMs = 200;  // the engine reports Ok for the end: the stream waits one timeout for the result
        CHECK(rig.st[a]->send(rig.net.mac(b), static_cast<uint32_t>(data.size()),
                              [&](uint32_t offset, uint8_t* buf, size_t n) {
                                  memcpy(buf, data.data() + offset, n);
                                  return true;
                              },
                              out.handler(), o, rig.net.now()) == Status::Ok);
        CHECK(rig.net.runUntil([&] { return r.data == data; }, 30000));  // every chunk arrived
        CHECK(rig.net.runUntil([&] { return out.done; }, 30000));
        CHECK(out.status == Status::Timeout);
        CHECK(r.data == data);  // every chunk arrived, including the end
        CHECK(r.done);          // the receiver processed the end
        CHECK(r.status == Status::Ok);
        CHECK_EQ(rig.st[a]->outgoing(), 0u);
        CHECK_EQ(rig.st[b]->incoming(), 0u);
    }
    CHECK_EQ(testing::heapUsed(), before);  // no state left on either side
}

// A chunk the send queue or the heap refused waits for a tick by time (5 ms),
// never "now": nextTick names the retry, and with nothing else to wake the
// node the chunk goes out exactly at that deadline.
TEST(stream_retries_a_refused_chunk_by_time) {
    size_t before = testing::heapUsed();
    {
        testing::HeapExempt test;  // the test's memory, not NowTP's
        StreamRig rig;
        size_t a = rig.add(), b = rig.add();
        std::vector<uint8_t> data(4096, 7);
        auto reader = [&](uint32_t offset, uint8_t* buf, size_t n) {
            memcpy(buf, data.data() + offset, n);
            return true;
        };
        Received& r = rig.receiver();
        rig.st[b]->onIncoming(collectInto(r));
        Outcome& out = rig.outcome();
        StreamOptions o;
        o.chunkSize = 2048;  // the chunk's frame is 9 + 2048 bytes
        CHECK(rig.st[a]->send(rig.net.mac(b), 4096, reader, out.handler(), o, rig.net.now()) == Status::Ok);
        rig.net.run(1);  // b accepts: its state is taken now
        size_t refusals = testing::heapRefusals();
        auto kDataOnAir = [&] {
            for (const sim::Frame& f : rig.net.log) {
                if (f.from != a) continue;
                wire::Header h;
                size_t off;
                if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) continue;
                if (h.port == kStreamPort && f.data[off] == 4) return true;  // kData
            }
            return false;
        };
        {
            // A short heap while the first chunk is read: the frame does not
            // fit, so the sender waits for a tick to try again.
            testing::HeapLimit hold(1000);
            rig.net.run(1);  // a accepts the accept and tries the chunk; it is refused
            Deadline d(rig.net.now());
            rig.st[a]->nextTick(d);
            CHECK(d.set());
            CHECK_EQ(d.delay(), 5u);  // kRetryMs: a retry time, never "now"
            CHECK(testing::heapRefusals() > refusals);
            uint32_t due = rig.net.now() + d.delay();
            rig.net.run(due - rig.net.now() - 1);
            CHECK(!out.done);  // one millisecond before: the chunk is still refused
            CHECK(!kDataOnAir());
            Deadline early(rig.net.now());
            rig.st[a]->nextTick(early);
            CHECK_EQ(early.delay(), 1u);  // the named retry has not moved
        }
        rig.net.run(1);  // at the deadline, tick() reads the chunk again; the heap is back
        CHECK(kDataOnAir());  // ... and this time it goes out
        CHECK(!out.done);  // mid-transfer: chunk one of two, waiting for its ack
    }
    CHECK_EQ(testing::heapUsed(), before);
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
