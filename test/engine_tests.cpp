// Host-side tests for the NowTP protocol engine: engine, ports and API behavior.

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

// The ESP-NOW transport's link monitoring, on node `a` of a simulated
// network: frames heard and send reports as the transport feeds them, power
// from a's simulated radio, events recorded. `b` announces itself every
// 300 ms, so that `a` hears it.
struct MonitorRig : LinkMonitor::Host {
    sim::Network net{7};
    size_t a = net.addNode(), b = net.addNode();
    std::unique_ptr<LinkMonitor> monitor;
    std::vector<std::pair<LinkMonitor::Event, float>> events;  // with toDbm
    bool aTalks = false;  // a sends b a message every 100 ms
    bool bAnnounces = true;  // b sends its announcement every 300 ms
    size_t framesToB = 0;  // frames a put on the wire toward b, however they fare
    uint32_t nextBeacon = 0, nextTalk = 0;

    MonitorRig() {
        monitor.reset(new LinkMonitor(net.engine(a), *this));
        monitor->reset(true);
        net.node(a).onHeard = [this](const Mac& src) { monitor->heard(src, net.now()); };
        net.node(a).onSent = [this](const Mac& dst, bool ok) {
            if (dst == net.mac(b)) framesToB++;
            monitor->sent(dst, ok, net.now());
        };
        net.tickers.push_back(sim::Ticker([this](uint32_t now) { monitor->tick(now); },
                                          [this](Deadline& d) { monitor->nextTick(d); }, a));
        net.tickers.push_back(sim::Ticker([this](uint32_t now) { traffic(now); },
                                          [this](Deadline& d) {
                                              if (bAnnounces) d.at(nextBeacon);
                                              if (aTalks) d.at(nextTalk);
                                          }));
        nextBeacon = nextTalk = net.now();
    }
    void traffic(uint32_t now) {
        static const uint8_t hello[4] = {1, 2, 3, 4};
        if (bAnnounces && static_cast<int32_t>(now - nextBeacon) >= 0) {
            net.engine(b).send(Mac::broadcast(), 1, hello, sizeof(hello), SendOptions(), nullptr, now);
            nextBeacon = now + 300;
        }
        if (aTalks && static_cast<int32_t>(now - nextTalk) >= 0) {
            net.engine(a).send(net.mac(b), 1, hello, sizeof(hello), SendOptions(), nullptr, now);
            nextTalk = now + 100;
        }
    }
    // a's frames get through only at 13 dBm or less: a sagging supply.
    void weakSupply() {
        size_t weak = a;
        net.linkModel = [weak](size_t from, size_t, PhyRate, float dbm) { return from == weak && dbm > 13.5f ? 1.0 : 0.0; };
    }
    size_t count(LinkMonitor::Event e) const {
        size_t n = 0;
        for (const auto& ev : events) n += ev.first == e;
        return n;
    }

    float txPower() const override { return const_cast<sim::Network&>(net).node(a).radio.power; }
    void setTxPower(float dbm) override { net.node(a).radio.setTxPower(dbm); }
    void linkEvent(LinkMonitor::Event e, const Mac& peer, float, float to) override {
        testing::HeapExempt app;
        CHECK(peer == net.mac(b));
        events.push_back(std::make_pair(e, to));
    }
};

}  // namespace

TEST(broadcast_reaches_all_nodes) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode(), c = net.addNode();
    Inbox ib, ic;
    net.engine(b).listen(9, ib.handler());
    net.engine(c).listen(9, ic.handler());
    auto msg = pattern(3000);
    CHECK(net.engine(a).send(Mac::broadcast(), 9, msg.data(), msg.size(), SendOptions(), nullptr, net.now()) ==
          Status::Ok);
    CHECK(net.runUntil([&] { return ib.messages.size() == 1 && ic.messages.size() == 1; }));
    CHECK(ib.messages[0] == msg);
    CHECK(ic.messages[0] == msg);
}

TEST(many_messages_survive_id_wraparound) {
    // The old library used 8-bit ids that collided within the reassembly timeout.
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    const int total = 600;
    int sent = 0;
    std::vector<std::vector<uint8_t>> expected;
    while (sent < total) {
        auto msg = pattern(300 + static_cast<size_t>(sent % 7) * 50, static_cast<uint32_t>(sent));
        Status s = net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), SendOptions(), nullptr, net.now());
        if (s == Status::QueueFull) {
            net.step();
            continue;
        }
        CHECK(s == Status::Ok);
        expected.push_back(msg);
        sent++;
    }
    CHECK(net.runUntil([&] { return inbox.messages.size() == expected.size(); }, 100000));
    CHECK(inbox.messages == expected);
}

TEST(unicast_link_failure_reports_send_failed) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    net.node(b).online = false;
    Outcome out;
    auto msg = pattern(1000);
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), SendOptions(), out.handler(), net.now()) ==
          Status::Ok);
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::SendFailed);
    CHECK_EQ(net.log.size(), 1u + net.engine(a).config().frameRetries);
}

// A destination's frame size may shrink after a message is queued for it (the
// peer re-announces smaller, or is lost and falls back to the default): when
// even one fragment no longer fits, the message must fail with LinkError
// instead of being sent as over-size fragments.
TEST(send_fails_when_destination_frame_size_shrinks) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    Outcome out;
    auto msg = pattern(600);  // three fragments at the default 250-byte frames
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), reliable(), out.handler(), net.now()) ==
          Status::Ok);
    CHECK_EQ(net.log.size(), 1u);  // frame 0 of the old cut went out at once
    Mac mb = net.mac(b);
    net.node(a).link.sizeFor = [mb](const Mac& dst) { return dst == mb ? wire::kFragmentHeaderSize : 250u; };
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::LinkError);
    CHECK(inbox.messages.empty());
}

// The re-cut of a queued message can overflow the 16-bit fragment count when
// the destination's frame size shrinks to almost nothing: the message must
// fail with TooLarge instead of being cut into more than 0xFFFF fragments.
TEST(send_fails_too_large_when_frame_size_shrinks) {
    sim::Network net;
    Config big;
    big.maxMessageSize = 65535;
    big.maxTxBytes = 70000;
    big.maxTxBytesPerPeer = 70000;
    size_t a = net.addNode(big), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    Outcome out;
    auto msg = pattern(65535);
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), reliable(), out.handler(), net.now()) ==
          Status::Ok);
    Mac mb = net.mac(b);
    net.node(a).link.sizeFor = [mb](const Mac& dst) { return dst == mb ? wire::kFragmentHeaderSize + 1 : 250u; };
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::TooLarge);
    CHECK(inbox.messages.empty());
}

// An absent peer's frames take ~100 ms each to fail. Messages to it must not
// hold up other destinations, or fill the queue for them.
TEST(absent_peer_does_not_block_others) {
    sim::Network net;  // failed frames are reported after 100 ms, as on hardware
    size_t a = net.addNode(), b = net.addNode(), c = net.addNode();
    net.node(c).online = false;
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    auto small = pattern(100);
    std::vector<Outcome> dead(5);
    for (size_t i = 0; i < 4; ++i) {
        CHECK(net.engine(a).send(net.mac(c), 1, small.data(), small.size(), SendOptions(), dead[i].handler(),
                                 net.now()) == Status::Ok);
    }
    // The queue limit applies per destination.
    CHECK(net.engine(a).send(net.mac(c), 1, small.data(), small.size(), SendOptions(), dead[4].handler(),
                             net.now()) == Status::QueueFull);
    uint32_t t0 = net.now();
    CHECK(net.engine(a).send(net.mac(b), 1, small.data(), small.size(), SendOptions(), nullptr, net.now()) ==
          Status::Ok);
    CHECK(net.runUntil([&] { return !inbox.messages.empty(); }));
    CHECK(net.now() - t0 <= 110u);  // one failing frame at most, not 4 messages x 3 attempts

    // A large message streams mostly during the absent peer's backoff.
    auto big = pattern(16000);
    Outcome out;
    t0 = net.now();
    CHECK(net.engine(a).send(net.mac(b), 1, big.data(), big.size(), reliable(), out.handler(), net.now()) ==
          Status::Ok);
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Ok);
    uint32_t bigMs = net.now() - t0;
    std::printf("    16 KB to a live peer beside an absent one: %u ms\n", bigMs);
    CHECK(bigMs < 700u);
    CHECK(net.runUntil([&] { return dead[3].done; }, 10000));
    for (size_t i = 0; i < 4; ++i) CHECK(dead[i].status == Status::SendFailed);
}

TEST(destinations_take_turns) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode(), c = net.addNode();
    Inbox ib, ic;
    net.engine(b).listen(1, ib.handler());
    net.engine(c).listen(1, ic.handler());
    auto big = pattern(8000);
    auto small = pattern(100);
    net.engine(a).send(net.mac(b), 1, big.data(), big.size(), SendOptions(), nullptr, net.now());
    net.engine(a).send(net.mac(c), 1, small.data(), small.size(), SendOptions(), nullptr, net.now());
    // The short message to c doesn't wait for the whole 8 KB to b.
    CHECK(net.runUntil([&] { return !ic.messages.empty(); }));
    CHECK(ib.messages.empty());
    CHECK(net.runUntil([&] { return !ib.messages.empty(); }));
    // Frames alternate while both have some.
    net.engine(a).send(net.mac(b), 1, big.data(), big.size(), SendOptions(), nullptr, net.now());
    net.engine(a).send(net.mac(c), 1, big.data(), big.size(), SendOptions(), nullptr, net.now());
    size_t from = net.log.size();
    CHECK(net.runUntil([&] { return ib.messages.size() == 2 && ic.messages.size() == 2; }));
    for (size_t i = from + 1; i < from + 20; ++i) CHECK(!(net.log[i].dst == net.log[i - 1].dst));
}

TEST(per_peer_byte_limit) {
    sim::Network net;
    Config cfg;
    cfg.maxTxBytesPerPeer = 10000;
    size_t a = net.addNode(cfg), b = net.addNode(), c = net.addNode();
    auto msg = pattern(6000);
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), SendOptions(), nullptr, net.now()) ==
          Status::Ok);
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), SendOptions(), nullptr, net.now()) ==
          Status::QueueFull);
    CHECK(net.engine(a).send(net.mac(c), 1, msg.data(), msg.size(), SendOptions(), nullptr, net.now()) ==
          Status::Ok);
}

// What a stalled peer makes us hold, as the application can sample it.
TEST(engine_reports_memory_held) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    CHECK_EQ(net.engine(a).memory().txBytes, 0u);
    // b receives every fragment but the last: a waits for the ack, b holds the partial message.
    net.dropIf = [&](const sim::Frame& f) {
        wire::Header h;
        size_t off;
        return f.from == a && wire::decodeHeader(f.data.data(), f.data.size(), h, off) &&
               h.type == wire::Type::Fragment && h.index + 1 == h.count;
    };
    auto msg = pattern(3900);
    Outcome out;
    net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), reliable(), out.handler(), net.now());
    Engine::MemoryUse tx = net.engine(a).memory();
    CHECK_EQ(tx.txMessages, 1u);
    CHECK_EQ(tx.txBytes, msg.size() + 4);  // with its CRC
    net.run(50);
    Engine::MemoryUse rx = net.engine(b).memory();
    CHECK_EQ(rx.rxMessages, 1u);
    CHECK(rx.rxBytes >= msg.size());
    net.dropIf = nullptr;
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Ok);
    net.run(10);
    CHECK_EQ(net.engine(a).memory().txMessages, 0u);
    CHECK_EQ(net.engine(a).memory().txBytes, 0u);
    CHECK_EQ(net.engine(b).memory().rxMessages, 0u);
    CHECK_EQ(net.engine(b).memory().rxBytes, 0u);
}

// The application asks how much fits in one frame to a destination: such a
// message skips the fragment header and the extra acks of a fragmented one.
TEST(engine_reports_the_single_frame_payload) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    CHECK_EQ(net.engine(a).singleFramePayload(net.mac(b)), 245u);  // the 250-byte frame minus its header
    net.node(a).link.sizeFor = [](const Mac&) { return 1470; };  // ESP-NOW v2's larger frames
    CHECK_EQ(net.engine(a).singleFramePayload(net.mac(b)), 1465u);
    net.node(a).link.sizeFor = [](const Mac&) { return 5; };  // no room but the header
    CHECK_EQ(net.engine(a).singleFramePayload(net.mac(b)), 0u);
}

TEST(no_listener_drops_message) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    auto msg = pattern(100);
    net.engine(a).send(net.mac(b), 77, msg.data(), msg.size(), SendOptions(), nullptr, net.now());
    net.run(10);
    CHECK_EQ(net.engine(b).stats().messagesDropped, 1u);
    CHECK_EQ(net.engine(b).stats().messagesReceived, 0u);
}

// A receiver with a smaller maxMessageSize than its peer accepts and reassembles
// a message that passes its CRC but exceeds its own limit: it must not be
// delivered, and a reliable sender is told rejected (docs/PROTOCOL.md), as for
// a message too large to place, rather than left to retry until it times out.
TEST(receiver_rejects_message_over_its_own_limit) {
    sim::Network net;
    Config small;
    small.maxMessageSize = 300;
    size_t a = net.addNode(), b = net.addNode(small);
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    Outcome out;
    // 305 lies in (300, 300 + kAuthTrailerSize]: the band that passes the
    // reassembly size check and the CRC but exceeds b's limit.
    auto msg = pattern(305);
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), reliable(), out.handler(), net.now()) ==
          Status::Ok);
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Rejected);
    CHECK(inbox.messages.empty());
    CHECK_EQ(net.engine(b).stats().messagesDropped, 1u);  // once: no retries
    CHECK_EQ(net.engine(b).stats().messagesReceived, 0u);
}

// A crafted or corrupted fragment stream can reassemble to fewer bytes than
// the trailing CRC every message must carry; a real sender always appends it,
// so only injected frames reach this check. The stream is invalid and must be
// dropped.
TEST(stream_shorter_than_its_crc_is_dropped) {
    sim::Network net;
    size_t b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    auto frag = [](uint16_t id, uint16_t index) {
        wire::Header h;
        h.type = wire::Type::Fragment;
        h.port = 1;
        h.messageId = id;
        h.index = index;
        h.count = 2;
        std::vector<uint8_t> f(wire::kFragmentHeaderSize);
        wire::encodeHeader(h, f.data());
        f.push_back(0xAB);  // one payload byte: the stream reassembles to 2 bytes
        return f;
    };
    Mac src{{0x06, 0, 0, 0, 0, 9}};
    net.inject(b, src, frag(7, 0));
    net.inject(b, src, frag(7, 1));
    CHECK(inbox.messages.empty());
    CHECK_EQ(net.engine(b).stats().framesInvalid, 1u);
    CHECK_EQ(net.engine(b).stats().messagesDropped, 1u);
}

// When only the last fragment of a message arrives first (the earlier ones
// were lost), the receiver cannot know the fragment size and assumes full
// frames; if that estimate exceeds maxRxBytes, admission clamps it to the
// budget instead of refusing, so the probe is held for its sender.
TEST(last_fragment_probe_fits_into_small_rx_budget) {
    sim::Network net;
    Config small;
    small.maxRxBytes = 600;
    size_t a = net.addNode(), b = net.addNode(small);
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    Mac mb = net.mac(b);
    net.dropIf = [mb](const sim::Frame& f) {
        if (f.dst != mb) return false;
        wire::Header h;
        size_t off;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off)) return false;
        return h.type == wire::Type::Fragment && h.index + 1 != h.count;  // lose every but the last fragment
    };
    auto msg = pattern(700);  // three fragments of 241 bytes at the default mtu
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), SendOptions(), nullptr, net.now()) == Status::Ok);
    net.run(20);
    CHECK(inbox.messages.empty());
    CHECK_EQ(net.engine(b).memory().rxMessages, 1u);
}

// sendBuffer() takes a malloc()ed buffer and grows it in place when it lacks
// the frame headroom; when the heap cannot grow it, the message must fail
// with NoMemory and the buffer is still freed by the engine (as in every
// case).
TEST(send_buffer_returns_no_memory_when_realloc_fails) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    const size_t len = 300;
    auto msg = pattern(len);
    uint8_t* buf = static_cast<uint8_t*>(std::malloc(len));  // no headroom: forces a realloc
    std::memcpy(buf, msg.data(), len);
    testing::setHeapLimit(testing::heapUsed());  // nothing left for NowTP's malloc
    Status st = net.engine(a).sendBuffer(net.mac(b), 1, buf, len, len, SendOptions(), nullptr, net.now());
    testing::setHeapLimit(0);
    CHECK(st == Status::NoMemory);
}

// With keepWhenFull, a buffer refused because the queue is full stays the
// caller's, unchanged, and can be sent again; without, it is freed (the
// sanitizer's leak check, and its double-free check, tell).
TEST(send_buffer_stays_with_the_caller_when_the_queue_is_full) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    auto msg = pattern(600);
    auto buffer = [&msg] {
        uint8_t* buf = static_cast<uint8_t*>(std::malloc(msg.size() + kSendOverhead));
        std::memcpy(buf, msg.data(), msg.size());
        return buf;
    };
    auto send = [&](uint8_t* buf, const SendOptions& options) {
        return net.engine(a).sendBuffer(net.mac(b), 1, buf, msg.size(), msg.size() + kSendOverhead, options, nullptr,
                                        net.now());
    };
    SendOptions keep = reliable();
    keep.keepWhenFull = true;
    size_t queued = net.engine(a).config().maxTxMessagesPerPeer;
    for (size_t i = 0; i < queued; ++i) CHECK(send(buffer(), keep) == Status::Ok);
    CHECK(send(buffer(), reliable()) == Status::QueueFull);
    uint8_t* kept = buffer();
    CHECK(send(kept, keep) == Status::QueueFull);
    CHECK(std::memcmp(kept, msg.data(), msg.size()) == 0);
    CHECK(net.runUntil([&] { return inbox.messages.size() == queued; }));
    net.run(50);  // acknowledged
    CHECK(send(kept, keep) == Status::Ok);
    CHECK(net.runUntil([&] { return inbox.messages.size() == queued + 1; }));
}

// When the radio reports a queued control frame as busy (QueueFull), the
// engine must hold it and back off rather than discard it: the ack goes out
// once the link frees up, and the sender's message completes normally.
TEST(control_frames_are_held_while_the_link_is_busy) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(a).listen(1, inbox.handler());
    Outcome out;
    auto msg = pattern(100);
    // Two busy reports: the ack's first two attempts fail, then it goes out.
    net.node(a).link.busyReplies = 2;
    CHECK(net.engine(b).send(net.mac(a), 1, msg.data(), msg.size(), reliable(), out.handler(), net.now()) ==
          Status::Ok);
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Ok);
    CHECK(inbox.messages.size() == 1u);
}

// When the radio cannot register a peer at all (its table is full of pinned
// entries), sending a control frame fails with LinkError and the engine drops
// it: no ack ever reaches the sender, whose message times out even though the
// receiver delivered it.
TEST(control_frame_failed_when_peer_table_is_full) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(a).listen(1, inbox.handler());
    // Fill a's peer table with pinned entries so use() can never evict room
    // for b (capacity 0 models no table at all, so set it first).
    net.node(a).link.driver.capacity = 20;
    for (int i = 0; i < 20; ++i) net.node(a).link.peers.pin(Mac{{0x77, 0, 0, 0, 0, uint8_t(i)}});
    Outcome out;
    auto msg = pattern(100);
    CHECK(net.engine(b).send(net.mac(a), 1, msg.data(), msg.size(), reliable(), out.handler(), net.now()) ==
          Status::Ok);
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Timeout);
    CHECK(inbox.messages.size() == 1u);
    CHECK(net.engine(a).stats().framesFailed >= 1u);
}

// When the radio cannot register a unicast destination at all (its peer
// table is full of pinned entries), the first data frame fails with
// LinkError and the engine gives up on the message at once: the failure is
// reported through the completion handler, without any retry.
TEST(data_frame_failed_when_peer_table_is_full) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(a).listen(1, inbox.handler());
    // Fill b's (the sender's) peer table with pinned entries so use() can
    // never evict room for a.
    net.node(b).link.driver.capacity = 20;
    for (int i = 0; i < 20; ++i) net.node(b).link.peers.pin(Mac{{0x78, 0, 0, 0, 0, uint8_t(i)}});
    Outcome out;
    auto msg = pattern(100);
    CHECK(net.engine(b).send(net.mac(a), 1, msg.data(), msg.size(), reliable(), out.handler(), net.now()) ==
          Status::Ok);
    CHECK(out.done);  // completed inside send(): no retry, no timeout wait
    CHECK(out.status == Status::LinkError);
    CHECK(inbox.messages.empty());
    CHECK(net.engine(b).stats().framesFailed >= 1u);
}

// Setting a completion observer for a port that already has one replaces it
// in place: only the newest observer sees the outcomes from then on.
TEST(completion_observer_replaces_the_previous_one) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    std::vector<std::pair<uint32_t, Status>> first, second;
    net.engine(a).observeCompletions(1, [&](uint32_t tag, Status st) {
        testing::HeapExempt app;
        first.push_back(std::make_pair(tag, st));
    });
    auto msg = pattern(100);
    SendOptions o = reliable();
    o.tag = 1;
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), o, nullptr, net.now()) == Status::Ok);
    CHECK(net.runUntil([&] { return first.size() == 1u; }));
    // Replace the observer for port 1.
    net.engine(a).observeCompletions(1, [&](uint32_t tag, Status st) {
        testing::HeapExempt app;
        second.push_back(std::make_pair(tag, st));
    });
    o.tag = 2;
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), o, nullptr, net.now()) == Status::Ok);
    CHECK(net.runUntil([&] { return second.size() == 1u; }));
    net.run(100);
    CHECK_EQ(first.size(), 1u);  // the replaced observer sees nothing more
    CHECK(first[0] == std::make_pair(1u, Status::Ok));
    CHECK_EQ(second.size(), 1u);
    CHECK(second[0] == std::make_pair(2u, Status::Ok));
}

// An ack whose status byte is not one of the defined ones (Complete,
// Missing, Rejected, Busy) must be ignored: it neither completes nor
// refuses the in-flight message, which goes on to complete normally when
// the real ack arrives.
TEST(ack_with_an_invalid_status_is_ignored) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    Outcome out;
    auto msg = pattern(100);
    uint32_t id = 0;
    CHECK(net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), reliable(), out.handler(), net.now(), &id) ==
          Status::Ok);
    // Feed a an ack from b carrying a status no implementation would send.
    wire::Header h;
    h.type = wire::Type::Ack;
    h.port = 1;
    h.messageId = static_cast<uint16_t>(id);
    std::vector<uint8_t> f(wire::kCommonHeaderSize);
    wire::encodeHeader(h, f.data());
    f.push_back(4);  // beyond Busy: no such AckStatus
    net.inject(a, net.mac(b), f);
    CHECK_EQ(net.engine(a).stats().framesInvalid, 1u);
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Ok);  // ignored, not a refusal: the real ack completes it
    CHECK(inbox.messages.size() == 1u);
}

TEST(ports_are_independent) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox p1, p2;
    net.engine(b).listen(1, p1.handler());
    net.engine(b).listen(2, p2.handler());
    auto m1 = pattern(10, 1), m2 = pattern(600, 2);
    net.engine(a).send(net.mac(b), 2, m2.data(), m2.size(), SendOptions(), nullptr, net.now());
    net.engine(a).send(net.mac(b), 1, m1.data(), m1.size(), SendOptions(), nullptr, net.now());
    CHECK(net.runUntil([&] { return p1.messages.size() == 1 && p2.messages.size() == 1; }));
    CHECK(p1.messages[0] == m1);
    CHECK(p2.messages[0] == m2);
}

TEST(network_id_isolates_traffic) {
    sim::Network net;
    Config other;
    other.networkId = 42;
    size_t a = net.addNode(), b = net.addNode(other);
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    auto msg = pattern(10);
    net.engine(a).send(Mac::broadcast(), 1, msg.data(), msg.size(), SendOptions(), nullptr, net.now());
    net.run(10);
    CHECK(inbox.messages.empty());
}

TEST(link_busy_backs_off_and_recovers) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    net.node(a).link.busyReplies = 5;
    auto msg = pattern(1200);
    net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), SendOptions(), nullptr, net.now());
    CHECK(net.runUntil([&] { return inbox.messages.size() == 1; }));
    CHECK(inbox.messages[0] == msg);
}

// A board whose supply sags at full power: b's frames arrive, a's fail. The
// link is reported one-way, and the fallback steps the power down until b
// acknowledges, checks the full power still fails, and keeps the lower one.
TEST(link_monitor_lowers_power_for_a_one_way_link) {
    MonitorRig rig;
    rig.weakSupply();
    rig.aTalks = true;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::PowerLowered) > 0; }, 20000));
    CHECK_EQ(rig.count(LinkMonitor::Event::OneWay), 1u);
    CHECK_EQ(rig.count(LinkMonitor::Event::FallbackStarted), 1u);
    CHECK_EQ(rig.events.back().second, 13.0f);
    CHECK_EQ(rig.net.node(rig.a).radio.power, 13.0f);
    CHECK(!rig.monitor->fallbackActive());
    // a's messages now get through.
    Outcome out;
    static const uint8_t data[2] = {9, 9};
    rig.net.engine(rig.a).send(rig.net.mac(rig.b), 1, data, sizeof(data), SendOptions(), out.handler(), rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Ok);
    // Once tried for a peer, no second search however its frames fare.
    rig.net.run(5000);
    CHECK_EQ(rig.count(LinkMonitor::Event::FallbackStarted), 1u);
}

// gledopto-d, 2026-12-07: a stranger with a broken receiver acked the search
// ping once at a lower power and never again, at the lower power or the
// original. One chance ack must not conclude a sagging supply: the original
// power fails three times in a row, the re-check of the lower power fails
// too, so nothing is proven — FallbackFailed, the original power restored,
// no OneWay, no PowerLowered.
TEST(link_monitor_does_not_lower_power_for_a_chance_ack) {
    MonitorRig rig;
    size_t weak = rig.a;
    bool acked = false;
    // a's frames get through only at 13 dBm or less, and only the first one:
    // the stranger's receiver let one search ping through by chance.
    rig.net.linkModel = [weak, &acked](size_t from, size_t, PhyRate, float dbm) {
        if (from != weak) return 0.0;
        if (dbm > 13.5f) return 1.0;
        if (acked) return 1.0;
        acked = true;
        return 0.0;
    };
    rig.aTalks = true;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackStarted) > 0; }, 20000));
    // From here on nothing but the search's own pings goes from a: a's own
    // traffic at a lower power would answer for the stranger's one chance
    // ack, and the scenario is that it acks nothing ever again.
    rig.aTalks = false;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackFailed) > 0; }, 30000));
    CHECK_EQ(rig.count(LinkMonitor::Event::PowerLowered), 0u);
    CHECK_EQ(rig.count(LinkMonitor::Event::OneWay), 0u);
    CHECK_EQ(rig.net.node(rig.a).radio.power, 20.0f);  // the original, restored
    CHECK(!rig.monitor->fallbackActive());
}

// The first confirm ping is lost like a collision: one lost frame at the
// original power proves nothing, and the power works again on the next ping.
// The search must not have concluded on that one failure. (Pins
// kConfirmFailures: with fewer, the re-check at the lower power would still
// conclude PowerLowered here.)
TEST(link_monitor_keeps_power_for_a_confirm_ping_collision) {
    MonitorRig rig;
    size_t weak = rig.a;
    size_t high = 0;
    // a's frames get through above 13.5 dBm only after 27 of them are lost:
    // the link is bad but not dead. Every lost message sends its frame
    // frameRetries + 1 times, so the 27 are the three messages that start the
    // search (their nine failure reports; eight consecutive ones start it),
    // the search's twelve at 17 and 15, and the first two confirm pings at
    // the original power; the 28th gets through — the third confirm ping,
    // whose Ok keeps the power.
    rig.net.linkModel = [weak, &high](size_t from, size_t, PhyRate, float dbm) {
        if (from != weak) return 0.0;
        if (dbm <= 13.5f) return 0.0;
        return high++ < 27 ? 1.0 : 0.0;
    };
    // No aTalks: a's own traffic would consume the loss budget at the
    // original power. After the three messages, only the search's and the
    // confirm's pings go from a.
    static const uint8_t data[2] = {9, 9};
    int queued = 0;
    while (queued < 3) {
        Status s = rig.net.engine(rig.a).send(rig.net.mac(rig.b), 1, data, sizeof(data), SendOptions(), nullptr,
                                              rig.net.now());
        if (s == Status::QueueFull) {
            rig.net.step();
            continue;
        }
        CHECK(s == Status::Ok);
        queued++;
    }
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::PowerKept) > 0; }, 20000));
    CHECK_EQ(rig.count(LinkMonitor::Event::PowerLowered), 0u);
    CHECK_EQ(rig.count(LinkMonitor::Event::OneWay), 0u);
    CHECK_EQ(rig.count(LinkMonitor::Event::FallbackStarted), 1u);
    CHECK_EQ(rig.net.node(rig.a).radio.power, 20.0f);
    CHECK(!rig.monitor->fallbackActive());
}

// A peer briefly away (rebooting, scanning) fails our frames too. The search
// may find that a lower power "works" once it is back, but the original
// power works as well then: it stays.
TEST(link_monitor_keeps_power_for_a_peer_briefly_away) {
    MonitorRig rig;
    rig.aTalks = true;
    rig.net.run(1000);
    rig.net.node(rig.b).online = false;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackStarted) > 0; }, 5000));
    rig.net.node(rig.b).online = true;
    CHECK(rig.net.runUntil([&] { return !rig.monitor->fallbackActive(); }, 10000));
    CHECK_EQ(rig.count(LinkMonitor::Event::PowerKept), 1u);
    CHECK_EQ(rig.count(LinkMonitor::Event::PowerLowered), 0u);
    CHECK_EQ(rig.net.node(rig.a).radio.power, 20.0f);

    // A peer never heard is merely absent: no one-way link, no search.
    MonitorRig quiet;
    quiet.net.node(quiet.b).online = false;
    quiet.aTalks = true;
    quiet.net.run(5000);
    CHECK(quiet.events.empty());
}

// No lower power gets through (a dead transmitter, not a sagging supply):
// the search tries the whole ladder and gives up, back at the original power.
// Nothing is blamed on the board's supply: the search proved nothing, so no
// one-way warning (the card nowtp-power-search: one peer's lost frames must
// not lower the board's power or blame its supply).
TEST(link_monitor_restores_power_when_no_lower_one_works) {
    MonitorRig rig;
    size_t weak = rig.a;
    rig.net.linkModel = [weak](size_t from, size_t, PhyRate, float) { return from == weak ? 1.0 : 0.0; };
    rig.aTalks = true;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackFailed) > 0; }, 30000));
    CHECK_EQ(rig.count(LinkMonitor::Event::OneWay), 0u);
    CHECK_EQ(rig.count(LinkMonitor::Event::FallbackStarted), 1u);
    CHECK_EQ(rig.count(LinkMonitor::Event::PowerLowered), 0u);
    CHECK_EQ(rig.net.node(rig.a).radio.power, 20.0f);  // the original, restored
    CHECK(!rig.monitor->fallbackActive());
}

// A stranger's frames keep arriving but its acks never do (its RX is broken,
// or it runs an old build that does not answer): one peer's lost frames must
// not lower this board's power or blame the supply. The search may try, but
// with no power acknowledging it concludes nothing: the power comes back and
// no warning names the supply.
TEST(link_monitor_does_not_lower_power_for_a_peer_that_never_acks) {
    MonitorRig rig;
    size_t broken = rig.b;
    // Every frame from a to b is lost at any power: b never acknowledges.
    rig.net.linkModel = [broken](size_t from, size_t to, PhyRate, float) { return from != broken && to == broken ? 1.0 : 0.0; };
    rig.aTalks = true;  // a keeps sending, so its failures reach the monitor
    rig.net.run(40000);  // long enough for a whole search and its aftermath
    // The search may try, but with no power acknowledging it must not
    // conclude: nothing is kept lowered, and no warning names this board's
    // supply (its frames keep arriving, so the peer's receiver is the suspect,
    // not the supply).
    CHECK_EQ(rig.net.node(rig.a).radio.power, 20.0f);
    CHECK_EQ(rig.count(LinkMonitor::Event::PowerLowered), 0u);
    CHECK_EQ(rig.count(LinkMonitor::Event::OneWay), 0u);
    CHECK(!rig.monitor->fallbackActive());
}

// A peer that never answers: every frame from a to b is lost at any power, so
// the power search tries the whole ladder and gives up (FallbackFailed). The
// peer is dead; from then on nothing but a small periodic re-check should go
// to it. Count the frames a puts on the wire toward b over 10 simulated
// minutes after FallbackFailed: they must fall to about one frame per minute.
// Today they do not: the engine retries every new message from scratch (three
// frames each, the backoff forgotten once the queue empties) and LinkMonitor
// check-pings the peer on every re-Found (nine frames per cycle). The
// brief-away peer (link_monitor_keeps_power_for_a_peer_briefly_away) must
// still get its messages through: a peer that was merely out of range
// recovers, and is not throttled.
TEST(never_answering_peer_throttled_to_a_periodic_recheck) {
    MonitorRig rig;
    size_t dead = rig.b;
    // Every frame from a to b is lost at any power: b never acknowledges, the
    // search tries the whole ladder and gives up (FallbackFailed).
    rig.net.linkModel = [dead](size_t from, size_t to, PhyRate, float) {
        return from != dead && to == dead ? 1.0 : 0.0;
    };
    rig.aTalks = true;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackFailed) > 0; }, 30000));
    const uint32_t kTenMin = 600000;
    const size_t kMaxFrames = 10;  // about one frame per minute: the periodic re-check only
    rig.framesToB = 0;
    rig.net.run(kTenMin);
    std::printf("    frames to the dead peer in 10 min: %zu\n", rig.framesToB);
    CHECK(rig.framesToB <= kMaxFrames);

    // A peer that was merely out of range still gets its messages through.
    MonitorRig away;
    away.aTalks = true;
    away.net.run(1000);
    away.net.node(away.b).online = false;
    CHECK(away.net.runUntil([&] { return away.count(LinkMonitor::Event::FallbackStarted) > 0; }, 5000));
    away.net.node(away.b).online = true;
    CHECK(away.net.runUntil([&] { return !away.monitor->fallbackActive(); }, 10000));
    CHECK_EQ(away.count(LinkMonitor::Event::PowerKept), 1u);
    CHECK_EQ(away.count(LinkMonitor::Event::PowerLowered), 0u);
    CHECK_EQ(away.net.node(away.a).radio.power, 20.0f);
    Outcome out;
    static const uint8_t data[2] = {9, 9};
    away.net.engine(away.a).send(away.net.mac(away.b), 1, data, sizeof(data), SendOptions(), out.handler(),
                                 away.net.now());
    CHECK(away.net.runUntil([&] { return out.done; }, 10000));
    CHECK(out.status == Status::Ok);
}

// The dead peer starts answering again: the throttle's window lets one
// message through, and once it is delivered the throttle is gone — the next
// message goes out at once.
TEST(dead_peer_throttle_lifts_when_it_answers_again) {
    MonitorRig rig;
    size_t dead = rig.b;
    bool healthy = false;
    rig.net.linkModel = [dead, &healthy](size_t from, size_t to, PhyRate, float) {
        if (healthy) return 0.0;
        return from != dead && to == dead ? 1.0 : 0.0;
    };
    rig.aTalks = true;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackFailed) > 0; }, 30000));
    // b answers again. Nothing goes out until the throttle's window (kDeadRetryMs,
    // 5 min): the backlog of aTalks messages times out in the queue meanwhile.
    healthy = true;
    rig.net.run(310000);  // past the window: its probe is delivered, lifting the throttle
    rig.aTalks = false;
    CHECK(rig.net.runUntil([&] { return rig.net.engine(rig.a).pendingMessages() == 0; }, 10000));
    // The probe was delivered: the throttle is lifted, the next message goes at once.
    Outcome out;
    static const uint8_t data[2] = {9, 9};
    rig.net.engine(rig.a).send(rig.net.mac(rig.b), 1, data, sizeof(data), SendOptions(), out.handler(),
                               rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }, 10000));
    CHECK(out.status == Status::Ok);
}

// A dead peer that goes silent long enough to be Found again gets a fresh
// chance: Discovery only Founds a first announcement or one after a Lost, so
// found() of a dead peer means it was silent — the dead mark and the engine's
// throttle lift and the check pings go out at once. A dead peer still being
// heard is not Found again; its check pings are skipped.
TEST(dead_peer_re_found_after_silence_gets_a_fresh_chance) {
    MonitorRig rig;
    size_t dead = rig.b;
    rig.net.linkModel = [dead](size_t from, size_t to, PhyRate, float) {
        return from != dead && to == dead ? 1.0 : 0.0;
    };
    rig.aTalks = true;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackFailed) > 0; }, 30000));
    rig.aTalks = false;  // from here on only the monitor's own pings go from a
    rig.net.run(1000);   // let the last search ping's failure reports land
    rig.framesToB = 0;
    // Still being heard (b announces every 300 ms): found() skips the dead
    // peer — no check pings while it is dead and recent.
    rig.monitor->found(rig.net.mac(rig.b), rig.net.now());
    rig.net.run(5000);
    CHECK_EQ(rig.framesToB, 0u);
    // b goes silent; past Discovery's peer timeout it would be Lost, and Found
    // again on its next announcement: the fresh chance lifts the dead mark and
    // the throttle, and the check pings go out at once.
    rig.bAnnounces = false;
    rig.net.run(8000);
    rig.monitor->found(rig.net.mac(rig.b), rig.net.now());
    CHECK(rig.net.runUntil([&] { return rig.framesToB > 0; }, 2000));
}

// The transport tells the monitor of a frame before the engine, and Discovery
// Founds a peer from inside the engine: heard() always comes just before
// found(). A dead peer back after a long silence is then no longer silent when
// it is Found, and must get its fresh chance all the same.
TEST(dead_peer_back_after_silence_gets_its_messages) {
    MonitorRig rig;
    size_t dead = rig.b;
    bool healthy = false;
    rig.net.linkModel = [dead, &healthy](size_t from, size_t to, PhyRate, float) {
        return !healthy && from != dead && to == dead ? 1.0 : 0.0;
    };
    rig.aTalks = true;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackFailed) > 0; }, 30000));
    rig.aTalks = false;
    rig.net.run(5000);
    rig.bAnnounces = false;
    rig.net.run(8000);  // past Discovery's peer timeout: Lost
    healthy = true;
    rig.monitor->heard(rig.net.mac(rig.b), rig.net.now());  // its first announcement, in the transport's order
    rig.monitor->found(rig.net.mac(rig.b), rig.net.now());
    Outcome out;
    static const uint8_t data[2] = {9, 9};
    rig.net.engine(rig.a).send(rig.net.mac(rig.b), 1, data, sizeof(data), SendOptions(), out.handler(),
                               rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }, 1500));
    CHECK(out.status == Status::Ok);
}

// Acks are control frames, which a throttle doesn't hold: one the dead peer
// acknowledges proves that it hears us, and lifts the throttle with the mark.
TEST(dead_peer_that_takes_our_ack_is_not_throttled) {
    MonitorRig rig;
    size_t dead = rig.b;
    bool healthy = false;
    rig.net.linkModel = [dead, &healthy](size_t from, size_t to, PhyRate, float) {
        return !healthy && from != dead && to == dead ? 1.0 : 0.0;
    };
    Inbox inbox;
    rig.net.engine(rig.a).listen(2, inbox.handler());
    rig.aTalks = true;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackFailed) > 0; }, 30000));
    rig.net.run(5000);
    rig.aTalks = false;
    rig.net.run(5000);
    healthy = true;
    static const uint8_t data[2] = {9, 9};
    Outcome in, out;
    rig.net.engine(rig.b).send(rig.net.mac(rig.a), 2, data, sizeof(data), reliable(), in.handler(), rig.net.now());
    CHECK(rig.net.runUntil([&] { return in.done; }, 1500));
    CHECK(in.status == Status::Ok);  // our ack reached it
    rig.net.engine(rig.a).send(rig.net.mac(rig.b), 1, data, sizeof(data), SendOptions(), out.handler(),
                               rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }, 1500));
    CHECK(out.status == Status::Ok);
}

// A peer away for the whole search (a reboot takes a few seconds) is taken
// for dead, but isn't Lost when it comes back: the first frame heard from it
// lets one of ours through, rather than none for the rest of the window.
TEST(peer_away_during_the_whole_search_is_reached_when_back) {
    MonitorRig rig;
    rig.aTalks = true;
    rig.net.run(1000);
    rig.net.node(rig.b).online = false;
    uint32_t left = rig.net.now();
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackStarted) > 0; }, 5000));
    rig.aTalks = false;
    CHECK(rig.net.runUntil([&] { return rig.count(LinkMonitor::Event::FallbackFailed) > 0; }, 30000));
    CHECK(rig.net.now() - left < 7000);  // not Lost: no Found when it is back
    rig.net.run(200);
    rig.net.node(rig.b).online = true;
    rig.net.run(400);  // it announces itself
    Outcome out;
    static const uint8_t data[2] = {9, 9};
    rig.net.engine(rig.a).send(rig.net.mac(rig.b), 1, data, sizeof(data), SendOptions(), out.handler(),
                               rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }, 1500));
    CHECK(out.status == Status::Ok);
}

// Eight dead peers throttled (as LinkMonitor's FallbackFailed throttles them)
// must not fill the table that ordinary failing destinations back off in:
// the ninth failing destination still slows to its backoff window, and a
// ninth dead peer is still throttled. Before the sticky throttles got a
// table of their own, both were silently dropped once maxTxMessages (8)
// slots were held.
TEST(sticky_throttles_do_not_starve_the_backoff_table) {
    Config cfg;
    cfg.frameRetries = 8;
    cfg.sendTimeoutMs = 10000;
    sim::Network net;
    size_t a = net.addNode(cfg), b = net.addNode(), c = net.addNode();
    for (size_t i = 0; i < 8; ++i) {
        Mac dead{{0x02, 0, 0, 0, 0x40, static_cast<uint8_t>(i + 1)}};
        net.engine(a).throttle(dead, net.now() + 300000);
    }
    // Per-pair loss: only a's frames to b are lost, at any power.
    net.linkModel = [b](size_t, size_t to, PhyRate, float) { return to == b ? 1.0 : 0.0; };
    auto framesTo = [&net](size_t dst) {
        size_t n = 0;
        for (const sim::Frame& f : net.log) n += f.dst == net.mac(dst);
        return n;
    };
    // Keep c continuously backlogged: a backoff only delays a destination
    // while another has frames to send, so without this traffic b would be
    // retried at once once it is alone. The ticker refills as messages drain.
    Inbox inbox;
    net.engine(c).listen(1, inbox.handler());
    auto big = pattern(8000);
    bool keepTraffic = true;
    net.tickers.push_back(sim::Ticker([&](uint32_t now) {
        if (keepTraffic) {
            net.engine(a).send(net.mac(c), 1, big.data(), big.size(), SendOptions(), nullptr, now);
        }
    }));
    net.run(10);  // fill c's queue
    static const uint8_t data[2] = {9, 9};
    Outcome out;
    CHECK(net.engine(a).send(net.mac(b), 1, data, sizeof(data), SendOptions(), out.handler(), net.now()) ==
          Status::Ok);
    net.run(1000);
    // Backing off (50, 100, 200, ... ms after each ~100 ms failure report),
    // not retrying every report: a handful of frames, and not finished.
    CHECK(framesTo(b) >= 3u);
    CHECK(framesTo(b) <= 5u);
    CHECK(!out.done);
    keepTraffic = false;
    CHECK(net.runUntil([&] { return out.done; }, 10000));
    CHECK(out.status == Status::SendFailed);

    // The ninth dead peer: throttled even though it is the only destination
    // and its link is healthy, until unthrottle() lifts it.
    size_t cBefore = framesTo(c);  // the traffic above already went to c
    net.engine(a).throttle(net.mac(c), net.now() + 300000);
    Outcome probed;
    CHECK(net.engine(a).send(net.mac(c), 1, data, sizeof(data), SendOptions(), probed.handler(), net.now()) ==
          Status::Ok);
    net.run(1000);
    CHECK_EQ(framesTo(c), cBefore);
    CHECK(!probed.done);
    net.engine(a).unthrottle(net.mac(c));
    CHECK(net.runUntil([&] { return probed.done; }, 10000));
    CHECK(probed.status == Status::Ok);
}

// The throttle table itself is bounded (kMaxThrottles, the peer-table scale):
// a 21st dead peer evicts the entry whose window expires first, rather than
// going unthrottled itself.
TEST(throttle_table_evicts_earliest_expiring_when_full) {
    sim::Network net;
    size_t a = net.addNode();
    auto mac = [](uint8_t last) {
        Mac m{{0x02, 0, 0, 0, 0x40, last}};
        return m;
    };
    uint32_t t0 = net.now();
    for (size_t i = 0; i < 20; ++i) {
        net.engine(a).throttle(mac(static_cast<uint8_t>(i + 1)), t0 + static_cast<uint32_t>(1000 * (i + 1)));
    }
    // The 21st, with the longest window, evicts mac(1), the earliest expiry.
    net.engine(a).throttle(mac(21), t0 + 300000);
    auto framesTo = [&net](const Mac& dst) {
        size_t n = 0;
        for (const sim::Frame& f : net.log) n += f.dst == dst;
        return n;
    };
    static const uint8_t data[2] = {9, 9};
    Outcome evicted;
    CHECK(net.engine(a).send(mac(1), 1, data, sizeof(data), SendOptions(), evicted.handler(), net.now()) ==
          Status::Ok);
    net.run(10);
    CHECK_EQ(framesTo(mac(1)), 1u);
    Outcome kept;
    CHECK(net.engine(a).send(mac(21), 1, data, sizeof(data), SendOptions(), kept.handler(), net.now()) ==
          Status::Ok);
    net.run(1000);
    CHECK_EQ(framesTo(mac(21)), 0u);
    CHECK(!kept.done);
}

// The health table holds 20 peers; a 21st heard evicts the one heard least
// recently, which stops counting as a one-way link (it is "absent" again).
TEST(link_monitor_health_table_wraps_around) {
    sim::Network net;
    size_t a = net.addNode();
    struct Host : LinkMonitor::Host {
        std::vector<std::pair<LinkMonitor::Event, Mac>> events;
        float txPower() const override { return 20.0f; }
        void setTxPower(float) override {}
        void linkEvent(LinkMonitor::Event e, const Mac& peer, float, float) override {
            events.push_back(std::make_pair(e, peer));
        }
    } host;
    LinkMonitor mon(net.engine(a), host);
    mon.reset(false);  // no fallback: the one-way warning is what we observe
    uint32_t t = net.now();
    Mac m[LinkMonitor::kMaxPeers];
    for (size_t i = 0; i < LinkMonitor::kMaxPeers; ++i) {
        m[i] = Mac{{0x02, 0, 0, 0, 9, static_cast<uint8_t>(i)}};
        mon.heard(m[i], t + static_cast<uint32_t>(i));  // staggered: i=0 is oldest
    }
    Mac newcomer = {{0x02, 0, 0, 0, 9, 20}};
    mon.heard(newcomer, t + LinkMonitor::kMaxPeers);  // full: evicts m[0]
    uint32_t now = t + LinkMonitor::kMaxPeers + 1;
    for (int i = 0; i < LinkMonitor::kOneWayFailures; ++i) {
        mon.sent(m[0], false, now);      // evicted: no longer tracked
        mon.sent(m[5], false, now);      // kept: warns after 8 failures
        mon.sent(newcomer, false, now);  // added by the wrap: warns too
    }
    CHECK_EQ(host.events.size(), 2u);
    for (const auto& e : host.events) {
        CHECK(e.first == LinkMonitor::Event::OneWay);
        CHECK(e.second == m[5] || e.second == newcomer);
    }
}

// A peer discovery finds is pinged until it acknowledges, up to three times:
// with nothing else to send, that is what reveals a one-way link.
TEST(link_monitor_checks_new_peers) {
    MonitorRig healthy;
    healthy.net.run(500);
    healthy.monitor->found(healthy.net.mac(healthy.b), healthy.net.now());
    size_t sent = healthy.net.engine(healthy.a).stats().framesSent;
    healthy.net.run(2000);
    CHECK_EQ(healthy.net.engine(healthy.a).stats().framesSent - sent, 1u);  // one ping, acknowledged
    CHECK(healthy.events.empty());
    Deadline d(healthy.net.now());
    healthy.monitor->nextTick(d);
    CHECK(!d.set());  // done: nothing left to wake for

    MonitorRig weak;
    weak.weakSupply();
    weak.net.run(500);
    weak.monitor->found(weak.net.mac(weak.b), weak.net.now());
    CHECK(weak.net.runUntil([&] { return weak.count(LinkMonitor::Event::PowerLowered) > 0; }, 20000));
    CHECK_EQ(weak.count(LinkMonitor::Event::OneWay), 1u);

    // Without the fallback, neither checks nor searches.
    MonitorRig off;
    off.monitor->reset(false);
    off.weakSupply();
    off.aTalks = true;
    off.monitor->found(off.net.mac(off.b), off.net.now());
    off.net.run(5000);
    CHECK_EQ(off.count(LinkMonitor::Event::OneWay), 1u);  // still reported
    CHECK_EQ(off.count(LinkMonitor::Event::FallbackStarted), 0u);
    CHECK_EQ(off.net.node(off.a).radio.power, 20.0f);
}

TEST(random_frames_do_not_crash) {
    sim::Network net;
    Config cfg;
    cfg.maxMessageSize = 4096;
    size_t b = net.addNode(cfg);
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    net.engine(b).listen(2, inbox.handler());
    std::mt19937 rng(1234);
    for (int i = 0; i < 200000; ++i) {
        size_t len = rng() % 260;
        std::vector<uint8_t> f(len);
        for (auto& x : f) x = static_cast<uint8_t>(rng());
        if (len > 0) f[0] = static_cast<uint8_t>(0x40 | (f[0] & 0x3F));  // mostly valid version
        if (len > 1) f[1] = 0;
        if (len > 2) f[2] = static_cast<uint8_t>(1 + (rng() & 1));
        if (len > 8) {
            f[4] = 0;
            f[8] = 0;
            f[6] = 0;
            f[7] = static_cast<uint8_t>(f[7] % 24);
        }
        Mac src = {{0x02, 1, 1, 1, 1, static_cast<uint8_t>(rng() % 4)}};
        net.inject(b, src, f);
        if (i % 10 == 0) net.step();  // completes any acks the engine sent
    }
    net.run(2000);
    CHECK_EQ(net.engine(b).pendingMessages(), 0u);
}

TEST(larger_mtu_uses_fewer_frames) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    net.node(a).link.mtu = 1470;
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    auto msg = pattern(10000);
    net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), reliable(), nullptr, net.now());
    CHECK(net.runUntil([&] { return inbox.messages.size() == 1; }));
    CHECK(inbox.messages[0] == msg);
    size_t dataFrames = 0;
    for (auto& f : net.log) dataFrames += f.from == a;
    CHECK_EQ(dataFrames, (msg.size() + 4 + 1461 - 1) / 1461);
}

// Other tasks call in while a callback runs: the engine carries on with
// whatever they changed.
TEST(engine_carries_on_after_calls_made_while_callbacks_run) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    TestGate ga, gb;
    net.engine(a).setCallbackGate(&ga);
    net.engine(b).setCallbackGate(&gb);
    Inbox later;
    int first = 0;
    net.engine(b).listen(1, [&](const Message&) {
        first++;
        // Meanwhile: the handler is replaced, and a reply goes out.
        gb.meanwhile = [&] {
            net.engine(b).listen(1, later.handler());
            uint8_t reply[300] = {};
            net.engine(b).send(net.mac(a), 2, reply, sizeof(reply), reliable(), nullptr, net.now());
        };
    });
    Inbox replies;
    net.engine(a).listen(2, replies.handler());
    std::vector<Outcome> outs(3);
    auto msg = pattern(700);
    for (auto& o : outs) {
        net.engine(a).send(net.mac(b), 1, msg.data(), msg.size(), reliable(), o.handler(), net.now());
    }
    // A completion meanwhile: everything else is cancelled (another task ending).
    ga.meanwhile = [&] { net.engine(a).cancelAll(Status::Cancelled); };
    CHECK(net.runUntil([&] { return outs[2].done; }));
    CHECK(outs[0].status == Status::Ok);
    CHECK(outs[1].status == Status::Cancelled);
    CHECK(outs[2].status == Status::Cancelled);
    CHECK_EQ(first, 1);
    net.run(500);
    CHECK_EQ(replies.messages.size(), 1u);
    auto again = pattern(800, 2);
    Outcome out;
    net.engine(a).send(net.mac(b), 1, again.data(), again.size(), reliable(), out.handler(), net.now());
    CHECK(net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Ok);
    CHECK_EQ(later.messages.size(), 1u);
}

TEST(engine_reports_receive_timestamps) {
    sim::Network net;
    size_t a = net.addNode(), b = net.addNode();
    net.node(b).clockOffsetUs = 42000000;
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    net.run(10);
    net.engine(a).send(net.mac(b), 1, nullptr, 0, SendOptions(), nullptr, net.now());
    net.run(5);
    CHECK_EQ(inbox.meta.size(), 1u);
    CHECK(inbox.meta[0].timestampUs >= 42000000u + 10000u);
    CHECK(!inbox.meta[0].authenticated);
}

TEST(engine_reports_its_next_work) {
    sim::Network net;
    net.sparse = true;
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    auto due = [&] {
        Deadline d(net.now());
        net.engine(a).nextTick(d);
        return d;
    };
    CHECK(!due().set());

    // Queued and sent at once: nothing for tick() while the frame is in flight but its timeout.
    SendOptions reliable;
    reliable.reliable = true;
    uint8_t payload[600] = {};
    Status result = Status::InvalidState;
    CHECK(net.engine(a).send(net.mac(b), 1, payload, sizeof(payload), reliable, [&](Status s) { result = s; },
                             net.now()) == Status::Ok);
    CHECK_EQ(due().delay(), net.engine(a).config().frameSentTimeoutMs);
    CHECK(net.runUntil([&] { return result != Status::InvalidState; }, 2000));
    CHECK(result == Status::Ok);
    CHECK_EQ(inbox.messages.size(), 1u);
    CHECK(!due().set());

    // An absent peer: retries back off, then the message fails; idle again afterwards.
    net.node(b).online = false;
    result = Status::InvalidState;
    net.engine(a).send(net.mac(b), 1, payload, sizeof(payload), reliable, [&](Status s) { result = s; }, net.now());
    size_t before = net.ticksRun;
    CHECK(net.runUntil([&] { return result != Status::InvalidState; }, 10000));
    CHECK(result == Status::SendFailed || result == Status::Timeout);
    net.run(2000);
    CHECK(!due().set());
    CHECK(net.ticksRun - before < net.now() / 4);  // both engines, every ms: 2 per ms
}

// The names are what operators read in logs: every value has one, no two
// share it, and even a byte outside the set still gets a name.
TEST(status_names_are_non_empty_and_unique) {
    const Status values[] = {Status::Ok,         Status::InvalidArgument, Status::InvalidState, Status::TooLarge,
                             Status::QueueFull,  Status::NoMemory,        Status::LinkError,    Status::SendFailed,
                             Status::Timeout,    Status::Rejected,        Status::Superseded,   Status::Cancelled,
                             Status::AuthFailed};
    for (const Status s : values) CHECK(std::strlen(toString(s)) > 0);
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        for (size_t j = i + 1; j < sizeof(values) / sizeof(values[0]); ++j)
            CHECK(std::strcmp(toString(values[i]), toString(values[j])) != 0);
    CHECK(std::strcmp(toString(static_cast<Status>(255)), "Unknown") == 0);
}

TEST(link_monitor_event_names_are_non_empty_and_unique) {
    const LinkMonitor::Event values[] = {LinkMonitor::Event::OneWay,        LinkMonitor::Event::FallbackStarted,
                                         LinkMonitor::Event::PowerKept,     LinkMonitor::Event::PowerLowered,
                                         LinkMonitor::Event::FallbackFailed};
    for (const auto e : values) CHECK(std::strlen(toString(e)) > 0);
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        for (size_t j = i + 1; j < sizeof(values) / sizeof(values[0]); ++j)
            CHECK(std::strcmp(toString(values[i]), toString(values[j])) != 0);
    CHECK(std::strcmp(toString(static_cast<LinkMonitor::Event>(255)), "?") == 0);
}

// A recovered peer must not stay throttled after one lost frame. The
// throttle window lets the first message through and its delivery lifts the
// throttle (Engine::frameSent); if the entry survived, the next lost frame
// would re-arm the 5-minute dead-peer window instead of an ordinary short
// backoff, and the second message would not finish within 2 s.
TEST(probe_recovered_peer_isnt_throttled_by_one_lost_frame) {
    sim::Network net{7};
    size_t a = net.addNode(), b = net.addNode();
    Inbox inbox;
    net.engine(b).listen(1, inbox.handler());
    net.engine(a).throttle(net.mac(b), net.now() + 1000);
    net.run(1100);
    static const uint8_t data[2] = {9, 9};
    Outcome first, second;
    net.engine(a).send(net.mac(b), 1, data, 2, reliable(), first.handler(), net.now());
    CHECK(net.runUntil([&] { return first.done; }, 5000));
    CHECK(first.status == Status::Ok);  // delivered: not dead any more
    int drops = 0;  // one frame lost on the air: no MAC acknowledgement
    net.linkModel = [&, a](size_t from, size_t, PhyRate, float) { return from == a && drops++ == 0 ? 1.0 : 0.0; };
    net.engine(a).send(net.mac(b), 1, data, 2, reliable(), second.handler(), net.now());
    CHECK(net.runUntil([&] { return second.done; }, 2000));
    CHECK(second.status == Status::Ok);
}

// Stub: an idle throttle must not wake the engine. Scenario: throttle a peer
// with nothing queued for it, past the window; Engine::nextTick must name no
// deadline for it (the next send wakes the engine instead).
TEST(probe_idle_throttle_names_no_deadline) {
    sim::Network net{7};
    size_t a = net.addNode(), b = net.addNode();
    net.engine(a).throttle(net.mac(b), net.now() + 1000);
    net.run(2000);
    Deadline d(net.now());
    net.engine(a).nextTick(d);
    CHECK(d.delay(60000) > 0);  // unset: no deadline, not merely a far one
}
