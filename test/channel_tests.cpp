// Host-side tests for the NowTP protocol engine: channel following.

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "heap_limit.h"

#include "nowtp/channel.h"
#include "nowtp/channel_defer.h"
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

// ---------------------------------------------------------------------------
// Channel following
TEST(channel_peers_follow_announced_move) {
    FollowRig rig;
    size_t a = rig.add(1, false), b = rig.add(1, false), c = rig.add(1, false);
    rig.start();
    rig.net.run(1000);
    CHECK_EQ(rig.disc[b]->peers().size(), 2u);

    CHECK(rig.disc[a]->announceMove(6, rig.net.now()));
    rig.net.run(20);  // the notices go out on the old channel
    CHECK(rig.net.node(a).radio.setChannel(6) == Status::Ok);
    rig.fol[a]->onChannelChanged(6, rig.net.now());
    rig.net.run(500);
    CHECK_EQ(rig.chan(b), 6);
    CHECK_EQ(rig.chan(c), 6);
    CHECK_EQ(rig.disc[a]->peers().size(), 2u);
    CHECK(rig.disc[b]->find(rig.net.mac(a)) != nullptr);
    CHECK_EQ(rig.disc[b]->find(rig.net.mac(a))->channel, 6);
}

TEST(channel_followers_find_roaming_anchor) {
    FollowRig rig;
    size_t master = rig.add(1, true), b = rig.add(1, false), c = rig.add(1, false);
    rig.start();
    rig.net.run(1000);
    const PeerInfo* anchor = rig.disc[b]->find(rig.net.mac(master));
    CHECK(anchor && anchor->anchor);

    // The master's station roams to an access point on channel 9, without notice.
    rig.net.node(master).radio.chan = 9;
    rig.fol[master]->onChannelChanged(9, rig.net.now());
    bool followed = rig.net.runUntil([&] { return rig.chan(b) == 9 && rig.chan(c) == 9; }, 20000);
    CHECK(followed);
    rig.net.run(1000);
    CHECK(rig.disc[b]->find(rig.net.mac(master)) != nullptr);
    CHECK(rig.disc[master]->find(rig.net.mac(c)) != nullptr);
    CHECK(rig.moves[b] >= 1);
}

TEST(channel_find_anchor_at_boot) {
    FollowRig rig;
    ChannelConfig find;
    find.findAnchor = true;
    size_t master = rig.add(11, true), node = rig.add(1, false, find);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.chan(node) == 11; }, 15000));
    rig.net.run(500);
    CHECK(rig.disc[node]->find(rig.net.mac(master)) != nullptr);
}

TEST(channel_moves_to_the_channel_an_anchor_states) {
    FollowRig rig;
    size_t master = rig.add(6, true), node = rig.add(5, false);
    rig.start();
    // Adjacent-channel leakage: the simulation only connects equal channels,
    // so deliver one of the master's announcements by hand.
    rig.net.run(600);
    std::vector<uint8_t> hello;
    for (size_t i = rig.net.log.size(); i-- > 0;) {
        if (rig.net.log[i].from == master) {
            hello = rig.net.log[i].data;
            break;
        }
    }
    CHECK(!hello.empty());
    rig.net.inject(node, rig.net.mac(master), hello);
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 6);
}

// A peer states a channel the radio refuses (not allowed in this country):
// the move fails, and the follower stays where it is without getting stuck.
TEST(channel_move_refused_by_the_radio_keeps_the_follower_working) {
    FollowRig rig;
    size_t node = rig.add(5, false);
    size_t anchor = rig.add(13, true);
    size_t six = rig.add(6, true);
    rig.net.node(node).radio.disallowedChannels.push_back(13);  // not allowed in this country
    rig.start();
    rig.net.run(1000);
    // The anchor's announcement leaks in from another channel (the simulation
    // only connects equal channels), stating the one it is on.
    rig.leak(anchor, node);
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 5);  // the radio refused: still here
    CHECK(!rig.fol[node]->searching());
    // The follower is not wedged: an anchor on an allowed channel is followed.
    rig.leak(six, node);
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 6);
}

// A move refused while the station scans or connects (the driver answers
// "STA is scanning or connecting ... cannot set channel", which the transport
// maps to LinkError) must not be dropped: the follower defers it and retries
// once the join ends. Mirrors the 2026-12-07 gledopto-c boot, where the
// configured channel 1 against the AP on 7 hit that refusal on 23/23 restarts.
//
// Scenario: a node on 5, an anchor on 7 (the access point's channel). The
// node's radio refuses setChannel with LinkError while the station joins
// (SimRadio::joining, transient — unlike disallowedChannels, which is
// permanent). The anchor's announcement leaks in mid-join, so the follower's
// move to 7 is refused. The join ends and the radio allows sets again.
// Expected: the deferred move lands — the node is on 7 and has the anchor in
// its table — without a new announcement from the anchor (cross-channel
// frames never reach the node, so only a retry can move it).
TEST(channel_move_deferred_while_the_station_joins) {
    FollowRig rig;
    size_t node = rig.add(5, false);
    size_t anchor = rig.add(7, true);
    rig.start();
    rig.net.run(600);  // the anchor announces; cross-channel frames never reach the node
    CHECK_EQ(rig.chan(node), 5);
    CHECK_EQ(rig.chan(anchor), 7);
    // The station joins: the driver refuses esp_wifi_set_channel while it
    // scans or connects, and the transport maps that refusal to LinkError.
    rig.net.node(node).radio.joining = true;
    // The anchor's announcement leaks in mid-join (the simulation connects
    // equal channels only): the follower's move to 7 is refused.
    rig.leak(anchor, node);
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 5);  // refused: still here
    // The join goes on for a while: retries are still refused and back off.
    rig.net.run(300);
    // The join ends. The deferred move must land without another announcement
    // from the anchor: nothing else can reach the node across channels, so a
    // retry on its deadline is the only thing that can move it.
    rig.net.node(node).radio.joining = false;
    CHECK(rig.net.runUntil([&] { return rig.chan(node) == 7; }, 3000));
    rig.net.run(1000);  // the node announces itself on 7; the anchor answers
    CHECK(rig.disc[node]->find(rig.net.mac(anchor)) != nullptr);
}

// A channel set refused during a scan blocks later ones: the transport sets
// joining_ when the driver answers ESP_FAIL and then refuses every setChannel
// (and the deferred set in pollChannel) until a station event clears it, so a
// refusal during an application's plain scan lasts until the station connects
// or disconnects, even though the scan is long over.
// Scenario: the driver refuses a set once, at a known time, with no station
// event afterwards. Expected: the refusal still blocks at 29 s and the driver
// is asked again at 30 s (kChannelDeferQuietMs), also across the wrapping
// uint32_t ms clock — the expiry check is a wrap-safe signed difference.
TEST(channel_refusal_expires_after_30s) {
    const uint32_t refusedAt = 100000;
    // No refusal on record: never blocks, however recent refusedAt looks.
    CHECK(!channelRefusalActive(false, refusedAt, refusedAt));
    CHECK(!channelRefusalActive(false, refusedAt + 1000, refusedAt));
    // Refused: blocks from the refusal itself, still blocks at 29 s and one
    // millisecond before the window ends.
    CHECK(channelRefusalActive(true, refusedAt, refusedAt));
    CHECK(channelRefusalActive(true, refusedAt + 29000, refusedAt));
    CHECK(channelRefusalActive(true, refusedAt + kChannelDeferQuietMs - 1, refusedAt));
    // At exactly kChannelDeferQuietMs the refusal has expired: the driver is
    // asked again, with no station event needed.
    CHECK(!channelRefusalActive(true, refusedAt + kChannelDeferQuietMs, refusedAt));
    CHECK(!channelRefusalActive(true, refusedAt + kChannelDeferQuietMs + 1, refusedAt));
}

// A refusal recorded just before the wrapping uint32_t ms clock passes
// through zero must still expire kChannelDeferQuietMs later, not stay active
// forever (an unsigned now - refusedAt would go negative) or expire at once.
// Scenario: the driver refuses a set 16 ms before the wrap. Expected: still
// blocking just after the wrap and at 29 s across it, and asked again at
// exactly 30 s across it.
TEST(channel_refusal_expires_across_clock_wrap) {
    // 16 ms before the uint32_t ms clock wraps through zero; the additions
    // below wrap the same way the clock does.
    const uint32_t refusedAt = UINT32_MAX - 15u;
    // Still blocking at the refusal, just after the wrap, at 29 s across it,
    // and one millisecond before the window ends.
    CHECK(channelRefusalActive(true, refusedAt, refusedAt));
    CHECK(channelRefusalActive(true, refusedAt + 16, refusedAt));  // now == 0
    CHECK(channelRefusalActive(true, refusedAt + 29000, refusedAt));
    CHECK(channelRefusalActive(true, refusedAt + kChannelDeferQuietMs - 1, refusedAt));
    // Expired at exactly kChannelDeferQuietMs across the wrap, and after it.
    CHECK(!channelRefusalActive(true, refusedAt + kChannelDeferQuietMs, refusedAt));
    CHECK(!channelRefusalActive(true, refusedAt + kChannelDeferQuietMs + 1, refusedAt));
    // A refusal on the last tick before the wrap expires 30 s after the wrap.
    CHECK(channelRefusalActive(true, 29998, UINT32_MAX));
    CHECK(!channelRefusalActive(true, 29999, UINT32_MAX));
}

// unpin() while a deferred channel set is pending (Leo's decision,
// 2026-12-19): unpin cancels the pending deferred move, so the node stays
// put. pin() to the radio's current channel skips setChannel and leaves
// the deferred move from an earlier refusal in place; unpin() before the
// next tick must clear it, or the deferred move lands after the join
// even though the app unpinned.
//
// Scenario: a node on 5, an anchor on 7. The radio refuses setChannel
// with LinkError while the station joins, and the anchor's announcement
// leaks in mid-join, deferring the move to 7. The app pins the node to
// its current channel (5) and unpins before the next tick. The join then
// ends. Expected: the node stays on 5 — the deferred move was cancelled
// by unpin().
TEST(channel_unpin_cancels_pending_deferred_move) {
    FollowRig rig;
    size_t node = rig.add(5, false);
    size_t anchor = rig.add(7, true);
    rig.start();
    rig.net.run(600);  // the anchor announces; cross-channel frames never reach the node
    CHECK_EQ(rig.chan(node), 5);
    CHECK_EQ(rig.chan(anchor), 7);
    // The station joins: the driver refuses esp_wifi_set_channel while it
    // scans or connects, and the transport maps that refusal to LinkError.
    rig.net.node(node).radio.joining = true;
    // The anchor's announcement leaks in mid-join (the simulation connects
    // equal channels only): the follower's move to 7 is refused and deferred.
    rig.leak(anchor, node);
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 5);  // refused: still here
    // The app pins the node to its current channel, then unpins before the
    // next tick: pin() to the current channel skips setChannel, so the
    // deferred move to 7 is still pending, and unpin() must cancel it.
    CHECK(rig.fol[node]->pin(5, rig.net.now()) == Status::Ok);
    CHECK_EQ(rig.fol[node]->pinned(), 5);
    rig.fol[node]->unpin(rig.net.now());
    CHECK_EQ(rig.fol[node]->pinned(), 0);
    // The join ends. The deferred move was cancelled, so nothing moves the
    // node: it stays on 5, well past the deferred retry deadline.
    rig.net.node(node).radio.joining = false;
    rig.net.run(3000);
    CHECK_EQ(rig.chan(node), 5);
}

// A pin refused while the station scans or connects (the driver refuses
// esp_wifi_set_channel, which the transport maps to LinkError) must not be
// dropped: the pin is taken and its channel set deferred like a move, landing
// once the join ends. Mirrors the 2026-12-07 gledopto-c boot, where the
// configured channel 1 against the AP on 7 hit that refusal on 23/23 restarts.
//
// Scenario: a node on 5. The radio refuses setChannel with LinkError while
// the station joins (SimRadio::joining, transient — unlike disallowedChannels,
// which is permanent). The app pins the node to 9 mid-join. The join goes on
// for a while (retries still refused), then ends. Expected: pin() returns Ok
// with the pin remembered but the radio still on 5, and the deferred channel
// set lands without the app asking again — the node is on 9 and stays pinned
// there.
TEST(channel_pin_deferred_while_the_station_joins) {
    FollowRig rig;
    size_t node = rig.add(5, false);
    rig.start();
    rig.net.run(600);
    CHECK_EQ(rig.chan(node), 5);
    // The station joins: the driver refuses esp_wifi_set_channel while it
    // scans or connects, and the transport maps that refusal to LinkError.
    rig.net.node(node).radio.joining = true;
    // The app pins the node to 9 mid-join: the pin is accepted.
    CHECK(rig.fol[node]->pin(9, rig.net.now()) == Status::Ok);
    CHECK_EQ(rig.fol[node]->pinned(), 9);  // the pin is remembered...
    CHECK_EQ(rig.chan(node), 5);           // ...but the radio refused: not there yet
    // The join goes on: retries are still refused and back off.
    rig.net.run(300);
    CHECK_EQ(rig.chan(node), 5);
    // The join ends. The deferred pin lands without the app asking again:
    // the node is on 9 and stays pinned there.
    rig.net.node(node).radio.joining = false;
    CHECK(rig.net.runUntil([&] { return rig.chan(node) == 9; }, 3000));
    rig.net.run(1000);
    CHECK_EQ(rig.chan(node), 9);
    CHECK_EQ(rig.fol[node]->pinned(), 9);
}

// A search started while the station scans or connects (the driver refuses
// esp_wifi_set_channel, which the transport maps to LinkError) must pause, not
// give up: the refusal is transient and the join ends within seconds. Skipping
// every refused channel ended the search at its origin having heard nothing —
// the 20-restart loop on gledopto-c (task 2026-12-15-1711-nowtp-channel-join)
// stepped channels 1→13 at ~10 ms intervals right after a failed join attempt.
//
// Scenario: a node on 5, an anchor on 7. The radio refuses every setChannel
// while the station joins; the search starts mid-join and the join ends
// mid-search. Expected: the search waits on the refused channel and resumes
// when the radio allows sets again, ending on the anchor's channel.
TEST(channel_search_pauses_while_the_station_joins) {
    FollowRig rig;
    ChannelConfig cc;
    cc.dwellMs = 100;
    size_t anchor = rig.add(7, true);
    size_t node = rig.add(5, false, cc);
    rig.start();
    rig.net.run(600);
    // The station joins: every setChannel is refused (LinkError, as the
    // driver refuses while it scans or connects).
    rig.net.node(node).radio.joining = true;
    uint32_t t0 = rig.net.now();
    CHECK(rig.fol[node]->search(t0) == Status::Ok);
    CHECK(rig.fol[node]->searching());
    // The join goes on: the search waits (retries the same channel with a
    // widening gap) instead of skipping every channel and ending at its
    // origin having heard nothing.
    rig.net.run(300);
    CHECK(rig.fol[node]->searching());
    CHECK_EQ(rig.chan(node), 5);
    // The join ends: the search resumes and finds the anchor on 7.
    rig.net.node(node).radio.joining = false;
    CHECK(rig.net.runUntil([&] { return rig.chan(node) == 7 && !rig.fol[node]->searching(); }, 10000));
    rig.net.run(1000);
    CHECK(rig.disc[node]->find(rig.net.mac(anchor)) != nullptr);
}

TEST(channel_no_search_without_anchors) {
    FollowRig rig;
    size_t a = rig.add(3, false), b = rig.add(3, false);
    rig.start();
    rig.net.run(1000);
    rig.net.node(b).online = false;
    rig.net.run(30000);
    CHECK_EQ(rig.chan(a), 3);
    CHECK_EQ(rig.moves[a], 0);
    CHECK(!rig.fol[a]->searching());
}

TEST(channel_search_returns_home_when_nothing_found) {
    FollowRig rig;
    ChannelConfig cc;
    cc.retryMs = 60000;
    size_t master = rig.add(4, true), node = rig.add(4, false, cc);
    rig.start();
    rig.net.run(1000);
    rig.net.node(master).online = false;
    CHECK(rig.net.runUntil([&] { return rig.fol[node]->searching(); }, 10000));
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 4);
    rig.net.node(master).online = true;  // back where it was
    rig.net.run(1500);
    CHECK(rig.disc[node]->find(rig.net.mac(master)) != nullptr);
}

TEST(channel_anchors_ignore_moves_and_followers_ignore_non_anchors) {
    FollowRig rig;
    size_t master = rig.add(1, true), b = rig.add(1, false), c = rig.add(1, false);
    rig.start();
    rig.net.run(1000);
    rig.disc[c]->announceMove(8, rig.net.now());  // c is no anchor
    rig.net.run(50);
    CHECK_EQ(rig.chan(master), 1);
    CHECK_EQ(rig.chan(b), 1);  // b follows the master, not c
}

TEST(channel_follower_pauses_while_suspended) {
    FollowRig rig;
    size_t master = rig.add(1, true), b = rig.add(1, false);
    rig.start();
    rig.net.run(1000);
    rig.fol[b]->setSuspended(true, rig.net.now());
    rig.net.node(master).online = false;
    rig.net.run(8000);
    CHECK(!rig.fol[b]->searching());
    CHECK_EQ(rig.chan(b), 1);
    (void)master;
}

TEST(channel_busiest_sweeps_at_boot_and_settles_where_most_nodes_are) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    // A stray anchor on channel 1, where the node starts, and three nodes
    // without anchors on channel 6.
    size_t stray = rig.add(1, true);
    size_t a = rig.add(6, false), b = rig.add(6, false), c = rig.add(6, false);
    size_t node = rig.add(1, false, cc);
    rig.start();
    CHECK(rig.net.runUntil([&] { return rig.fol[node]->sweeping(); }, 100));
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 6);
    CHECK_EQ(rig.moves[node], 1);
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK_EQ(s.sequence, 1u);
    CHECK(s.complete && !s.running);
    CHECK_EQ(s.channel, 6);
    CHECK_EQ(s.count(6), 3u);
    CHECK_EQ(s.count(6, true), 0u);
    CHECK_EQ(s.count(1), 1u);
    CHECK_EQ(s.count(1, true), 1u);
    CHECK_EQ(s.nodes.size(), 4u);
    bool named = false;
    for (const SweptNode& n : s.nodes) {
        if (n.mac == rig.net.mac(stray)) named = std::string(n.name) == "n" + std::to_string(stray) && n.anchor;
    }
    CHECK(named);
    // No anchor here, but nodes: it stays, and doesn't sweep again.
    rig.net.run(40000);
    CHECK_EQ(rig.chan(node), 6);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 1u);
    CHECK(rig.disc[a]->find(rig.net.mac(node)) != nullptr);
    // Once they all go, it looks again.
    rig.net.node(a).online = rig.net.node(b).online = rig.net.node(c).online = false;
    CHECK(rig.net.runUntil([&] { return rig.fol[node]->lastSweep().sequence == 2; }, 20000));
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 1);  // where the stray is
}

TEST(channel_busiest_prefers_anchors_then_the_current_channel) {
    FollowRig rig;
    ChannelConfig cc;
    cc.pick = ChannelPick::Busiest;
    rig.add(3, true);
    size_t free8 = rig.add(8, false);
    rig.add(8, true);
    rig.add(10, false);
    rig.add(10, false);
    size_t node = rig.add(10, false, cc);
    rig.start();
    rig.net.run(1000);
    // 10 and 8 tie on nodes (2 each, not counting us); 8 has an anchor.
    CHECK(rig.fol[node]->search(rig.net.now()) == Status::Ok);
    CHECK(rig.fol[node]->sweeping());
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 8);
    CHECK_EQ(rig.fol[node]->lastSweep().count(8), 2u);
    // Now 8 and 10 tie on nodes, and 8 and 3 on anchors: stay.
    rig.net.node(free8).online = false;
    rig.net.run(3000);
    size_t late = rig.add(3, false);
    rig.disc[late]->start(rig.net.now());
    rig.fol[late]->start(rig.net.now());
    rig.net.run(1000);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.fol[node]->lastSweep().count(3), 2u);
    CHECK_EQ(rig.fol[node]->lastSweep().count(8), 1u);
    CHECK_EQ(rig.chan(node), 3);
}

TEST(channel_preferred_channel_is_kept_when_nodes_answer) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    cc.preferred = 6;
    rig.add(1, true);
    rig.add(6, false);
    size_t node = rig.add(1, false, cc);
    rig.start();
    CHECK_EQ(rig.chan(node), 6);
    rig.net.run(30000);
    CHECK_EQ(rig.chan(node), 6);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 0u);
}

TEST(channel_preferred_channel_searched_first) {
    FollowRig rig;
    ChannelConfig cc;
    cc.preferred = 9;
    size_t low = rig.add(2, true), master = rig.add(9, true);
    size_t node = rig.add(9, false, cc);
    rig.start();
    rig.net.run(1000);
    // The master moves to 4, the node follows, then the master goes back
    // silently: the search tries channel 9 first, before the anchor on 2.
    CHECK(rig.disc[master]->announceMove(4, rig.net.now()));
    rig.net.run(20);
    rig.net.node(master).radio.chan = 4;
    rig.fol[master]->onChannelChanged(4, rig.net.now());
    CHECK(rig.net.runUntil([&] { return rig.chan(node) == 4; }, 1000));
    rig.net.run(1000);
    rig.net.node(master).radio.chan = 9;
    rig.fol[master]->onChannelChanged(9, rig.net.now());
    CHECK(rig.net.runUntil([&] { return rig.fol[node]->searching(); }, 10000));
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 9);
    (void)low;
}

TEST(channel_pinned_node_neither_follows_nor_searches) {
    FollowRig rig;
    size_t master = rig.add(1, true), node = rig.add(1, false);
    rig.add(9, false);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->pin(4, rig.net.now()) == Status::Ok);
    CHECK_EQ(rig.chan(node), 4);
    CHECK_EQ(rig.fol[node]->pinned(), 4);
    rig.net.run(20000);  // no anchor here: it would search
    CHECK(!rig.fol[node]->searching());
    CHECK_EQ(rig.chan(node), 4);
    // A sweep comes back to the pinned channel.
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 4);
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK(s.complete);
    CHECK_EQ(s.channel, 4);
    CHECK_EQ(s.count(1, true), 1u);
    CHECK_EQ(s.count(9), 1u);
    CHECK_EQ(rig.moves[node], 0);
    // Pinned on the master's channel, it ignores its moves.
    CHECK(rig.fol[node]->pin(1, rig.net.now()) == Status::Ok);
    rig.net.run(1000);
    CHECK(rig.disc[master]->announceMove(6, rig.net.now()));
    rig.net.run(20);
    rig.net.node(master).radio.chan = 6;
    rig.fol[master]->onChannelChanged(6, rig.net.now());
    rig.net.run(1000);
    CHECK_EQ(rig.chan(node), 1);
    // Following again, it searches and finds the master.
    rig.fol[node]->unpin(rig.net.now());
    CHECK_EQ(rig.fol[node]->pinned(), 0);
    CHECK(rig.net.runUntil([&] { return rig.chan(node) == 6 && !rig.fol[node]->searching(); }, 20000));
}

TEST(channel_sweep_fails_where_an_access_point_fixes_the_channel) {
    FollowRig rig;
    size_t node = rig.add(1, true);
    rig.start();
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::InvalidState);
    CHECK(rig.fol[node]->pin(3, rig.net.now()) == Status::InvalidState);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 0u);
}

// The sweep twin of channel_search_pauses_while_the_station_joins: a Busiest
// sweep paused mid-join completes and hears the anchors. The LinkError
// deferral in step() (channel.cpp:378-388, retried by tick() :529-534) also
// covers a full sweep (full_): a step refused mid-sweep pauses it, and
// record() (tick, :536) and endSweep() (:481) run when the join ends. Before
// the deferral a sweep started mid-join skipped every refused channel and
// endSweep() settled on the origin with an empty report (lastSweep().nodes
// empty, complete true).
//
// Scenario: a Busiest+findAnchor node on 8 (preferred 8, so no boot sweep),
// anchors on 4 and 9, one node each. sweep() starts while the station joins
// (radio.joining = true): the sweep waits on the refused channel instead of
// skipping. ~300 ms later it is still sweeping with an empty report. The join
// ends: the sweep runs, records the anchor on each of 4 and 9, and settles on
// the busiest channel.
TEST(channel_sweep_pauses_while_the_station_joins) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    cc.preferred = 8;  // equal to the origin: no boot sweep (sweepDue_), this one is explicit
    cc.dwellMs = 100;
    rig.add(4, true);  // anchors, one node each on 4 and 9
    rig.add(9, true);
    size_t node = rig.add(8, false, cc);
    rig.start();
    rig.net.run(1000);
    // The station joins: every setChannel is refused (LinkError, as the
    // driver refuses while it scans or connects).
    rig.net.node(node).radio.joining = true;
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.fol[node]->sweeping());
    // The join goes on: the sweep waits on the refused channel (retries with
    // a widening gap) instead of skipping every channel and ending at the
    // origin having heard nothing.
    rig.net.run(300);
    CHECK(rig.fol[node]->sweeping());
    CHECK(rig.fol[node]->lastSweep().nodes.empty());
    // The join ends: the sweep runs, records the anchor on each of 4 and 9,
    // and settles on the busiest channel. The 1-1 tie goes to the lower
    // channel (busiest(): most nodes, most anchors, origin, preferred, lowest).
    rig.net.node(node).radio.joining = false;
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->sweeping(); }, 15000));
    const ChannelSweep& report = rig.fol[node]->lastSweep();
    CHECK(report.complete);
    CHECK_EQ(report.count(4), 1u);
    CHECK_EQ(report.count(9), 1u);
    CHECK_EQ(rig.chan(node), 4);
}

// The sweep twin of channel_search_ends_when_an_access_point_takes_over_mid_search:
// an access point takes over the channel in the middle of a full sweep. The
// next step is refused (InvalidState), step() aborts the sweep instead of
// ending it normally, and the radio stays where the access point took over.
//
// Scenario: a Busiest+findAnchor node on 8 (preferred 8, so no boot sweep),
// anchors on 4 and 9, one node each. The sweep starts and dwells on a few
// channels; then radio.channelLocked becomes true, the next setChannel is
// refused, and the sweep aborts: lastSweep().complete is false, the report
// is not running, and the radio does not move back.
TEST(channel_sweep_aborts_when_an_access_point_takes_over_mid_sweep) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    cc.preferred = 8;  // equal to the origin: no boot sweep (sweepDue_), this one is explicit
    cc.dwellMs = 100;
    rig.add(4, true);  // anchors, one node each on 4 and 9
    rig.add(9, true);
    size_t node = rig.add(8, false, cc);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.fol[node]->sweeping());
    // Let the sweep dwell on a few channels, then the access point takes
    // over: the next setChannel is refused (InvalidState) and step() aborts
    // the sweep instead of ending it normally.
    rig.net.run(350);
    CHECK(rig.fol[node]->sweeping());
    uint8_t takeover = rig.chan(node);
    CHECK(takeover != 8);  // it has left the origin channel
    rig.net.node(node).radio.channelLocked = true;
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->sweeping(); }, 10000));
    const ChannelSweep& report = rig.fol[node]->lastSweep();
    CHECK(!report.complete);
    CHECK(!report.running);
    CHECK_EQ(rig.chan(node), takeover);  // abortSweep() does not move it back
}

// An access point takes over the channel in the middle of a search: the next
// step is refused, and the search ends quietly where it was.
TEST(channel_search_ends_when_an_access_point_takes_over_mid_search) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;  // it would look again if it could move
    size_t node = rig.add(5, false, cc);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->search(rig.net.now()) == Status::Ok);
    CHECK(rig.fol[node]->searching());
    CHECK_EQ(rig.chan(node), 1);  // the first step of the plan
    // The access point takes over the channel mid-search.
    rig.net.node(node).radio.channelLocked = true;
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 1);  // still where it was when the access point took over
    // Locked, it cannot search again: it stays.
    rig.net.run(3000);
    CHECK(!rig.fol[node]->searching());
    CHECK_EQ(rig.chan(node), 1);
}

// A channel not allowed in this country is refused by the radio mid-search:
// the search skips it and goes on, instead of ending.
TEST(channel_search_skips_a_channel_not_allowed_in_this_country) {
    FollowRig rig;
    ChannelConfig cc;
    cc.dwellMs = 100;
    size_t node = rig.add(5, false, cc);
    rig.add(3, true);
    rig.net.node(node).radio.disallowedChannels.push_back(2);  // not allowed in this country
    rig.start();
    rig.net.run(1000);
    uint32_t t0 = rig.net.now();
    CHECK(rig.fol[node]->search(t0) == Status::Ok);
    CHECK(rig.net.runUntil(
        [&] { return rig.chan(node) == 3 && !rig.fol[node]->searching(); }, 10000));
    // Channel 2 was skipped, not dwelt on: one dwell before it found the anchor.
    CHECK(rig.net.now() - t0 < 160);
    rig.net.run(1000);
    CHECK_EQ(rig.chan(node), 3);  // settled with the anchor
}

// Anchors of other installations on neighbouring channels, heard faintly,
// must not toss a node around (seen on a remote in a house with anchors on
// 8, 9, 10 and 11): only a sweep decides where a Busiest node goes.
TEST(channel_busiest_ignores_nodes_heard_from_other_channels) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    cc.preferred = 8;
    size_t home = rig.add(8, true);
    size_t nine = rig.add(9, true), ten = rig.add(10, true), drifter = rig.add(9, false);
    size_t node = rig.add(8, false, cc);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.disc[node]->find(rig.net.mac(home)) != nullptr);
    for (int round = 0; round < 10; ++round) {
        rig.leak(nine, node);
        rig.leak(ten, node);
        rig.leak(drifter, node);
        rig.net.run(1000);
    }
    const PeerInfo* faint = rig.disc[node]->find(rig.net.mac(ten));
    CHECK(faint != nullptr && faint->channel == 10 && faint->anchor);
    // Their moves aren't ours to follow either: they weren't on our channel.
    rig.leak(nine, node);
    rig.leak(drifter, node);
    CHECK(rig.disc[nine]->announceMove(8, rig.net.now()));
    CHECK(rig.disc[drifter]->announceMove(3, rig.net.now()));
    rig.net.run(20);
    rig.leak(nine, node);
    rig.leak(drifter, node);
    rig.net.run(5000);
    CHECK_EQ(rig.chan(node), 8);
    CHECK_EQ(rig.moves[node], 0);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 0u);  // settled with the anchor here
}

// A First node that knows no anchor follows any peer's move, but only from
// its own channel: Discovery tells the move handler where the mover was.
TEST(channel_moves_heard_from_other_channels_are_ignored) {
    FollowRig rig;
    size_t stray = rig.add(6, false), neighbour = rig.add(5, false), node = rig.add(5, false);
    std::vector<uint8_t> movedFrom;
    rig.disc[node]->onPeerMoved([&](const PeerInfo& p, uint8_t ch) {
        movedFrom.push_back(p.channel);
        rig.fol[node]->onPeerMoved(p, ch, rig.net.now());
    });
    rig.start();
    rig.net.run(1000);
    rig.leak(stray, node);
    CHECK(rig.disc[stray]->announceMove(9, rig.net.now()));
    rig.net.run(20);
    rig.leak(stray, node);
    rig.net.run(100);
    CHECK_EQ(movedFrom.size(), 1u);
    CHECK_EQ(movedFrom[0], 6);
    CHECK_EQ(rig.chan(node), 5);
    // One from our channel is followed.
    CHECK(rig.disc[neighbour]->announceMove(9, rig.net.now()));
    rig.net.run(20);
    CHECK_EQ(movedFrom.size(), 2u);
    CHECK_EQ(movedFrom[1], 5);
    CHECK_EQ(rig.chan(node), 9);
}

// Without a leader, a Busiest node follows a move only when the mover was
// the last node on its channel.
TEST(channel_busiest_follows_the_last_node_here) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    cc.preferred = 6;
    size_t a = rig.add(6, true), b = rig.add(6, true), node = rig.add(6, false, cc);
    rig.start();
    rig.net.run(1000);
    rig.relocate(a, 3);
    rig.net.run(1000);
    CHECK_EQ(rig.chan(node), 6);  // b is still here
    CHECK_EQ(rig.moves[node], 0);
    rig.relocate(b, 11);
    rig.net.run(1000);
    CHECK_EQ(rig.chan(node), 11);
    CHECK_EQ(rig.moves[node], 1);
    CHECK(rig.disc[node]->find(rig.net.mac(b)) != nullptr);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 0u);
}

// The leader set by the application, and only it, is followed: its moves
// from anywhere, the channel it states, and sweeps go where it is.
TEST(channel_leader_alone_is_followed) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    cc.preferred = 6;
    size_t lead = rig.add(6, true), other = rig.add(6, true), node = rig.add(6, false, cc);
    size_t crowd1 = rig.add(2, false), crowd2 = rig.add(2, false), crowd3 = rig.add(2, false);
    (void)crowd1, (void)crowd2, (void)crowd3;
    rig.start();
    rig.net.run(1000);
    rig.fol[node]->setLeader(rig.net.mac(lead), rig.net.now());
    CHECK(rig.fol[node]->hasLeader());
    rig.net.run(100);
    CHECK_EQ(rig.chan(node), 6);  // it's here: nothing to do

    // The leader moves while another node stays: followed.
    rig.relocate(lead, 9);
    rig.net.run(1000);
    CHECK_EQ(rig.chan(node), 9);
    CHECK_EQ(rig.moves[node], 1);

    // The leader goes silent; the last other node here leaves: not followed.
    rig.relocate(other, 9);
    rig.net.run(1000);
    rig.net.node(lead).online = false;
    rig.relocate(other, 4);
    rig.net.run(1000);
    CHECK_EQ(rig.chan(node), 9);
    rig.net.node(lead).online = true;
    rig.net.run(1000);

    // The leader turns up on another channel without notice, heard faintly:
    // the channel it states is followed.
    rig.net.node(lead).radio.chan = 10;
    rig.fol[lead]->onChannelChanged(10, rig.net.now());
    rig.net.run(600);
    rig.leak(lead, node);
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 10);

    // A sweep settles where the leader is, not on the busiest channel (2).
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.fol[node]->lastSweep().count(2), 3u);
    CHECK_EQ(rig.chan(node), 10);

    // Without a leader, the sweep goes to the crowd.
    rig.fol[node]->clearLeader();
    CHECK(!rig.fol[node]->hasLeader());
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 2);

    // Setting a leader known on another channel goes there at the next tick.
    rig.net.run(1000);
    rig.leak(lead, node);
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 2);
    rig.fol[node]->setLeader(rig.net.mac(lead), rig.net.now());
    CHECK_EQ(rig.chan(node), 2);  // not from the caller
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 10);
}

// A leader that isn't an anchor keeps the node where it is: no search while
// it answers, although the anchor it settled with has left.
TEST(channel_leader_keeps_the_node_here) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    cc.preferred = 5;
    ChannelConfig still;
    still.follow = false;  // doesn't go looking for the anchor either
    size_t anchor = rig.add(5, true), lead = rig.add(5, false, still), node = rig.add(5, false, cc);
    rig.add(7, false);
    rig.add(7, false);
    rig.start();
    rig.net.run(1000);
    rig.fol[node]->setLeader(rig.net.mac(lead), rig.net.now());
    rig.net.node(anchor).online = false;
    rig.net.run(20000);
    CHECK_EQ(rig.chan(node), 5);
    CHECK(!rig.fol[node]->searching());
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 0u);
    // Without it, the node looks for its anchor again.
    rig.fol[node]->clearLeader();
    CHECK(rig.net.runUntil([&] { return rig.fol[node]->lastSweep().sequence == 1; }, 10000));
}

// ---------------------------------------------------------------------------
// Stopping, suspending and pinning in the middle of a sweep
TEST(channel_stop_while_following) {
    FollowRig rig;
    size_t master = rig.add(1, true), node = rig.add(1, false);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.disc[node]->find(rig.net.mac(master)) != nullptr);
    rig.fol[node]->stop();
    // The master moves on; the stopped follower stays.
    rig.relocate(master, 6);
    rig.net.run(2000);
    CHECK_EQ(rig.chan(node), 1);
    CHECK(!rig.fol[node]->searching());
    CHECK_EQ(rig.moves[node], 0);
    // The calls that would move the radio are refused.
    CHECK(rig.fol[node]->search(rig.net.now()) == Status::InvalidState);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::InvalidState);
    CHECK(rig.fol[node]->pin(4, rig.net.now()) == Status::InvalidState);
}

// Stopped in the middle of a sweep, the follower gives up where the radio
// happens to be: the report is interrupted and nothing moves the radio back.
TEST(channel_stop_mid_sweep) {
    FollowRig rig;
    ChannelConfig cc;
    cc.pick = ChannelPick::Busiest;
    size_t node = rig.add(5, false, cc);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.fol[node]->sweeping());
    rig.net.run(600);  // the plan is 1, 2, 3, ...: the radio is on 3 now
    CHECK_EQ(rig.chan(node), 3);
    rig.fol[node]->stop();
    CHECK(!rig.fol[node]->searching());
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK_EQ(s.sequence, 1u);
    CHECK(!s.running && !s.complete);
    CHECK_EQ(s.channel, 0);
    // The radio stays where the sweep left it; nothing else moves it.
    rig.net.run(5000);
    CHECK_EQ(rig.chan(node), 3);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 1u);
    CHECK(rig.fol[node]->search(rig.net.now()) == Status::InvalidState);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::InvalidState);
    CHECK(rig.fol[node]->pin(4, rig.net.now()) == Status::InvalidState);
}

// Suspended in the middle of a sweep, the follower puts the radio back on
// the channel it started from and marks the report interrupted; unsuspended,
// sweeps run to the end again.
TEST(channel_suspend_aborts_the_sweep_and_returns_home) {
    FollowRig rig;
    ChannelConfig cc;
    cc.pick = ChannelPick::Busiest;
    size_t node = rig.add(5, false, cc);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    rig.net.run(600);  // the radio is on 3 now
    CHECK_EQ(rig.chan(node), 3);
    rig.fol[node]->setSuspended(true, rig.net.now());
    CHECK(rig.fol[node]->suspended());
    CHECK(!rig.fol[node]->searching());
    CHECK_EQ(rig.chan(node), 5);  // back where the sweep started
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK_EQ(s.sequence, 1u);
    CHECK(!s.running && !s.complete);
    CHECK_EQ(s.channel, 0);
    // Unsuspended: a new sweep runs to the end.
    rig.fol[node]->setSuspended(false, rig.net.now());
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 5);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 2u);
    CHECK(rig.fol[node]->lastSweep().complete);
}

// A sweep asked for while a first-found search is running restarts it from
// where it began, as a full sweep: it settles on the busiest channel, not on
// the first one that answers.
TEST(channel_sweep_restarts_a_first_found_search_from_where_it_began) {
    FollowRig rig;
    rig.add(2, false);
    rig.add(7, false);
    rig.add(7, false);
    rig.add(7, false);
    size_t node = rig.add(5, false);
    rig.start();
    rig.net.run(1000);
    // A first-found search: left alone it would stop on the first channel that answers (2).
    CHECK(rig.fol[node]->search(rig.net.now()) == Status::Ok);
    CHECK(rig.fol[node]->searching() && !rig.fol[node]->sweeping());
    rig.net.run(50);  // still on its first step (dwellMs is 250)
    CHECK_EQ(rig.chan(node), 1);
    // The application asks for a sweep mid-search: it restarts from the origin.
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.fol[node]->sweeping());
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 1u);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 7);  // the busiest channel, not the first to answer
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK(s.complete && !s.running);
    CHECK_EQ(s.channel, 7);
    CHECK_EQ(s.count(7), 3u);
    CHECK_EQ(s.count(2), 1u);
}

// Pinned in the middle of a sweep, the follower aborts it and goes to the
// pinned channel; the report is interrupted, and pin(0) unpins again.
TEST(channel_pin_aborts_the_sweep_and_goes_to_the_pinned_channel) {
    FollowRig rig;
    ChannelConfig cc;
    cc.pick = ChannelPick::Busiest;
    size_t node = rig.add(5, false, cc);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    rig.net.run(600);  // the radio is on 3 now
    CHECK_EQ(rig.chan(node), 3);
    CHECK(rig.fol[node]->pin(9, rig.net.now()) == Status::Ok);
    CHECK(!rig.fol[node]->searching());
    CHECK_EQ(rig.chan(node), 9);
    CHECK_EQ(rig.fol[node]->pinned(), 9);
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK_EQ(s.sequence, 1u);
    CHECK(!s.running && !s.complete);
    // Pinned: it stays, and a sweep comes back to the pinned channel.
    rig.net.run(3000);
    CHECK_EQ(rig.chan(node), 9);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 9);
    const ChannelSweep& s2 = rig.fol[node]->lastSweep();
    CHECK(s2.complete && !s2.running);
    CHECK_EQ(s2.channel, 9);
    // pin(0) unpins; nothing moves the radio again.
    CHECK(rig.fol[node]->pin(0, rig.net.now()) == Status::Ok);
    CHECK_EQ(rig.fol[node]->pinned(), 0);
    rig.net.run(1000);
    CHECK_EQ(rig.chan(node), 9);
}

// search() is refused while pinned (the node stays put); a sweep still runs
// and comes back to the pinned channel; after unpin, search() works again.
TEST(channel_search_refused_while_pinned) {
    FollowRig rig;
    size_t master = rig.add(1, true), node = rig.add(1, false);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->pin(4, rig.net.now()) == Status::Ok);
    CHECK_EQ(rig.chan(node), 4);
    // Pinned: a search is refused, and the node stays.
    CHECK(rig.fol[node]->search(rig.net.now()) == Status::InvalidState);
    CHECK(!rig.fol[node]->searching());
    CHECK_EQ(rig.chan(node), 4);
    // A sweep is not refused: it comes back to the pinned channel.
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 4);
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK(s.complete);
    CHECK_EQ(s.channel, 4);
    CHECK_EQ(s.count(1, true), 1u);  // the anchor on 1, heard during the sweep
    // Unpinned: search() works and finds the master.
    rig.fol[node]->unpin(rig.net.now());
    CHECK(rig.fol[node]->search(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 1);
    CHECK(rig.disc[node]->find(rig.net.mac(master)) != nullptr);
}

// A sweep that ties the origin channel with another settles on the origin,
// not on the lower channel.
TEST(channel_busiest_tie_prefers_the_origin_channel) {
    FollowRig rig;
    ChannelConfig cc;
    cc.pick = ChannelPick::Busiest;
    rig.add(5, false);
    rig.add(7, false);
    size_t node = rig.add(7, false, cc);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    // 5 and 7 tie on one node each, and neither has an anchor: the origin (7)
    // wins over the lower channel.
    CHECK_EQ(rig.chan(node), 7);
    CHECK_EQ(rig.moves[node], 0);
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK(s.complete && !s.running);
    CHECK_EQ(s.channel, 7);
    CHECK_EQ(s.count(5), 1u);
    CHECK_EQ(s.count(7), 1u);
    // It settles there: no anchor anywhere, but it does not sweep again.
    rig.net.run(40000);
    CHECK_EQ(rig.chan(node), 7);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 1u);
}

// A tie between the preferred channel and a lower one goes to the preferred.
// (start() moves the follower to its preferred channel, so it is taken away
// from it first: an anchor heard from another channel leads it elsewhere.)
TEST(channel_busiest_tie_prefers_the_preferred_channel) {
    FollowRig rig;
    ChannelConfig cc;
    cc.preferred = 9;
    size_t anchor = rig.add(12, true);
    rig.add(9, false);
    rig.add(5, false);
    size_t node = rig.add(7, false, cc);
    rig.start();
    CHECK_EQ(rig.chan(node), 9);  // start() moved it to the preferred channel
    rig.net.run(1000);
    // An anchor heard from another channel takes it away (First pick follows anchors).
    rig.leak(anchor, node);
    rig.net.run(10);
    CHECK_EQ(rig.chan(node), 12);
    rig.net.node(anchor).online = false;  // gone before the sweep: not part of the tie
    rig.net.run(500);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    // 9 and 5 tie on one node each: the preferred (9) wins, not the lower channel.
    CHECK_EQ(rig.chan(node), 9);
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK(s.complete && !s.running);
    CHECK_EQ(s.channel, 9);
    CHECK_EQ(s.count(9), 1u);
    CHECK_EQ(s.count(5), 1u);
}

// A tie between two channels with no preference and neither the origin goes
// to the lower one.
TEST(channel_busiest_tie_prefers_the_lowest_channel) {
    FollowRig rig;
    ChannelConfig cc;
    cc.pick = ChannelPick::Busiest;
    rig.add(4, false);
    rig.add(9, false);
    size_t node = rig.add(7, false, cc);
    rig.start();
    rig.net.run(1000);
    CHECK(rig.fol[node]->sweep(rig.net.now()) == Status::Ok);
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    // 4 and 9 tie on one node each, neither is the origin (7), and there is no
    // preferred channel: the lower channel wins.
    CHECK_EQ(rig.chan(node), 4);
    CHECK_EQ(rig.moves[node], 1);
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK(s.complete && !s.running);
    CHECK_EQ(s.channel, 4);
    CHECK_EQ(s.count(4), 1u);
    CHECK_EQ(s.count(9), 1u);
    // It settles there: no anchor anywhere, but it does not sweep again.
    rig.net.run(40000);
    CHECK_EQ(rig.chan(node), 4);
    CHECK_EQ(rig.fol[node]->lastSweep().sequence, 1u);
}

// A sweep that hears nothing on any channel comes back to where it started,
// and looks again after the retry.
TEST(channel_sweep_comes_home_when_nothing_answers) {
    FollowRig rig;
    ChannelConfig cc;
    cc.findAnchor = true;
    cc.pick = ChannelPick::Busiest;
    size_t node = rig.add(2, false, cc);
    rig.start();
    // The boot sweep hears no one on any channel.
    CHECK(rig.net.runUntil([&] { return rig.fol[node]->sweeping(); }, 100));
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    const ChannelSweep& s = rig.fol[node]->lastSweep();
    CHECK_EQ(s.sequence, 1u);
    CHECK(s.complete && !s.running);
    CHECK_EQ(s.channel, 2);
    CHECK_EQ(s.nodes.size(), 0u);
    CHECK_EQ(rig.chan(node), 2);
    // And it looks again after the retry.
    CHECK(rig.net.runUntil([&] { return rig.fol[node]->lastSweep().sequence == 2; }, 30000));
    CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
    CHECK_EQ(rig.chan(node), 2);
    CHECK_EQ(rig.moves[node], 0);
}

// ---------------------------------------------------------------------------
// ChannelFollower::nextTick: the deadline its tick() acts on
TEST(channel_follower_nexttick_names_its_deadlines) {
    // Since v0.7.2 the NowTP task sleeps until the earliest nextTick(Deadline&)
    // of its parts, so a part must name a time no later than the moment its
    // tick() acts: advance the clock to that deadline and see the action
    // happen, one millisecond before it hasn't; an idle part names nothing.
    // A fresh FollowRig per scenario.
    {
        // Not started, or started with nothing to find: no deadline at all.
        FollowRig rig;
        size_t node = rig.add(3, false);
        Deadline d(rig.net.now());
        rig.fol[node]->nextTick(d);
        CHECK(!d.set());
        rig.start();
        Deadline d2(rig.net.now());
        rig.fol[node]->nextTick(d2);
        CHECK(!d2.set());
    }
    {
        // A sweep in progress names the end of its current dwell: one ms
        // before it the radio is still on the step's channel, and at it the
        // tick has moved to the next channel in the plan.
        FollowRig rig;
        size_t node = rig.add(3, false);
        rig.start();
        rig.net.run(1000);
        uint32_t t0 = rig.net.now();
        CHECK(rig.fol[node]->sweep(t0) == Status::Ok);
        // The plan is 1, 2, 4, ..., 13 and back to 3: the first dwell runs on 1.
        CHECK_EQ(rig.chan(node), 1);
        Deadline d(t0);
        rig.fol[node]->nextTick(d);
        CHECK(d.set());
        CHECK_EQ(d.delay(), 250u);  // dwellMs, exactly
        uint32_t D = t0 + 250;
        rig.net.run(D - rig.net.now() - 1);
        CHECK_EQ(rig.chan(node), 1);  // one ms before: still on this step's channel
        Deadline d2(rig.net.now());
        rig.fol[node]->nextTick(d2);
        CHECK(d2.set());
        CHECK_EQ(d2.delay(), 1u);
        rig.net.run(1);
        CHECK_EQ(rig.chan(node), 2);  // the tick moved to the next channel
        // The sweep hears no one: it comes home, and with nothing to find it is idle.
        CHECK(rig.net.runUntil([&] { return !rig.fol[node]->searching(); }, 10000));
        CHECK_EQ(rig.chan(node), 3);
        Deadline d3(rig.net.now());
        rig.fol[node]->nextTick(d3);
        CHECK(!d3.set());
    }
    {
        // A findAnchor node that waits for its first search names when it
        // starts: one ms before, not searching; at it, the tick started it.
        FollowRig rig;
        ChannelConfig cc;
        cc.findAnchor = true;
        size_t node = rig.add(1, false, cc);
        rig.start();  // okSince_ and nextSearchAt_ are now: the search opens after searchAfterMs
        Deadline d(rig.net.now());
        rig.fol[node]->nextTick(d);
        CHECK(d.set());
        CHECK_EQ(d.delay(), 2000u);  // searchAfterMs, exactly
        uint32_t D = rig.net.now() + 2000;
        rig.net.run(D - rig.net.now() - 1);
        CHECK(!rig.fol[node]->searching());  // one ms before: it hasn't started
        Deadline d2(rig.net.now());
        rig.fol[node]->nextTick(d2);
        CHECK(d2.set());
        CHECK_EQ(d2.delay(), 1u);
        rig.net.run(1);
        CHECK(rig.fol[node]->searching());  // the tick started it, on plan[0]=2
    }
    {
        // A Busiest node right after start() has its boot sweep due now.
        FollowRig rig;
        ChannelConfig cc;
        cc.findAnchor = true;
        cc.pick = ChannelPick::Busiest;
        size_t node = rig.add(2, false, cc);
        rig.start();
        Deadline d(rig.net.now());
        rig.fol[node]->nextTick(d);
        CHECK(d.set());
        CHECK_EQ(d.delay(), 0u);  // due now: the tick starts the sweep at once
        CHECK(!rig.fol[node]->searching());
        CHECK(rig.net.runUntil([&] { return rig.fol[node]->searching(); }, 100));
    }
    {
        // Pinned: it neither follows nor searches, so nothing is due.
        FollowRig rig;
        size_t node = rig.add(3, false);
        rig.start();
        CHECK(rig.fol[node]->pin(5, rig.net.now()) == Status::Ok);
        Deadline d(rig.net.now());
        rig.fol[node]->nextTick(d);
        CHECK(!d.set());
    }
    {
        // A leader known on another channel: the join is due now, and the
        // move happens at the next tick, not from the caller.
        FollowRig rig;
        size_t lead = rig.add(6, false);
        size_t node = rig.add(3, false);
        rig.start();
        rig.net.run(1000);
        rig.leak(lead, node);  // heard faintly: it states channel 6
        rig.net.run(10);
        uint32_t t0 = rig.net.now();
        rig.fol[node]->setLeader(rig.net.mac(lead), t0);
        CHECK_EQ(rig.chan(node), 3);  // not from the caller
        Deadline d(t0);
        rig.fol[node]->nextTick(d);
        CHECK(d.set());
        CHECK_EQ(d.delay(), 0u);  // joinAt_ is now
        rig.net.run(1);
        CHECK_EQ(rig.chan(node), 6);  // the tick joined it
    }
}

// A node content for longer than the ms clock's half range (24.8 days) still
// searches when it has to: the earliest time of its next search dates from
// start(), and must not come to look like the future.
TEST(channel_searches_after_weeks_without_needing_to) {
    sim::Network net{5};
    size_t node = net.addNode();
    sim::SimRadio& radio = net.node(node).radio;
    radio.chan = 1;
    Discovery disc(net.engine(node), DiscoveryConfig(), 250, [] { return 0u; });
    ChannelConfig cc;
    cc.findAnchor = true;
    ChannelFollower fol(disc, radio, cc);
    uint32_t now = net.now();
    radio.channelLocked = true;  // its station is connected
    fol.start(now);
    for (int hour = 0; hour < 25 * 24; ++hour) {
        now += 3600u * 1000;
        fol.tick(now);
    }
    CHECK(!fol.searching());
    radio.channelLocked = false;  // its access point is gone
    Deadline d(now);
    fol.nextTick(d);
    CHECK(d.set());
    CHECK_EQ(d.delay(), cc.searchAfterMs);
    now += cc.searchAfterMs;
    fol.tick(now);
    CHECK(fol.searching());
}

// Weeks after the last Wi-Fi event, or the last refusal, a channel set isn't
// held back again: the age of either passes 2^31 ms. An event stamped just
// after the caller read the clock is recent all the same.
TEST(channel_set_holds_do_not_come_back_after_weeks) {
    const uint32_t at = 5000;
    const uint32_t kDay = 24u * 3600 * 1000;
    CHECK(channelHeld(at, at));
    CHECK(channelHeld(at + kChannelDeferQuietMs - 1, at));
    CHECK(!channelHeld(at + kChannelDeferQuietMs, at));
    CHECK(!channelHeld(at + 24 * kDay, at));
    CHECK(!channelHeld(at + 25 * kDay, at));
    CHECK(!channelHeld(at + 49 * kDay, at));
    CHECK(channelHeld(at - 3, at));
    CHECK(!channelRefusalActive(true, at + 25 * kDay, at));
}

// While the station scans, the driver's channel is the one the scan passes.
// Passing the channel a pin waits for is not arriving there: the pin's
// channel set still has to be made once the scan ends.
TEST(channel_deferred_pin_outlives_a_scan_passing_its_channel) {
    sim::Network net{5};
    size_t node = net.addNode();
    sim::SimRadio& radio = net.node(node).radio;
    radio.chan = 5;
    Discovery disc(net.engine(node), DiscoveryConfig(), 250, [] { return 0u; });
    ChannelFollower fol(disc, radio, ChannelConfig());
    disc.start(net.now());
    disc.setChannelInfo(5, false, net.now());  // ours, as the transport knows it
    fol.start(net.now());
    auto run = [&](uint32_t ms) {
        for (uint32_t i = 0; i < ms; ++i) {
            net.run(1);
            fol.tick(net.now());
        }
    };
    radio.joining = true;
    CHECK(fol.pin(9, net.now()) == Status::Ok);
    run(50);
    radio.chan = 9;  // the scan passes
    run(100);
    radio.chan = 5;
    radio.joining = false;
    run(3000);
    CHECK_EQ(radio.chan, 9);

    // Nor is a pin made while the scan is on its channel done with.
    radio.joining = true;
    radio.chan = 3;
    CHECK(fol.pin(3, net.now()) == Status::Ok);
    run(50);
    radio.chan = 9;
    radio.joining = false;
    run(3000);
    CHECK_EQ(radio.chan, 3);
    CHECK_EQ(fol.pinned(), 3);
}
