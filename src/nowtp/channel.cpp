// NowTP - transport protocol over ESP-NOW
// SPDX-License-Identifier: MIT
#include "channel.h"

#include <string.h>

#include "heap.h"

namespace nowtp {

namespace {

inline bool reached(uint32_t now, uint32_t deadline) {
    return static_cast<int32_t>(now - deadline) >= 0;
}

// A move the radio refused is retried from this short gap first, widening with
// each refusal up to the cap. The driver refuses esp_wifi_set_channel while
// the station scans or connects ("STA is scanning or connecting ... cannot set
// channel") and a join ends within seconds; a permanent refusal settles at the
// cap instead of calling the driver every 10 ms forever.
constexpr uint32_t kChannelRetryMs = 10;
constexpr uint32_t kChannelRetryCapMs = 1000;

}  // namespace

constexpr size_t ChannelSweep::kMaxNodes;

size_t ChannelSweep::count(uint8_t ch, bool anchorsOnly) const {
    size_t n = 0;
    for (const SweptNode& s : nodes) {
        if (s.channel == ch && (s.anchor || !anchorsOnly)) n++;
    }
    return n;
}

ChannelFollower::ChannelFollower(Discovery& discovery, RadioControl& radio, const ChannelConfig& config)
    : discovery_(discovery), radio_(radio), config_(config) {
    if (config_.dwellMs == 0) config_.dwellMs = 1;
    // Searching and tracking follow radio and peer events: nothing to allocate then.
    plan_.reserve((config_.channels.empty() ? 13 : config_.channels.size()) + 2);
    if (config_.pick == ChannelPick::Busiest) reserveSweep();
}

// The report's room, taken once: sweeps record within it.
bool ChannelFollower::reserveSweep() {
    if (sweep_.nodes.capacity() >= ChannelSweep::kMaxNodes) return true;
    if (!heap::fits(ChannelSweep::kMaxNodes * sizeof(SweptNode))) return false;
    sweep_.nodes.reserve(ChannelSweep::kMaxNodes);
    return true;
}

void ChannelFollower::start(uint32_t now) {
    running_ = true;
    okSince_ = now;
    nextSearchAt_ = now;
    if (!free()) return;
    if (config_.preferred != 0 && config_.preferred != radio_.channel() &&
        radio_.setChannel(config_.preferred) == Status::Ok) {  // not allowed here: stay
        discovery_.arrived(config_.preferred, now);
    }
    // Only a sweep tells which channel is busiest; a preferred channel is
    // kept if it hears nodes (see settled()).
    sweepDue_ = config_.pick == ChannelPick::Busiest && config_.findAnchor && config_.preferred == 0;
}

void ChannelFollower::stop() {
    running_ = false;
    if (searching_ && full_) abortSweep();
    searching_ = false;
    hadAnchor_ = false;
    pinned_ = 0;
    hasLeader_ = false;
    joinDue_ = false;
    sweepDue_ = false;
    deferred_ = 0;
}

bool ChannelFollower::free() const {
    return config_.follow && !config_.anchor && !radio_.channelFixed();
}

// On our channel, as it says (one that does not say counts as here). Read
// from Discovery's table, which knows each peer's stated channel: the radio's
// channel is current at once, Discovery's otherChannel only once the owner
// tells it.
bool ChannelFollower::here(const PeerInfo& p) const {
    return p.channel == 0 || p.channel == radio_.channel();
}

// Whether we live on `channel`. The radio's channel alone doesn't tell: while
// the station scans, it is the one the scan passes.
bool ChannelFollower::on(uint8_t channel) const {
    uint8_t ours = discovery_.channel();
    return radio_.channel() == channel && (ours == 0 || ours == channel);
}

bool ChannelFollower::leads(const PeerInfo& p) const {
    return hasLeader_ && (p.mac == leader_ || p.deviceId == leader_);
}

const PeerInfo* ChannelFollower::findLeader() const {
    const PeerInfo* found = nullptr;
    if (!hasLeader_) return found;
    discovery_.forEachPeer([&](const PeerInfo& p) {
        if (leads(p)) found = &p;
    });
    return found;
}

bool ChannelFollower::anchorPresent() const {
    bool any = false;
    discovery_.forEachPeer([&](const PeerInfo& p) {
        if (p.anchor && here(p)) any = true;
    });
    return any;
}

bool ChannelFollower::nodeHere() const {
    bool any = false;
    discovery_.forEachPeer([&](const PeerInfo& p) {
        if (here(p)) any = true;
    });
    return any;
}

// Where we are is fine: an anchor or the leader answers, or, after settling on
// the busiest channel without an anchor, any node does.
bool ChannelFollower::settled() const {
    if (anchorPresent()) return true;
    const PeerInfo* leader = findLeader();
    if (leader && here(*leader)) return true;
    return config_.pick == ChannelPick::Busiest && !hadAnchor_ && nodeHere();
}

void ChannelFollower::setSuspended(bool suspended, uint32_t now) {
    if (suspended == suspended_) return;
    suspended_ = suspended;
    if (suspended && searching_) {
        if (full_) abortSweep();
        endSearch(false, now);
    }
    okSince_ = now;  // whatever happened meanwhile, start counting afresh
}

void ChannelFollower::onPeerEvent(PeerEvent event, const PeerInfo& peer, uint32_t now) {
    if (!running_) return;
    if (event == PeerEvent::Lost) {
        // Always processed, so a peer lost while suspended is not kept forever.
        // Discovery has already dropped the peer: it counts as here if it was
        // (one that moved away says so to onPeerMoved()).
        bool held = peer.anchor || leads(peer) || (config_.pick == ChannelPick::Busiest && !hadAnchor_);
        bool wasSettled = settled() || (here(peer) && held);
        // Present until now, however long ago tick() last saw it.
        if (wasSettled && !settled()) okSince_ = now;
        return;
    }
    // Peers heard while deep discovery visits other channels do not live on
    // ours; a sweep sorts out what it heard when it ends.
    if (suspended_ || (searching_ && full_)) return;
    bool lead = leads(peer);
    bool sought = peer.anchor || lead || (searching_ && searchAny_);  // what a search ends on
    if (here(peer)) {
        if (peer.anchor) {
            hadAnchor_ = true;
            okSince_ = now;
        }
        if (searching_ && sought) endSearch(true, now);
        return;
    }
    // It states another channel: it leaks in from an adjacent one (strong
    // signals do), or it moved without notice. A search trusts the channel
    // it states, and so does the leader's follower. Otherwise faint nodes
    // would toss a node between installations on neighbouring channels: only
    // First's followers, with no leader, go to an anchor heard that way.
    if (!free() || pinned_ != 0 || peer.channel == 0) return;
    bool go = searching_ ? sought : hasLeader_ ? lead : config_.pick == ChannelPick::First && peer.anchor;
    if (!go) return;
    bool wasSearching = searching_;
    searching_ = false;
    if (!moveTo(peer.channel, now)) {
        searching_ = wasSearching;
        return;
    }
    if (peer.anchor) hadAnchor_ = true;
}

// `peer` is as it was before the notice: its channel is the one it left.
void ChannelFollower::onPeerMoved(const PeerInfo& peer, uint8_t channel, uint32_t now) {
    if (!running_) return;
    bool wasHere = here(peer);
    if (wasHere) okSince_ = now;  // present until now
    if (suspended_ || !free() || pinned_ != 0 || (searching_ && full_)) return;
    if (channel == radio_.channel()) return;
    if (hasLeader_) {
        if (!leads(peer)) return;  // the leader alone, from wherever it was
    } else {
        // A node heard from another channel is not ours to follow.
        if (!wasHere) return;
        if (config_.pick == ChannelPick::Busiest) {
            // Only the last node here leads: we settled where the nodes are,
            // and those still here keep us (Discovery has dropped the mover).
            if (nodeHere()) return;
        } else if (hadAnchor_ && !peer.anchor) {
            return;  // once we know anchors, only they lead; until then any peer does
        }
    }
    bool wasSearching = searching_;
    searching_ = false;
    if (!moveTo(channel, now)) searching_ = wasSearching;
}

void ChannelFollower::setLeader(const Mac& peer, uint32_t now) {
    hasLeader_ = true;
    leader_ = peer;
    joinDue_ = running_;
    joinAt_ = now;
}

void ChannelFollower::clearLeader() {
    hasLeader_ = false;
    leader_ = Mac();
    joinDue_ = false;
}

// To the channel the leader states, if it is known to be elsewhere. A
// running sweep goes there when it ends instead. From tick(): the channel
// handler runs in the owner's task.
void ChannelFollower::joinLeader(uint32_t now) {
    if (suspended_ || !free() || pinned_ != 0 || (searching_ && full_)) return;
    const PeerInfo* leader = findLeader();
    if (!leader || here(*leader)) return;
    uint8_t ch = leader->channel;
    bool wasSearching = searching_;
    searching_ = false;
    if (!moveTo(ch, now)) searching_ = wasSearching;
}

void ChannelFollower::onChannelChanged(uint8_t channel, uint32_t now) {
    if (!running_) return;
    if (searching_ && full_) abortSweep();
    searching_ = false;
    sweepDue_ = false;
    okSince_ = now;
    if (pinned_ != 0 && channel != 0) pinned_ = channel;  // the application moved us
    discovery_.discover(now);  // let peers on the new channel know us at once
}

bool ChannelFollower::moveTo(uint8_t channel, uint32_t now) {
    Status st = radio_.setChannel(channel);
    if (st != Status::Ok) {
        // The radio refused for now (e.g. the station is scanning or
        // connecting): defer the move instead of dropping it. An InvalidState
        // (an access point fixed the channel) or an InvalidArgument (a channel
        // not allowed here) will not turn into Ok on its own.
        if (st == Status::LinkError) deferMove(channel, now);
        return false;
    }
    deferred_ = 0;
    okSince_ = now;
    discovery_.arrived(channel, now);
    if (handler_) handler_(channel);
    return true;
}

void ChannelFollower::deferMove(uint8_t channel, uint32_t now) {
    deferred_ = channel;
    deferBackoff_ = kChannelRetryMs;
    deferAt_ = now + kChannelRetryMs;
}

// Retries the refused move on its deadline: a join ends, and the move waits
// only as long as the radio says no. Something newer — a pin, a search, an
// access point — owns the radio then, and the deferred move gives way.
void ChannelFollower::retryDeferred(uint32_t now) {
    if (deferred_ == 0) return;
    // Something newer — a pin, a search, an access point — owns the radio,
    // and the deferred move gives way. A deferred pin (deferred_ == pinned_:
    // pin() took it while the station joined) is the pin's own channel set,
    // so it is retried, not given way to.
    if ((pinned_ != 0 && deferred_ != pinned_) || searching_ || !free()) {
        deferred_ = 0;
        return;
    }
    if (on(deferred_)) {
        deferred_ = 0;  // the channel we wanted is ours already
        return;
    }
    if (!reached(now, deferAt_)) return;
    uint32_t backoff = deferBackoff_;  // a fresh refusal restarts it in moveTo()
    if (moveTo(deferred_, now)) return;
    backoff = backoff < kChannelRetryCapMs ? backoff * 2 : kChannelRetryCapMs;
    deferBackoff_ = backoff;
    deferAt_ = now + backoff;
}

Status ChannelFollower::search(uint32_t now) {
    if (!running_) return Status::InvalidState;
    if (radio_.channelFixed()) return Status::InvalidState;
    if (config_.pick == ChannelPick::Busiest) return sweep(now);
    if (pinned_ != 0) return Status::InvalidState;
    if (!searching_) beginSearch(true, false, now);
    return Status::Ok;
}

Status ChannelFollower::sweep(uint32_t now) {
    if (!running_) return Status::InvalidState;
    if (radio_.channelFixed()) return Status::InvalidState;
    if (searching_ && full_) return Status::Ok;
    if (!reserveSweep()) return Status::NoMemory;
    if (searching_) {
        searching_ = false;  // a first-found search: start over from where it began
        if (radio_.channel() != origin_) radio_.setChannel(origin_);
    }
    sweepDue_ = false;
    beginSearch(true, true, now);
    return Status::Ok;
}

Status ChannelFollower::pin(uint8_t channel, uint32_t now) {
    if (!running_) return Status::InvalidState;
    if (channel == 0) {
        unpin(now);
        return Status::Ok;
    }
    if (radio_.channelFixed()) return Status::InvalidState;
    if (searching_) {
        if (full_) abortSweep();
        searching_ = false;
    }
    sweepDue_ = false;
    if (!on(channel)) {
        Status st = radio_.setChannel(channel);
        if (st != Status::Ok) {
            if (st != Status::LinkError) return st;
            // The station is scanning or connecting: the driver refuses the
            // set for now, like it refuses a move. Take the pin and defer the
            // channel set (retryDeferred applies it once the join ends); an
            // InvalidState or InvalidArgument will not turn into Ok on its own.
            pinned_ = channel;
            deferMove(channel, now);
            okSince_ = now;
            return Status::Ok;
        }
        discovery_.arrived(channel, now);
    }
    pinned_ = channel;
    okSince_ = now;
    return Status::Ok;
}

void ChannelFollower::unpin(uint32_t now) {
    if (pinned_ == 0) return;
    // A pending deferred set — the pin's own, or one a pin to the current
    // channel left behind — is cancelled: the node stays put.
    deferred_ = 0;
    pinned_ = 0;
    okSince_ = now;  // search as configured, from now
    nextSearchAt_ = now;
    joinDue_ = running_ && hasLeader_;
    joinAt_ = now;
}

void ChannelFollower::beginSearch(bool anyPeer, bool full, uint32_t now) {
    searching_ = true;
    searchAny_ = anyPeer;
    full_ = full;
    origin_ = radio_.channel();
    stepDeferAt_ = 0;
    stepDeferBackoff_ = 0;
    plan_.clear();
    uint8_t first = config_.preferred != origin_ ? config_.preferred : 0;
    if (first != 0) plan_.push_back(first);
    size_t count = config_.channels.empty() ? 13 : config_.channels.size();
    for (size_t i = 0; i < count; ++i) {
        uint8_t c = config_.channels.empty() ? static_cast<uint8_t>(i + 1) : config_.channels[i];
        if (c != origin_ && c != first) plan_.push_back(c);  // within the reserved capacity
    }
    plan_.push_back(origin_);  // end where we started: the peers may come back there
    if (full) {
        sweep_.sequence++;
        sweep_.startedMs = now;
        sweep_.finishedMs = 0;
        sweep_.running = true;
        sweep_.complete = false;
        sweep_.channel = 0;
        sweep_.nodes.clear();
    }
    step_ = 0;
    step(now);
}

void ChannelFollower::step(uint32_t now) {
    while (step_ < plan_.size()) {
        uint8_t ch = plan_[step_];
        Status st = ch == radio_.channel() ? Status::Ok : radio_.setChannel(ch);
        if (st == Status::InvalidState) {
            if (full_) abortSweep();
            searching_ = false;  // an access point took over the channel
            return;
        }
        if (st == Status::LinkError) {
            // The radio refused for now: the station is scanning or connecting
            // and the driver answers "cannot set channel" until the join ends.
            // Wait on this channel and retry (widening, like a deferred move)
            // instead of skipping it: a search started mid-join would
            // otherwise skip every channel and end at its origin having heard
            // nothing (gledopto-c, task 2026-12-15-1711-nowtp-channel-join).
            if (stepDeferAt_ == 0) stepDeferBackoff_ = kChannelRetryMs;
            else if (stepDeferBackoff_ < kChannelRetryCapMs) stepDeferBackoff_ *= 2;
            stepDeferAt_ = now + stepDeferBackoff_;
            return;
        }
        if (st != Status::Ok) {
            stepDeferAt_ = 0;  // a fresh channel waits on its own, if refused
            step_++;  // not allowed in this country, for example
            continue;
        }
        stepDeferAt_ = 0;
        discovery_.discover(now);
        stepStart_ = now;
        stepEnd_ = now + config_.dwellMs;
        return;
    }
    stepDeferAt_ = 0;
    if (full_) {
        endSweep(now);
    } else {
        endSearch(false, now);
    }
}

// The nodes heard since `since`, on `channel` or leaking in from another.
// Discovery's table is read, not its events: a node already known (from our
// own channel, or an earlier sweep) is not Found again.
void ChannelFollower::record(uint8_t channel, uint32_t since) {
    std::vector<SweptNode>& nodes = sweep_.nodes;
    discovery_.forEachPeer([&](const PeerInfo& p) {
        if (!reached(p.lastSeenMs, since)) return;
        uint8_t stated = p.channel != 0 ? p.channel : channel;
        SweptNode* s = nullptr;
        for (SweptNode& n : nodes) {
            if (n.mac == p.mac) s = &n;
        }
        bool fresh = s == nullptr;
        if (fresh) {
            if (nodes.size() >= nodes.capacity()) return;  // never grown
            SweptNode blank;
            memset(&blank, 0, sizeof(blank));
            nodes.push_back(blank);
            s = &nodes.back();
            s->mac = p.mac;
        }
        // Leaking in from an adjacent channel is weaker: prefer its own channel.
        if (fresh || stated == channel) s->rssi = p.rssi;
        s->channel = stated;
        s->anchor = p.anchor;
        size_t len = p.name.size() < Discovery::kMaxName ? p.name.size() : Discovery::kMaxName;
        memcpy(s->name, p.name.data(), len);
        s->name[len] = 0;
    });
}

// Most nodes, then most anchors, then where we are, then the preferred
// channel, then the lowest; 0 when no channel answered.
//
// beginSearch() lays plan_ out with the origin last and the preferred (when
// it is not the origin) first, every channel exactly once. So mid-iteration
// `best` is never the origin, and the preferred is only ever processed while
// `best == 0`, which already counts as better. In a tie the origin is only
// ever the challenger and the preferred only ever the incumbent.
uint8_t ChannelFollower::busiest() const {
    uint8_t best = 0;
    size_t bestNodes = 0, bestAnchors = 0;
    for (uint8_t c : plan_) {
        size_t n = sweep_.count(c), a = sweep_.count(c, true);
        if (n == 0) continue;
        bool better = best == 0 || n > bestNodes || (n == bestNodes && a > bestAnchors);
        if (!better && n == bestNodes && a == bestAnchors) {
            if (c == origin_) {
                better = true;
            } else if (best == config_.preferred) {
                better = false;
            } else {
                better = c < best;
            }
        }
        if (better) {
            best = c;
            bestNodes = n;
            bestAnchors = a;
        }
    }
    return best;
}

void ChannelFollower::abortSweep() {
    sweep_.running = false;
    sweep_.complete = false;
    sweep_.finishedMs = 0;
    sweep_.channel = 0;
    full_ = false;
}

void ChannelFollower::endSweep(uint32_t now) {
    searching_ = false;
    full_ = false;
    okSince_ = now;
    uint8_t target = pinned_;
    if (target == 0) {
        // The leader, if the sweep heard it, else the busiest channel.
        const PeerInfo* leader = findLeader();
        if (leader && leader->channel != 0 && reached(leader->lastSeenMs, sweep_.startedMs)) target = leader->channel;
    }
    if (target == 0) target = busiest();
    if (target == 0) {
        target = origin_;  // nothing answered
        nextSearchAt_ = now + config_.retryMs;
    }
    if (target != radio_.channel() && radio_.setChannel(target) != Status::Ok) target = radio_.channel();
    sweep_.running = false;
    sweep_.complete = true;
    sweep_.finishedMs = now;
    sweep_.channel = radio_.channel();
    // Discovery already knows the nodes here, so no Found event names the
    // anchors: its table says whether there are any.
    if (pinned_ == 0) hadAnchor_ = anchorPresent();
    discovery_.arrived(radio_.channel(), now);  // we were away: tell the nodes here at once
    if (radio_.channel() != origin_ && handler_) handler_(radio_.channel());
}

void ChannelFollower::endSearch(bool found, uint32_t now) {
    searching_ = false;
    okSince_ = now;
    if (found) {
        if (radio_.channel() == origin_) return;
        discovery_.arrived(radio_.channel(), now);
        if (handler_) handler_(radio_.channel());
        return;
    }
    if (radio_.channel() != origin_) radio_.setChannel(origin_);
    nextSearchAt_ = now + config_.retryMs;
}

void ChannelFollower::tick(uint32_t now) {
    if (!running_ || suspended_) return;
    if (joinDue_) {
        joinDue_ = false;
        joinLeader(now);
    }
    retryDeferred(now);
    if (searching_) {
        if (stepDeferAt_ != 0) {
            // A step the radio refused for now: retry it on its deadline (it
            // lands once the join ends), else dwell or move on as step() says.
            if (reached(now, stepDeferAt_)) step(now);
            return;
        }
        if (reached(now, stepEnd_)) {
            if (full_) record(plan_[step_], stepStart_);
            step_++;
            step(now);
        }
        return;
    }
    if (pinned_ != 0) {
        okSince_ = now;
        return;
    }
    if (sweepDue_) {
        sweepDue_ = false;
        if (free() && reserveSweep()) beginSearch(false, true, now);
        return;
    }
    bool wanted = hadAnchor_ || config_.findAnchor;
    if (!free() || !wanted || settled()) {
        okSince_ = now;
        // A time long past would look like the future after 2^31 ms.
        if (reached(now, nextSearchAt_)) nextSearchAt_ = now;
        return;
    }
    if (reached(now, okSince_ + config_.searchAfterMs) && reached(now, nextSearchAt_)) {
        bool full = config_.pick == ChannelPick::Busiest && reserveSweep();
        beginSearch(false, full, now);
    }
}

void ChannelFollower::nextTick(Deadline& d) const {
    if (!running_ || suspended_) return;
    if (joinDue_) d.at(joinAt_);
    if (searching_) {
        d.at(stepDeferAt_ != 0 ? stepDeferAt_ : stepEnd_);
        return;
    }
    if (deferred_ != 0) d.at(deferAt_);
    if (pinned_ != 0) return;  // pinned: only a pending pin's retry can be due
    if (sweepDue_) {
        d.at(okSince_);
        return;
    }
    bool wanted = hadAnchor_ || config_.findAnchor;
    if (!free() || !wanted || settled()) return;
    uint32_t at = okSince_ + config_.searchAfterMs;
    d.at(static_cast<int32_t>(nextSearchAt_ - at) > 0 ? nextSearchAt_ : at);
}

}  // namespace nowtp
