// NowTP - transport protocol over ESP-NOW
// SPDX-License-Identifier: MIT
#pragma once

#include <string>
#include <vector>

#include "engine.h"
#include "table.h"

namespace nowtp {

/// A peer seen by discovery.
struct PeerInfo {
    Mac mac;
    /// The device's id: its station MAC, which it announces while it sends
    /// from another address (its soft-AP's: see EspNowTransport); else `mac`.
    Mac deviceId = Mac();
    std::string name;
    std::vector<uint8_t> metadata;
    uint16_t maxFrameSize = 250;  ///< Largest frame the peer's driver can receive.
    /// Largest message it accepts (its Config::maxMessageSize); 0 if it does
    /// not say (NowTP 0.5 and earlier). send() refuses larger ones to it.
    uint32_t maxMessageSize = 0;
    int8_t rssi = 0;              ///< Signal strength of its last announcement, dBm.
    uint32_t firstSeenMs = 0;
    /// Its last announcement, or the last message or ack accepted from it
    /// (authenticated ones only, for an authenticated peer).
    uint32_t lastSeenMs = 0;
    /// Wi-Fi channel the peer says it is on; 0 if it does not say (NowTP < 0.5).
    /// In the Lost event of a peer that announced a move: the channel it moved to.
    uint8_t channel = 0;
    /// `channel` differs from ours. A peer we hear stating another channel
    /// leaks in from an adjacent one, and our frames reach it unreliably, if
    /// at all; one lost to a move went where we can't hear it, e.g. because
    /// our access point keeps us here (ESP-NOW only reaches one channel).
    /// Follows our own channel, without an event when that changes.
    bool otherChannel = false;
    /// Its channel is fixed (by an access point, or by configuration): other
    /// nodes follow it when it moves (see ChannelFollower).
    bool anchor = false;
    /// Its clock is the network time: it acts as the time reference (see TimeSync).
    bool timeReference = false;
    /// It offers to become the time reference when none is heard (TimeRole::Candidate).
    bool timeCandidate = false;
    /// It is synchronized to the network time (or is the reference).
    bool timeSynced = false;
    /// Its announcements are authenticated with the installation key (see Security).
    bool authenticated = false;
};

enum class PeerEvent : uint8_t {
    Found,    ///< First announcement from this peer.
    Updated,  ///< Its name, metadata or frame size changed.
    Lost,     ///< Said goodbye, or not heard for DiscoveryConfig::peerTimeoutMs.
};

using PeerHandler = std::function<void(PeerEvent, const PeerInfo&)>;
/// A peer announced that it is moving to `channel`. Called after its Lost
/// event, with the peer as it was before: `PeerInfo::channel` and
/// `otherChannel` say where it left from.
using MoveHandler = std::function<void(const PeerInfo&, uint8_t channel)>;

struct DiscoveryConfig {
    /// Human-readable name announced to others (at most 32 bytes).
    std::string name;
    /// Application data announced to others (at most 160 bytes), e.g. a role or
    /// service list. Peers can filter on it.
    std::vector<uint8_t> metadata;
    /// Periodic announcement interval; 0 announces only on start, on discover()
    /// and in reply to other nodes' queries.
    uint32_t announceIntervalMs = 2000;
    /// A peer is reported lost after this long without being heard: no
    /// announcement, and no message or ack accepted from it (see PeerInfo::lastSeenMs).
    uint32_t peerTimeoutMs = 7000;
    /// Replies to a query are delayed randomly by up to this much to avoid collisions.
    uint32_t replyJitterMs = 50;
    /// Peers tracked at most. When full, a new one replaces (and reports lost)
    /// a peer not heard for 1.5 announcement intervals, the one heard least
    /// recently first; an authenticated peer only gives way to another.
    uint8_t maxPeers = 20;
};

/// Peer discovery over broadcast announcements on kDiscoveryPort.
///
/// Platform-independent: runs on an Engine, driven by tick(). Every node
/// announces itself periodically; a query (discover(), sent automatically by
/// start()) makes every listening node announce itself promptly.
class Discovery : private PeerLimits {
public:
    static constexpr size_t kMaxName = 32;
    static constexpr size_t kMaxMetadata = 160;

    /// `random` supplies jitter; `localMaxFrameSize` is announced to peers.
    Discovery(Engine& engine, const DiscoveryConfig& config, uint16_t localMaxFrameSize,
              std::function<uint32_t()> random);
    ~Discovery();

    Discovery(const Discovery&) = delete;
    Discovery& operator=(const Discovery&) = delete;

    /// Starts listening and sends a query.
    void start(uint32_t nowMs);
    /// Sends a goodbye and forgets all peers (no Lost events).
    void stop(uint32_t nowMs);
    /// Tells peers we are about to switch to `channel`; they report us lost
    /// and may follow (see ChannelFollower). Sent a few times since broadcast
    /// is not acknowledged.
    bool announceMove(uint8_t channel, uint32_t nowMs);
    /// Asks every node in range to announce itself.
    void discover(uint32_t nowMs);
    void tick(uint32_t nowMs);
    /// Adds when tick() has work next (announcements, replies, peers going quiet).
    void nextTick(Deadline& d) const;

    void setMetadata(const uint8_t* data, size_t len, uint32_t nowMs);
    /// What this node announces about its radio; announced right away when it changes.
    void setChannelInfo(uint8_t channel, bool anchor, uint32_t nowMs);
    /// We switched to `channel` ourselves (ChannelFollower): announces it at
    /// once, asking who is there, rather than the channel we left until the
    /// owner's next setChannelInfo(). The anchor flag stays as it was.
    void arrived(uint8_t channel, uint32_t nowMs);
    /// The channel this node announces as its own; 0 before it is known.
    uint8_t channel() const { return channel_; }
    void setTimeReference(bool reference, uint32_t nowMs);
    /// What this node announces about network time (see TimeSync), with the
    /// next announcement.
    void setTimeState(bool reference, bool candidate, bool synced);
    /// The device id to announce (our station MAC) while we send from another
    /// address; none (Mac()) while we send from it.
    void setDeviceId(const Mac& id);
    void onPeerEvent(PeerHandler handler) { handler_.set(std::move(handler)); }
    void onPeerMoved(MoveHandler handler) { moveHandler_.set(std::move(handler)); }

    /// A copy of the peers tracked.
    std::vector<PeerInfo> peers() const;
    /// Calls `f(const PeerInfo&)` for each peer tracked, without copying. `f`
    /// must not change discovery.
    template <typename F>
    void forEachPeer(F f) const {
        for (size_t i = 0; i < peers_.size(); ++i) f(peers_[i]);
    }
    const PeerInfo* find(const Mac& mac) const;
    /// The peer whose device id is `id` (see PeerInfo::deviceId).
    const PeerInfo* findDevice(const Mac& id) const;
    size_t maxMessageSize(const Mac& peer) const override;

    /// A parsed announcement payload (as carried on kDiscoveryPort).
    struct Announcement {
        uint8_t flags = 0;
        uint16_t maxFrameSize = 0;
        std::string name;
        const char* nameData = nullptr;  ///< The name in the payload, `nameLen` bytes.
        size_t nameLen = 0;
        const uint8_t* metadata = nullptr;
        size_t metadataLen = 0;
        uint8_t channel = 0;  ///< 0 when the sender does not say.
        uint8_t extFlags = 0;
        uint8_t moveTo = 0;   ///< Channel of a moving notice, else 0.
        uint32_t maxMessageSize = 0;  ///< 0 when the sender does not say.
        bool hasDeviceId = false;     ///< The sender says its device id (kExtDeviceId).
        Mac deviceId = Mac();
    };
    static bool parse(const uint8_t* data, size_t len, Announcement& out);
    /// parse() without copying the name (left empty: see nameData), which may take heap.
    static bool view(const uint8_t* data, size_t len, Announcement& out);
    static bool parseAnnouncement(const uint8_t* data, size_t len, std::string& name, uint16_t& maxFrameSize);

private:
    enum Flags : uint8_t { kQuery = 0x01, kReply = 0x02, kGoodbye = 0x04, kMoving = 0x08 };
    enum ExtFlags : uint8_t {
        kExtAnchor = 0x01,
        kExtTimeReference = 0x02,
        kExtMaxMessage = 0x04,
        kExtTimeCandidate = 0x08,
        kExtTimeSynced = 0x10,
        kExtDeviceId = 0x20,
    };

    void handle(const Message& m);
    void heard(const Mac& src, bool authenticated, uint32_t now);
    bool otherChannel(uint8_t channel) const { return channel != 0 && channel_ != 0 && channel != channel_; }
    bool announce(uint8_t flags, uint8_t moveTo = 0);
    void emit(PeerEvent event, const PeerInfo& peer);

    Engine& engine_;
    DiscoveryConfig config_;
    uint16_t localMaxFrameSize_;
    std::function<uint32_t()> random_;
    Callback<void(PeerEvent, const PeerInfo&)> handler_;
    Callback<void(const PeerInfo&, uint8_t)> moveHandler_;
    Table<PeerInfo> peers_;  // memory per peer heard, not reserved for maxPeers
    uint8_t channel_ = 0;
    uint8_t extFlags_ = 0;
    Mac deviceId_ = Mac();  // with kExtDeviceId
    uint32_t now_ = 0;
    uint32_t nextAnnounce_ = 0;
    uint32_t replyAt_ = 0;
    uint32_t retryAt_ = 0;
    bool replyDue_ = false;
    bool queryDue_ = false;
    bool announceDue_ = false;
    bool retryPending_ = false;
    bool running_ = false;
};

}  // namespace nowtp
