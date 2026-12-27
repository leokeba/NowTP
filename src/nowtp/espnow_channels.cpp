// NowTP - EspNowTransport channel following
// SPDX-License-Identifier: MIT
#if defined(ESP_PLATFORM)

#include "espnow_transport.h"
#include "espnow_internal.h"
#include "features.h"

#include <string.h>

#include <algorithm>

#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_idf_version.h"
#include "esp_log.h"
#include "esp_now.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "nvs.h"
#include "nvs_flash.h"
#if ESP_IDF_VERSION_MAJOR >= 5
#include "esp_random.h"
#else
#include "esp_system.h"
#endif

// On Arduino, Wi-Fi is brought up through the WiFi library (part of the ESP32
// core) so that its own state stays consistent if the sketch uses WiFi later.
#if defined(ARDUINO)
#include <WiFi.h>
#define NOWTP_ARDUINO_WIFI 1
#endif

// Per-peer ESP-NOW rates arrived in ESP-IDF 5.1; before that one global rate.
#if ESP_IDF_VERSION >= ESP_IDF_VERSION_VAL(5, 1, 0)
#define NOWTP_PER_PEER_RATE 1
#endif

namespace nowtp {

using namespace espnow_detail;

// ---------------------------------------------------------------------------
// Channels (NowTP task, lock held, unless noted)

namespace {
// A station's own scan visits other channels briefly; only a channel that
// stays is a move.
constexpr uint32_t kChannelSettleMs = 600;
}  // namespace

void EspNowTransport::pollChannel(uint32_t now) {
    if (static_cast<int32_t>(now - lastChannelPoll_) < static_cast<int32_t>(kChannelPollMs)) return;
    lastChannelPoll_ = now;
    followInterface();  // also without Wi-Fi events
    bool fixed = channelFixed();
    if (discovery_) discovery_->setChannelInfo(radio_.channel, config_.channel.anchor || fixed, now);
    // The deferred begin-time set: dropped when the network being joined fixed
    // the channel, applied once the driver has been quiet since the last Wi-Fi
    // event (an idle station, no join under way). A probe the driver refuses
    // re-defers: the station is joining, and an active refusal stops the calls
    // (channelRefusalActive) until its state changes or the refusal expires.
    if (deferredChannel_ != 0) {
        if (radio_.stationConnected || radio_.softApActive) {
            deferredChannel_ = 0;
        } else if (!channelRefusalActive(joining_.load(), now, refusedAtMs_.load()) &&
                   !channelHeld(now, lastWifiEventMs_.load())) {
            uint8_t ch = deferredChannel_;
            deferredChannel_ = 0;
            if (setChannel(ch) != Status::Ok) deferredChannel_ = ch;
        }
    }
    if (kDiagnostics && diagnostics_ && diagnostics_->busy()) {
        pendingChannel_ = 0;  // deep discovery is visiting other channels
        return;
    }
    uint8_t ch = channel();
    if (ch == 0 || ch == radio_.channel) {
        pendingChannel_ = 0;
        return;
    }
    if (ch != pendingChannel_) {
        pendingChannel_ = ch;
        pendingChannelSince_ = now;
        return;
    }
    if (static_cast<int32_t>(now - pendingChannelSince_) < static_cast<int32_t>(kChannelSettleMs)) return;
    adoptChannel(ch, fixed, now);
}

void EspNowTransport::adoptChannel(uint8_t ch, bool fixed, uint32_t now) {
    pendingChannel_ = 0;
    ESP_LOGI(kTag, "channel changed from %u to %u%s", radio_.channel, ch,
             fixed ? " (set by the access point)" : "");
    radio_.channel = ch;
    wifi_mode_t mode = WIFI_MODE_NULL;
    esp_wifi_get_mode(&mode);
    radio_.softApActive = mode == WIFI_MODE_AP || mode == WIFI_MODE_APSTA;
    radio_.stationConnected = (mode == WIFI_MODE_STA || mode == WIFI_MODE_APSTA) && stationConnected();
    if (discovery_) discovery_->setChannelInfo(ch, config_.channel.anchor || fixed, now);
    if (follower_) follower_->onChannelChanged(ch, now);
    channelChanged(ch);
}

// The station connected, disconnected or followed its access point to another
// channel. A roam can't be announced where it would help, on the channel left
// behind: by the time it is known, the station is gone (announceChannelChange()
// is for moves the application plans). So peers learn what they can at once,
// instead of at the next channel check, by when a roaming station may have
// left. On a disconnect, still on the old channel, we are no longer an anchor:
// followers start searching after ChannelConfig::searchAfterMs, rather than
// once they lose us. On the new channel, we announce ourselves without
// waiting for the channel to settle, so that searching followers find us.
void EspNowTransport::stationChanged(uint32_t now) {
    joining_ = false;  // the station's state changed: the driver may be called again
    uint8_t home = homeChannel_.exchange(0);
    bool fixed = channelFixed();
    radio_.stationConnected = stationConnected();
    if (kDiagnostics && diagnostics_ && diagnostics_->busy()) return;  // deep discovery is visiting other channels
    if (home != 0 && home != radio_.channel && channel() == home) {
        adoptChannel(home, fixed, now);
        return;
    }
    if (discovery_) discovery_->setChannelInfo(radio_.channel, config_.channel.anchor || fixed, now);
}

Status EspNowTransport::appTaskReady() const {
    if (!started_) return Status::InvalidState;
    if (task_ && xTaskGetCurrentTaskHandle() == task_) return Status::InvalidState;  // would deadlock
    return Status::Ok;
}

// Application task: queue the notice, then give it time to leave on this channel.
Status EspNowTransport::sendMoveNotice(uint8_t ch) {
    Status st = appTaskReady();
    if (st != Status::Ok) return st;
    if (ch < 1 || ch > 14) return Status::InvalidArgument;
    if (!discovery_) return Status::InvalidState;
    lock();
    bool queued = discovery_->announceMove(ch, nowMs());
    unlock();
    if (!queued) return Status::QueueFull;
    for (int i = 0; i < 150 && engine_->pendingMessages() > 0; ++i) {
        if (task_) {
            vTaskDelay(pdMS_TO_TICKS(2));
        } else {
            processEvents(pdMS_TO_TICKS(2));
        }
    }
    return Status::Ok;
}

Status EspNowTransport::moveToChannel(uint8_t ch) {
    Status st = appTaskReady();
    if (st != Status::Ok) return st;
    if (channelFixed()) return Status::InvalidState;
    if (ch == channel()) return Status::Ok;
    // Before the notice: the peers would go, and we would stay.
    if (channelSetHeld()) return Status::LinkError;
    if (discovery_) {
        st = sendMoveNotice(ch);
        if (st != Status::Ok) return st;
    }
    st = setChannel(ch);
    if (st != Status::Ok) return st;
    lock();
    if (discovery_) discovery_->setChannelInfo(ch, config_.channel.anchor, nowMs());
    if (follower_) follower_->onChannelChanged(ch, nowMs());  // and ask who is there
    unlock();
    return Status::Ok;
}

Status EspNowTransport::announceChannelChange(uint8_t ch) {
    return sendMoveNotice(ch);
}

Status EspNowTransport::searchChannels() {
    if (!started_ || !follower_) return Status::InvalidState;
    Locked locked(*this);
    return follower_->search(nowMs());
}

Status EspNowTransport::sweepChannels() {
    if (!started_ || !follower_) return Status::InvalidState;
    Locked locked(*this);
    return follower_->sweep(nowMs());
}

bool EspNowTransport::searchingChannels() const {
    if (!started_ || !follower_) return false;
    Locked locked(*this, false);
    return follower_->searching();
}

bool EspNowTransport::sweepingChannels() const {
    if (!started_ || !follower_) return false;
    Locked locked(*this, false);
    return follower_->sweeping();
}

ChannelSweep EspNowTransport::channelSweep() const {
    ChannelSweep out;
    if (!started_ || !follower_) return out;
    Locked locked(*this, false);
    const ChannelSweep& last = follower_->lastSweep();
    if (heap::fits(last.nodes.size() * sizeof(SweptNode))) {
        out = last;
    } else {
        out.sequence = last.sequence;
        out.startedMs = last.startedMs;
        out.finishedMs = last.finishedMs;
        out.running = last.running;
        out.complete = last.complete;
        out.channel = last.channel;
    }
    return out;
}

Status EspNowTransport::pinChannel(uint8_t ch) {
    if (!started_ || !follower_) return Status::InvalidState;
    if (ch > 14) return Status::InvalidArgument;
    Locked locked(*this);
    uint32_t now = nowMs();
    Status st = follower_->pin(ch, now);
    if (st == Status::Ok) discovery_->setChannelInfo(radio_.channel, config_.channel.anchor || channelFixed(), now);
    return st;
}

Status EspNowTransport::followChannels() {
    if (!started_ || !follower_) return Status::InvalidState;
    Locked locked(*this);
    follower_->unpin(nowMs());
    return Status::Ok;
}

uint8_t EspNowTransport::pinnedChannel() const {
    if (!started_ || !follower_) return 0;
    Locked locked(*this, false);
    return follower_->pinned();
}

Status EspNowTransport::followPeer(const Mac& peer) {
    if (!started_ || !follower_) return Status::InvalidState;
    Locked locked(*this);
    follower_->setLeader(peer, nowMs());
    return Status::Ok;
}

Status EspNowTransport::unfollowPeer() {
    if (!started_ || !follower_) return Status::InvalidState;
    Locked locked(*this);
    follower_->clearLeader();
    return Status::Ok;
}

Mac EspNowTransport::followedPeer() const {
    if (!started_ || !follower_) return Mac();
    Locked locked(*this, false);
    return follower_->hasLeader() ? follower_->leader() : Mac();
}

void EspNowTransport::onChannelChange(std::function<void(uint8_t channel)> handler) {
    if (started_) lock();
    channelHandler_.set(std::move(handler));
    if (started_) unlock();
}

}  // namespace nowtp

#endif  // ESP_PLATFORM
