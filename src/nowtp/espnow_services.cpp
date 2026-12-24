// NowTP - EspNowTransport service wrappers (security, time, streams, diagnostics)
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
// Security

void EspNowTransport::storeKey(const std::vector<uint8_t>& key) {
    nvs_handle_t h;
    esp_err_t err = nvs_open(kNvsNamespace, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGW(kTag, "cannot store the installation key: nvs_open: %s", esp_err_to_name(err));
        return;
    }
    err = key.empty() ? nvs_erase_key(h, kNvsKey) : nvs_set_blob(h, kNvsKey, key.data(), key.size());
    if (err == ESP_OK || err == ESP_ERR_NVS_NOT_FOUND) err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK) ESP_LOGW(kTag, "storing the installation key: %s", esp_err_to_name(err));
}

Status EspNowTransport::setSecurityKey(const void* key, size_t len) {
    if (!started_ || !kSecurity) return Status::InvalidState;
    if (len < Security::kMinKey || len > Security::kMaxKey || !key) return Status::InvalidArgument;
    Status st = security_->setKey(static_cast<const uint8_t*>(key), len);
    if (st == Status::Ok && config_.persistSecurityKey) {
        const uint8_t* k = static_cast<const uint8_t*>(key);
        storeKey(std::vector<uint8_t>(k, k + len));
    }
    return st;
}

Status EspNowTransport::forgetSecurityKey() {
    if (!started_ || !kSecurity) return Status::InvalidState;
    security_->setKey(nullptr, 0);
    if (config_.persistSecurityKey) storeKey(std::vector<uint8_t>());
    return Status::Ok;
}

bool EspNowTransport::secured() const {
    if (!started_ || !kSecurity) return false;
    Locked locked(*this, false);
    return security_->enabled();
}

Status EspNowTransport::acceptPairing(uint32_t timeoutMs, Mac* joined) {
    if (!kSecurity) return Status::InvalidState;
    Status st = appTaskReady();
    return st == Status::Ok ? security_->acceptPairing(timeoutMs, joined) : st;
}

Status EspNowTransport::pair(uint32_t timeoutMs, Mac* member) {
    if (!kSecurity) return Status::InvalidState;
    Status st = appTaskReady();
    return st == Status::Ok ? security_->pair(timeoutMs, member) : st;
}

// ---------------------------------------------------------------------------
// Network time

Status EspNowTransport::serveTimeSync(TimeSync* core, std::function<void()> wake) {
    if (!kTimeSync || started_) return Status::InvalidState;
    if (!core) {
        externalTime_ = nullptr;
        return Status::Ok;
    }
    if (!timeCarrier_) {
        timeCarrier_ = Service<EngineTimeCarrier>(new EngineTimeCarrier(), destroyService<EngineTimeCarrier>);
        timeGuard_.reset(new TimeGuard(*this));
    }
    if (!timeCarrier_->setQueued(std::move(wake))) return Status::NoMemory;
    timeCarrier_->setGuard(timeGuard_.get());
    timeCarrier_->setClock([] { return nowMs(); });
    timeCarrier_->setDeviceIds(true);
    Status st = core->addCarrier(*timeCarrier_);
    if (st != Status::Ok) return st;
    externalTime_ = core;
    return Status::Ok;
}

// The engine is about to go: the carrier lets go of it, once no call from
// the TimeSync's task is under way. Its offers go with its next poll().
void EspNowTransport::detachTimeCarrier() {
    if (!kTimeSync || !timeAttached_.exchange(false)) return;
    while (timeUsers_.load() != 0) vTaskDelay(1);
    lock();
    timeCarrier_->attach(nullptr, nullptr);
    timeCarrier_->setDiscovery(nullptr);
    unlock();
}

Mac EspNowTransport::announcedDeviceId() const {
    if (interface_ == WIFI_IF_STA) return Mac();
    Mac sta;
    if (esp_wifi_get_mac(WIFI_IF_STA, sta.bytes) != ESP_OK) {
        // Not readable in this mode: the soft-AP's MAC is the station's + 1.
        sta = localMac();
        for (int i = 5; i >= 0 && sta.bytes[i]-- == 0; --i) {
        }
    }
    return sta == localMac() ? Mac() : sta;
}

uint64_t EspNowTransport::networkTimeUs() const {
    uint64_t local = static_cast<uint64_t>(esp_timer_get_time());
    if (kTimeSync && externalTime_) return externalTime_->toNetwork(local);
    if (!started_ || !kTimeSync || !timeSync_) return local;
    Locked locked(*this, false);
    return timeSync_->toNetwork(local);
}

int64_t EspNowTransport::localTimeUs(uint64_t networkUs) const {
    if (kTimeSync && externalTime_) return static_cast<int64_t>(externalTime_->toLocal(networkUs));
    if (!started_ || !kTimeSync || !timeSync_) return static_cast<int64_t>(networkUs);
    Locked locked(*this, false);
    return static_cast<int64_t>(timeSync_->toLocal(networkUs));
}

TimeSyncStatus EspNowTransport::timeSyncStatus() const {
    if (kTimeSync && externalTime_) {
        // What any task may read; the rest is core's (its status()).
        TimeSyncStatus s;
        s.role = externalTime_->role();
        s.synced = externalTime_->synced();
        s.isReference = externalTime_->isReference();
        uint64_t local = static_cast<uint64_t>(esp_timer_get_time());
        s.offsetUs = static_cast<int64_t>(externalTime_->toNetwork(local) - local);
        return s;
    }
    if (!started_ || !kTimeSync || !timeSync_) {
        TimeSyncStatus s;
        s.role = !config_.enableTimeSync     ? TimeRole::Off
                 : config_.timeSync.reference ? TimeRole::Reference
                                              : config_.timeSync.role;
        return s;
    }
    Locked locked(*this, false);
    return timeSync_->status();
}

Status EspNowTransport::setTimeRole(TimeRole role) {
    if (!kTimeSync || !config_.enableTimeSync || externalTime_) return Status::InvalidState;
    if (!started_) {
        config_.timeSync.role = role;
        config_.timeSync.reference = false;
        return Status::Ok;
    }
    Locked locked(*this);
    config_.timeSync.role = role;
    config_.timeSync.reference = false;
    timeSync_->setRole(role, nowMs());
    return Status::Ok;
}

Status EspNowTransport::setTimeReference(const Mac& peer) {
    if (!started_ || !kTimeSync || !timeSync_) return Status::InvalidState;
    Locked locked(*this);
    timeSync_->setReference(peer, nowMs());
    return Status::Ok;
}

Status EspNowTransport::clearTimeReference() {
    if (!started_ || !kTimeSync || !timeSync_) return Status::InvalidState;
    Locked locked(*this);
    timeSync_->clearReference(nowMs());
    return Status::Ok;
}

Status EspNowTransport::setTimeSyncInterval(uint32_t ms) {
    if (!kTimeSync || !config_.enableTimeSync || externalTime_) return Status::InvalidState;
    if (!started_) {
        config_.timeSync.intervalMs = ms;
        return Status::Ok;
    }
    Locked locked(*this);
    config_.timeSync.intervalMs = ms;
    timeSync_->setInterval(ms);
    return Status::Ok;
}

// ---------------------------------------------------------------------------
// Streams

Status EspNowTransport::sendStream(const Mac& dst, uint32_t size, StreamReader read, StreamDone done,
                                   const StreamOptions& options, uint32_t* id) {
    if (!started_ || !kStreams || !streams_) return Status::InvalidState;
    if (!config_.autoAddPeers && !esp_now_is_peer_exist(dst.bytes)) return Status::LinkError;
    Locked locked(*this);
    return streams_->send(dst, size, std::move(read), std::move(done), options, nowMs(), id);
}

Status EspNowTransport::cancelStream(uint32_t id) {
    if (!started_ || !kStreams || !streams_) return Status::InvalidState;
    Locked locked(*this);
    return streams_->cancel(id, nowMs());
}

void EspNowTransport::onStream(StreamAcceptor acceptor) {
    if (started_) lock();
    streamAcceptor_ = acceptor;
    if (kStreams && streams_) streams_->onIncoming(std::move(acceptor));
    if (started_) unlock();
}

// ---------------------------------------------------------------------------
// Diagnostics API

Status EspNowTransport::diagnosticsReady() const {
    if (!started_ || !kDiagnostics || !diagnostics_) return Status::InvalidState;
    if (task_ && xTaskGetCurrentTaskHandle() == task_) return Status::InvalidState;  // would deadlock
    return Status::Ok;
}

Status EspNowTransport::ping(const Mac& peer, float* requestPowerDbm, float* replyPowerDbm) {
    if (!kDiagnostics) return Status::InvalidState;
    Status st = diagnosticsReady();
    return st == Status::Ok ? diagnostics_->ping(peer, requestPowerDbm, replyPowerDbm) : st;
}

Status EspNowTransport::measureLink(const Mac& peer, const std::vector<ProbeStep>& steps, uint8_t framesPerStep,
                                   std::vector<ProbeResult>* forward, std::vector<ProbeResult>* reverse) {
    if (!kDiagnostics) return Status::InvalidState;
    Status st = diagnosticsReady();
    return st == Status::Ok ? diagnostics_->measure(peer, steps, framesPerStep, forward, reverse) : st;
}

Status EspNowTransport::diagnose(const Mac& peer, LinkDiagnosis& out) {
    if (!kDiagnostics) return Status::InvalidState;
    Status st = diagnosticsReady();
    return st == Status::Ok ? diagnostics_->diagnose(peer, out) : st;
}

Status EspNowTransport::optimizeLink(const Mac& peer, LinkProfile& out, const OptimizeOptions& options,
                                     const LinkDiagnosis* known) {
    if (!kDiagnostics) return Status::InvalidState;
    Status st = diagnosticsReady();
    if (st != Status::Ok) return st;
    st = diagnostics_->optimize(peer, options, out, known);
    if (st == Status::Ok && out.applied && out.txPowerDbm < txPowerLimit() - 0.01f &&
        (s_learnedCeilingDbm == 0 || out.txPowerDbm < s_learnedCeilingDbm)) {
        s_learnedCeilingDbm = out.txPowerDbm;
    }
    return st;
}

Status EspNowTransport::optimizeAll(std::vector<LinkProfile>& out, const OptimizeOptions& options) {
    out.clear();
    if (!kDiagnostics) return Status::InvalidState;
    Status st = diagnosticsReady();
    if (st != Status::Ok) return st;
    std::vector<PeerInfo> list = peers();
    if (list.empty()) return Status::InvalidState;  // needs discovery and at least one peer
    float power = 0;
    for (const PeerInfo& p : list) {
        LinkProfile profile;
        if (optimizeLink(p.mac, profile, options) == Status::Ok) {
            if (profile.applied) power = power == 0 ? profile.txPowerDbm : std::min(power, profile.txPowerDbm);
            out.push_back(profile);
        }
    }
    // Power is shared by all links: settle on what works for every peer.
    if (options.apply && power > 0) setTxPower(power);
    return out.empty() ? Status::Timeout : Status::Ok;
}

Status EspNowTransport::deepDiscover(DeepDiscoveryReport& out, const DeepDiscoveryOptions& options) {
    if (!kDiagnostics) return Status::InvalidState;
    Status st = diagnosticsReady();
    return st == Status::Ok ? diagnostics_->deepDiscover(options, out) : st;
}

}  // namespace nowtp

#endif  // ESP_PLATFORM
