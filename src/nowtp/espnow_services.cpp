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

