// NowTP - shared helpers for the ESP-NOW transport translation units
// SPDX-License-Identifier: MIT
#pragma once

#if defined(ESP_PLATFORM)

#include "channel_defer.h"
#include "features.h"

#include "esp_timer.h"

namespace nowtp {
namespace espnow_detail {

// Log tag for the transport and its service wrappers.
constexpr const char* kTag = "nowtp";

// NVS namespace and key for the persisted installation key.
constexpr const char* kNvsNamespace = "nowtp";
constexpr const char* kNvsKey = "key";

// Each use of a service a build leaves out is behind one of these constants,
// so the compiler drops it with the service's code.
constexpr bool kStreams = NOWTP_STREAMS != 0;
constexpr bool kTimeSync = NOWTP_TIMESYNC != 0;
constexpr bool kSecurity = NOWTP_SECURITY != 0;
constexpr bool kDiagnostics = NOWTP_DIAGNOSTICS != 0;

// Power found to work by the automatic fallback or optimize(); kept for the
// boot. Defined once in espnow_transport.cpp.
extern float s_learnedCeilingDbm;

template <class T>
inline void destroyService(T* service) {
    delete service;
}

inline uint32_t nowMs() {
    return static_cast<uint32_t>(esp_timer_get_time() / 1000);
}

// Channel polling. The quiet window (kChannelDeferQuietMs, in
// channel_defer.h) is how long a deferred channel set waits for the driver to
// be quiet since the last Wi-Fi event, and how long a refusal blocks later
// sets: a join (scan and association) is silent, the driver refuses
// esp_wifi_set_channel during it, and a set that lands between attempts locks
// the radio to the wrong channel mid-join.
constexpr uint32_t kChannelPollMs = 250;

}  // namespace espnow_detail
}  // namespace nowtp

#endif  // ESP_PLATFORM
