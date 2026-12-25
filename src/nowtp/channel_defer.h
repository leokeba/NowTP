// NowTP - channel-set deferral window
// SPDX-License-Identifier: MIT
#pragma once

#include <stdint.h>

namespace nowtp {

// How long a deferred channel set waits for the driver to be quiet since the
// last Wi-Fi event, and how long a refusal of a channel set keeps blocking
// later sets. The window has to outlast a join: the application's join
// resolves in ~20 s (connect, or its soft-AP fallback), and then the deferred
// set is dropped because the network fixed the channel — so the probe only
// ever reaches an idle station. The first guess, 5 s, probed mid-join and was
// refused (and could break the join).
constexpr uint32_t kChannelDeferQuietMs = 30000;

/// Whether a channel set refused at `refusedAtMs` still blocks a set at
/// `nowMs`: the refusal counts for kChannelDeferQuietMs after it, so a
/// refusal during a plain scan expires instead of waiting for a station
/// event. The signed difference keeps the test correct when the wrapping
/// uint32_t ms clock passes through zero between refusal and now.
inline bool channelRefusalActive(bool refused, uint32_t nowMs, uint32_t refusedAtMs) {
    return refused && static_cast<int32_t>(nowMs - refusedAtMs) < static_cast<int32_t>(kChannelDeferQuietMs);
}

}  // namespace nowtp
