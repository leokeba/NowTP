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

/// Whether what happened at `atMs` (a Wi-Fi event, a refusal) still holds
/// channel sets back at `nowMs`: for kChannelDeferQuietMs after it. The age is
/// unsigned: these times are not refreshed, and a signed one would turn
/// negative, so recent, for weeks once it passes 2^31 ms. An event another
/// task stamped just after the caller read the clock is recent too.
inline bool channelHeld(uint32_t nowMs, uint32_t atMs) {
    return nowMs - atMs < kChannelDeferQuietMs || atMs - nowMs < kChannelDeferQuietMs;
}

/// Whether a channel set refused at `refusedAtMs` still blocks a set at
/// `nowMs`: the refusal counts for kChannelDeferQuietMs after it, so a
/// refusal during a plain scan expires instead of waiting for a station
/// event.
inline bool channelRefusalActive(bool refused, uint32_t nowMs, uint32_t refusedAtMs) {
    return refused && channelHeld(nowMs, refusedAtMs);
}

}  // namespace nowtp
