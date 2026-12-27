# NowTP

**Reliable, arbitrary-length messaging over ESP-NOW for Arduino and ESP-IDF.**

ESP-NOW sends single frames of up to 250 bytes (1470 with ESP-NOW v2), with no ordering, no reassembly, and only frame-level acknowledgement. NowTP is a small transport layer on top of it, playing the role TCP and UDP play on top of IP:

- **Messages of any size** up to a configurable limit. They are split into fragments and reassembled, and every multi-frame message carries a CRC-32.
- **Ports.** Independent parts of an application share the radio, even though ESP-NOW allows only one receive callback per device.
- **Three delivery modes, chosen per message:**
  - *unreliable*: works for broadcast and unicast.
  - *reliable*: unicast only. Only the missing fragments are retransmitted, and the receiver suppresses duplicates.
  - *latest-only*: a newer message replaces older ones that are still queued or half received. Use it for state where stale data is worse than no data.
- **Non-blocking sends.** Each message gets a completion callback. `sendAndWait()` is available when blocking is easier.
- **Paced by the radio.** The next frame goes out when the driver reports the previous one sent, instead of after a fixed delay.
- **Peer discovery.** Nodes announce a name and app metadata, and report peers as they are found, change or are lost. Discovered peers get the largest frame size both sides support.
- **Works with any Wi-Fi state.** `begin()` brings Wi-Fi up if nothing has, and otherwise adapts to the application's setup: a station (connected or not), a soft-AP, or both.
- **Diagnostics and tuning built in.**
  - Nodes measure each link in both directions and find each board's working transmit power, for 802.11b and OFDM separately.
  - They report what limits a link, and pick and apply the fastest reliable rate and power on both ends.
  - Deep discovery finds nodes that can't talk to us yet: another channel, network ID, protocol version, Long Range only, or a one-way link.
  - A board whose supply can't sustain full transmit power is detected, and its power lowered, automatically.
- **Channel following.** Nodes stay on their master's channel. When the master's station roams to another access point, or the application moves the network, the other nodes follow it or search the channels for it.
- **Authenticated messages and pairing.** With an installation key, every message is authenticated and protected against replays. A new node gets the key by pairing during a short window (X25519 key exchange, with an optional pairing code). The key is kept in NVS.
- **Network time.** Every node estimates the reference node's clock to well under a millisecond. A master can say "start at T", and all nodes start together.
- **Streams.** Transfers of any size, such as firmware images for OTA updates of nodes that only speak ESP-NOW. Data is pulled from a reader and pushed into a sink chunk by chunk, so the transfer is never held in memory.
- **Radio settings with safe defaults.** Transmit power, PHY rate (1 Mbps up to 65 Mbps, plus Espressif Long Range), and the country code, all set per node or per peer. The defaults are what every ESP-NOW device understands. Settings changed on the application's Wi-Fi are restored on `end()`.
- **Bounded memory.** Queue sizes, message size and reassembly memory are all configurable.
- **Callbacks never run in the Wi-Fi driver task.** They run in a NowTP task, or inside `poll()` from your loop.
- **Testable on your computer.** The protocol core has no platform dependencies and is tested on a desktop machine against a simulated lossy radio.

> **Status:** early (0.5). The wire format and API may still change before 1.0.

## Quick start (Arduino)

```cpp
#include <NowTP.h>

nowtp::EspNowTransport transport;

void setup() {
    Serial.begin(115200);
    transport.listen(1, [](const nowtp::Message& m) {
        Serial.printf("got %u bytes on port %u\n", (unsigned)m.len, m.port);
    });
    transport.begin();  // starts Wi-Fi if the sketch has not
}

void loop() {
    static uint8_t big[3000];
    transport.send(nowtp::Mac::broadcast(), 1, big, sizeof(big));
    delay(1000);
}
```

Reliable unicast, with a completion callback:

```cpp
nowtp::SendOptions opts;
opts.reliable = true;
transport.send(peerMac, 2, data, len, opts, [](nowtp::Status s) {
    Serial.printf("delivery: %s\n", nowtp::toString(s));
});

// or, blocking (not from inside a NowTP callback):
nowtp::Status s = transport.sendAndWait(peerMac, 2, data, len, opts);
```

Finding peers:

```cpp
nowtp::EspNowConfig config;
config.enableDiscovery = true;
config.discovery.name = "kitchen-sensor";
transport.onPeerEvent([](nowtp::PeerEvent e, const nowtp::PeerInfo& p) {
    if (e == nowtp::PeerEvent::Found) Serial.printf("found %s\n", p.name.c_str());
});
transport.begin(config);
```

More sketches are in [examples/arduino](examples/arduino):

- [Broadcast](examples/arduino/Broadcast/Broadcast.ino)
- [Discovery](examples/arduino/Discovery/Discovery.ino)
- [ReliableUnicast](examples/arduino/ReliableUnicast/ReliableUnicast.ino): two boards that find each other and exchange reliable messages
- [LatestOnly](examples/arduino/LatestOnly/LatestOnly.ino), which also shows `poll()` mode
- [RadioSettings](examples/arduino/RadioSettings/RadioSettings.ino): a faster unicast rate, a power cap and Long Range
- [Diagnostics](examples/arduino/Diagnostics/Diagnostics.ino): diagnose and tune a link, then look for incompatible nodes
- [ChannelFollow](examples/arduino/ChannelFollow/ChannelFollow.ino): nodes that find and follow a master connected to a Wi-Fi network
- [SecurePairing](examples/arduino/SecurePairing/SecurePairing.ino): authenticated messages, and pairing on a button press
- [SyncedStart](examples/arduino/SyncedStart/SyncedStart.ino): every node toggles its LED at the same instant of network time
- [FirmwareUpdate](examples/arduino/FirmwareUpdate/FirmwareUpdate.ino): stream a node's own firmware to its peers, which install it

## ESP-IDF

NowTP is an ESP-IDF component. You can add it in any of these ways:

- Clone or add it as a submodule under your project's `components/` directory.
- Point `EXTRA_COMPONENT_DIRS` at a checkout.
- Use the component manager, in your `main/idf_component.yml`:

  ```yaml
  dependencies:
    nowtp:
      git: https://github.com/leokeba/NowTP.git
      version: main
  ```

See [examples/idf/reliable_echo](examples/idf/reliable_echo).

## Concepts

### Radio setup

`begin()` adapts to whatever the application has done with Wi-Fi:

| Wi-Fi state before `begin()` | What NowTP does | Undone by `end()` |
|---|---|---|
| Nothing set up | Initializes and starts a station on `radio.channel` (default 1). On ESP-IDF it also creates the default event loop and initializes NVS if the app hasn't. On Arduino it calls `WiFi.mode(WIFI_STA)`. | Yes |
| Initialized, not started | Starts it (station mode if no mode is set) on `channel` | Stops it |
| Station, not connected | Sets `channel` (set it to 0 to keep the current channel) | – |
| Station connected to an AP | Keeps the AP's channel | – |
| Soft-AP, or AP + station | Keeps the AP's channel. In AP-only mode, ESP-NOW uses the AP interface | – |

These settings live in `EspNowConfig::radio`, together with the power and rate settings described next:
- `powerSave` sets Wi-Fi modem sleep while NowTP runs: `None` (the default) turns it off, `MinModem` and `MaxModem` turn it on, and `Leave` keeps the application's setting. `setPowerSave()` changes it at run time, and `end()` restores the application's setting. Modem sleep only acts while the station is connected to an access point. The radio then sleeps between the AP's DTIM beacons (typically 100–300 ms), and ESP-NOW frames that arrive meanwhile are lost: unicast frames fail after the sender's hardware retries (unreliable messages are lost, reliable ones get through by resending, with latency up to a DTIM period and a fraction of the throughput), and broadcasts such as discovery announcements go missing, so peers may be reported lost.
- Set `initWifi = false` to make `begin()` fail instead of starting Wi-Fi.
- `radioInfo()` reports the channel, interface and connection state that `begin()` found, plus the current transmit power and Long Range state.

Things to keep in mind:
- **Shared channel.** All nodes must be on the same channel. A node connected to an AP is on the AP's channel.
- **Addresses depend on the interface.** A node is addressed by the MAC of the interface ESP-NOW uses. A soft-AP node sends from its AP MAC, which is usually its station MAC + 1.
- **Mode changes.** The application may change the Wi-Fi mode while NowTP runs, for instance to drop a fallback soft-AP once the station joins a network. ESP-NOW then moves to the interface that runs, the station's if it does, else the soft-AP's, with every peer registered on the old one. This happens a few milliseconds after Wi-Fi's event, or within 250 ms if there is no default event loop. The node's address (`localMac()`) changes with the interface, so peers discover it as a new node, and lose the old one after `peerTimeoutMs`.

### Power, rate and Long Range

| `radio.` field | Default | Meaning |
|---|---|---|
| `txPowerDbm` | 0 (driver's setting, usually 20 dBm) | Maximum transmit power, 2–20 dBm. Some chips round it down: `radioInfo().txPowerDbm` shows the actual value. |
| `broadcastRate` | 1 Mbps | Rate for broadcast frames, including discovery |
| `unicastRate` | 1 Mbps | Rate for unicast frames. `PeerOptions::rate` overrides it per peer. |
| `longRange` | false | Adds Espressif Long Range to 802.11b/g/n. Required, on both sides, to use the `LR250K` / `LR500K` rates. |
| `countryCode` | "" (driver's) | Two-letter code (`"US"`, `"FR"`, `"JP"`, `"01"` for world-safe) selecting the allowed channels and power limits |

`setTxPower()`, `setUnicastRate()` and `setBroadcastRate()` change these while running. If the application set up Wi-Fi, `end()` gives it back with its own power, protocol, power-save and country settings.

Why the defaults are what they are:
- **1 Mbps everywhere.** Every ESP-NOW device decodes it, it reaches the furthest, and broadcast, which has no MAC-level retries, needs that margin.
- **Long Range off.** Plain nodes cannot hear LR frames. An LR-enabled node still hears and talks to plain nodes at the normal rates.
- **Driver power and country.** NowTP does not guess your regulatory domain or your board's limits.

Measured between two boards about 1 m apart, with reliable unicast of 16 KB messages and 1470-byte frames:

| Rate | Throughput | Robustness on the boards we tested |
|---|---|---|
| 1 Mbps (default) | 101 KB/s | Every board, every power |
| 11 Mbps (`B11M`) | 517 KB/s | Every board, every power. **Recommended when you want speed.** |
| 24 Mbps (`G24M`) | 744 KB/s | Good boards. Weak-supply boards lose OFDM frames at high power. |
| 54 Mbps (`G54M`) / MCS7 | 965 / 1056 KB/s | Needs a clean transmitter and a strong signal. One of four boards could not send at these rates at all. |
| LR 500 / 250 kbps | 52 / 27 KB/s | For range. Needs `longRange` on both sides. |

Faster rates need a stronger signal. Unicast hides marginal links behind MAC-level retries, which costs throughput, while broadcast simply loses frames. Keep `broadcastRate` at the default unless every node is close.

ESP-IDF before 5.1 (Arduino-ESP32 2.x) has only one ESP-NOW rate for everything. On those versions, per-peer rates, and different broadcast and unicast rates, are rejected with `InvalidArgument`.

### Diagnostics and tuning

#### Automatic transmit power fallback

Many cheap boards can't sustain the driver's default 20 dBm. Their frames are then lost, while they still receive normally.

With `radio.autoPowerFallback` (on by default), NowTP notices when a peer it hears doesn't acknowledge its frames, and handles it like this:
1. **Early check.** Every newly discovered peer gets a few pings, so the problem shows up before your first message.
2. **Step down.** Transmit power drops one step at a time (17, 15, 13 … dBm) until the frames are acknowledged.
3. **Confirm.** NowTP then re-tests the original power. If that works again, the peer was only briefly away (rebooting, or on another channel), and the original power is kept.
4. **Remember.** A confirmed working power is kept for the rest of the boot, including across `end()`/`begin()`. `EspNowTransport::learnedTxPowerCeiling()` returns it, so you can apply it to Wi-Fi you start yourself. `stats().powerFallbacks` counts these events.

#### Diagnostics service

Every node answers diagnostic requests on reserved port 254 (`enableDiagnostics`, on by default), much like ping on a network. On request, a node counts probe frames, sends probe bursts back, and reports.

Two settings control what other nodes may do:
- `diagnostics.respond = false` stops answering altogether.
- `diagnostics.acceptRemoteTuning` (off by default) lets a peer change our transmit power and our rate toward it. That request is what `optimizeLink()` uses to tune both ends; with it off, `optimizeLink()` still tunes the initiator and reports `applied = false`. Power is global to the node (station and soft-AP too), and without a security key anyone in radio range could send the request, so turn it on only among trusted nodes. With a key installed, tuning and probe burst requests are honored only when authenticated, even with `security.requireAuthentication = false`.

The procedures below block for a few seconds each:
- Call them from your own task or `loop()`, never from a NowTP callback (they return `InvalidState` there).
- While they run, they temporarily change this node's power and rates, and restore them afterwards.
- When two nodes measure each other at once, the busy one answers "busy", and the other backs off and retries.

| Call | What it does |
|---|---|
| `ping(peer)` | Round trip to the peer. If it goes unanswered, it retries at lower power on both ends, and reports the powers that worked. |
| `measureLink(peer, steps, frames, &fwd, &rev)` | Delivery ratio and RSSI per (rate, power) step, each direction measured separately |
| `diagnose(peer, out)` | Each side's highest working power for 802.11b and for OFDM, how much the received signal follows the power setting, rate tables in both directions, and a list of `Issue`s with explanations |
| `optimizeLink(peer, out)` | Picks the fastest rate that delivers at least 95% in each direction, and the working power for that rate class. Applies both on both nodes and verifies with a reliable message. Falls back to 1 Mbps if verification fails. Pass a recent diagnosis to skip measuring twice. |
| `optimizeAll(out)` | `optimizeLink()` for every discovered peer. Our power settles at the lowest power any of them needs. |
| `deepDiscover(out, options)` | Scans channels (1–13 by default) and Long Range mode. Lists every node heard, including ones we can't talk to, and the reason. |

`diagnose()` returns `QueueFull` if the peer stayed busy with its own measurements, and `Timeout` if it never answered (out of range, or away scanning channels). Retry later in both cases.

Before ESP-IDF 5.1 (Arduino-ESP32 2.x), there are no per-peer rates, so `optimizeLink()` measures but can only apply power.

Issues reported by `diagnose()` and `deepDiscover()`. Each one has `local` set when it concerns this node, plus a `detail` text with the suggested fix:

| Issue | Meaning |
|---|---|
| `TxPowerLimited`, `OfdmPowerLimited` | A node's frames are lost above some power, for all rates or only OFDM (802.11g/n). This is the weak-supply signature. |
| `PowerControlIneffective` | The received signal barely follows the power setting |
| `RateFailsForward`, `RateFailsReverse` | A rate fails in one direction. When the other direction works, the cause is the sender's transmitter or the receiver's receiver. |
| `LongRangeUnavailable` | LR frames don't get through: enable `radio.longRange` on both nodes |
| `WeakSignal` | Low RSSI even at 1 Mbps: check antennas and distance |
| `HearsUsOnlyAtLowerPower`, `DoesNotHearUs`, `PeerUnresponsive` | One-way and dead links |
| `OtherChannel`, `OtherNetworkId`, `OtherProtocolVersion`, `LongRangeOnly` | Found by deep discovery: nodes we can't talk to as configured |
| `SmallFramesOnly`, `ForeignTraffic`, `ChannelScanUnavailable` | Information: an ESP-NOW v1 peer, non-NowTP ESP-NOW traffic, and a scan limited by an access point |

Example: `diagnose()` from the weak-supply board in our test set (ESP32-S3) to an ESP32 DevKit.
- **Diagnosis:** it reported `TxPowerLimited` (this node: 17 dBm) and `OfdmPowerLimited` (this node: 13 dBm).
- **Optimization:** `optimizeLink()` then chose MCS7 in both directions, with the S3 at 13 dBm.
- **Result:** throughput went from 0.8 to 8.3 Mbit/s.

On a board with a distorted transmitter at fast rates, the optimizer settled on 24–36 Mbps from that board instead.

### Discovery

With `enableDiscovery`, a node announces itself by broadcast on reserved port 255.
- **Announcements.** Each one carries `discovery.name` (up to 32 bytes), `discovery.metadata` (up to 160 bytes of app data, for example a role to filter on), the largest frame the node can receive, and the largest message it accepts (`protocol.maxMessageSize`). Nodes announce every `announceIntervalMs` (2 s by default).
- **Queries.** `begin()` and `discover()` ask every node in range to answer promptly, after a random delay of up to `replyJitterMs`. A node that joins late is found within about 100 ms instead of a full interval.
- **Peer events.** `onPeerEvent()` reports peers as they are found, change their name, metadata, frame size or message limit, or are lost. A peer is lost when it says goodbye in `end()`, or after `peerTimeoutMs` (7 s by default) in which it was not heard. Messages and acks from a peer count as hearing it, not only its announcements, so a peer busy exchanging data isn't lost when its announcements are. For a peer whose announcements are authenticated, only authenticated messages and acks count.
- **Reading and updating.** `peers()` returns the current list, and `setDiscoveryMetadata()` changes what this node announces.
- **Channels.** `PeerInfo::channel` is the channel a peer announces, and `PeerInfo::otherChannel` says it differs from ours: the peer leaks in from an adjacent channel, and our frames reach it unreliably at best. A peer that announces a move is reported lost with the channel it moved to. Nodes that access points hold on different channels can't reach each other at all (ESP-NOW only reaches one channel); `deepDiscover()` scans the other channels for them.
- **Frame size.** With `negotiateFrameSize` (on by default), unicast to a discovered peer uses the largest frame both sides support. That's 1470 bytes between two ESP-NOW v2 nodes, and 250 as soon as either side is v1.
- **Device id.** A node whose ESP-NOW frames leave from its soft-AP's MAC (the station's + 1, while its station is off) announces its station MAC too. `PeerInfo::deviceId` is that MAC, else the peer's address, so a device has one name whatever interface it sends from (`Discovery::findDevice()` looks a peer up by it).
- **Message limit.** `send()` to a discovered peer refuses a message larger than the peer accepts with `TooLarge`, at once, rather than after the peer rejects it. Nodes on one network can then have different limits, with applications sizing what they send each peer. `PeerInfo::maxMessageSize` and `peerMaxMessageSize(mac)` give a peer's limit, and `maxMessageSize()` gives this node's. A peer running NowTP 0.5 or earlier doesn't announce one (0: unknown, no limit applied).

### Channel following

ESP-NOW only reaches nodes on the same channel. A node connected to an access point must use the access point's channel, and that channel changes when the station roams, or when the application switches networks. With discovery enabled, NowTP keeps the other nodes with it:

- **Anchors.** A node whose channel is fixed is an *anchor*: its station is connected, it runs a soft-AP, or `channel.anchor` is set. Announcements say which channel a node is on, and whether it is an anchor.
- **Following moves.** `moveToChannel(ch)` tells peers that this node is moving, then switches. Before connecting the station to a network on another channel, `announceChannelChange(ch)` sends the same notice without switching. Nodes free to change their channel go along at once, if the mover was on their channel: a notice heard faintly from a neighbouring channel moves no one. Once a node knows anchors, it only follows anchors. A node with `ChannelPick::Busiest` (below) follows only the last node on its channel; while others remain, it stays with them.
- **Searching.** When every anchor a node knew has gone silent (after `discovery.peerTimeoutMs` plus `channel.searchAfterMs`), it searches the channels, querying each for `channel.dwellMs` (250 ms). It stops where an anchor answers. If nothing answers, it goes back to its own channel and retries after `channel.retryMs`.
  - A node may miss frames on its own channel while it searches.
  - With `channel.findAnchor`, a node also searches when it has never seen an anchor, for example right after boot.
- **Noticing changes.** NowTP notices its own channel changing, for example when the access point decides, and tells the application through `onChannelChange()`.
- **Roaming.** A station that roams, or follows its access point to another channel, can't warn the nodes it leaves: by the time NowTP learns of it, the station has left. So NowTP tells peers what it can at once. When the station disconnects, NowTP announces on the old channel that the node is no longer an anchor, and followers start searching after `channel.searchAfterMs`, without first waiting `discovery.peerTimeoutMs` to lose it. When the station connects on the new channel, NowTP announces the node there right away, where searching followers find it. An application that knows where its station is going should call `announceChannelChange(ch)` first, so that followers move at once.
- **What doesn't trigger a search.** Networks without anchors never search on their own: losing a peer that is just switched off doesn't make the others wander. `searchChannels()` starts a search by hand. `channel.follow = false` turns following off.
- **Busiest channel.** By default a search stops on the first channel where an anchor answers, so a stray anchor on a low channel (a board running its own soft-AP, on channel 1 by default) can capture it. With `channel.pick = ChannelPick::Busiest`, a search *sweeps*: it listens on every channel, then settles on the one where the most nodes answered (ties: more anchors, then the current channel, then `channel.preferred`, then the lowest). A node that settled where no anchor answered stays as long as it hears any node there. With `channel.findAnchor`, it also sweeps right after boot, unless `channel.preferred` is set. Nodes on other channels, heard faintly because strong signals leak into neighbouring channels, never move it: only a sweep decides (with `ChannelPick::First`, an anchor heard stating another channel is joined at once).
- **Preferred channel.** `channel.preferred` (0: none) is where a node starts, and the first channel a search tries. An application can save the channel from `onChannelChange()` and pass it in after a restart. With `findAnchor`, a node that hears what it looks for there (an anchor, or with Busiest any node) stays without searching.
- **Sweeps on demand.** `sweepChannels()` starts a sweep and returns at once; `sweepingChannels()` is true while it runs (`channel.dwellMs` per channel, about 3.3 s for channels 1–13, during which the node may miss frames on its own channel). `channelSweep()` returns a copy of what the last sweep heard, filling while it runs: each node's MAC, name, RSSI, channel and whether it is an anchor (at most 32 nodes), with a sequence number, `running`/`complete` flags and the channel it settled on. `ChannelSweep::count(ch)` counts the nodes on a channel. The report takes 1.3 KB, allocated at the first sweep (at construction with Busiest) and kept.
- **Following one peer.** `followPeer(mac)` (its MAC or device id) makes the node follow that peer and no one else, for example the board the user is interacting with: its moving notices, and the channel it states in its announcements, including at once if it already states another one. Other peers' moves are ignored. While it answers, the node doesn't search, and a sweep that hears it settles on its channel rather than the busiest one. `unfollowPeer()` returns to the rules above; `followedPeer()` is all zeros meanwhile. Pinning wins over it.
- **Pinning.** `pinChannel(ch)` moves to `ch` without telling peers and stays there: no following, no searching. `sweepChannels()` still works and comes back to the pinned channel. `followChannels()` follows and searches as configured again; `pinnedChannel()` is 0 meanwhile.
  If the station is joining when `pinChannel(ch)` is called, it may return Ok before the radio moves: the pin is applied once the join ends, and the channel handler fires when it lands.

### Security and pairing

Trust by MAC address is weak on a shared channel: any device can send ESP-NOW frames from any address. With an *installation key* (16–32 bytes, shared by all nodes of an installation):

- **What is authenticated.** Every message is authenticated: application ports, discovery, diagnostics, time sync and streams. The tag (HMAC-SHA256) covers the content, the sender, the destination and the port.
- **Replays.** Recorded messages can't be replayed, even after the receiver reboots: messages carry a sequence number, and a sender's boot epoch is checked with a challenge the first time it is seen. Acks name the message they confirm. Against nodes running NowTP 0.5, the older, weaker rules apply (see docs/PROTOCOL.md).
- **Acks.** Acks are authenticated too, so only a key holder can confirm a reliable message.
- **What a key-holding node accepts.** With the default `security.requireAuthentication`, a node with a key drops everything else: messages from nodes without the key, with another key, tampered or replayed. Peers that aren't paired don't show up in discovery either. Set it to false to receive both kinds, and check `Message::authenticated`.
- **Errors.** A reliable send to a node holding another key, or none, fails with `AuthFailed`.

Getting the key onto a node:

```cpp
// On a paired node, e.g. on a button press: open a 30 s pairing window.
transport.acceptPairing(30000);   // creates the installation key if this is the first node
// On the new node:
transport.pair(30000);            // finds the window, obtains the key
```

- **How pairing works.** It runs an X25519 key exchange, so an eavesdropper learns nothing.
- **Pairing code.** Set `security.pairingCode` on both sides to keep nodes from joining the wrong installation. A short code doesn't stop an active attacker present during the window: keep windows short, or use a long random code.
- **Other ways to install a key.** `setSecurityKey()` installs a key you provision yourself, and `forgetSecurityKey()` removes it.
- **Storage.** The key is stored in NVS (namespace `nowtp`) and loaded by `begin()`, unless `persistSecurityKey` is false.
- **Integrity only, no encryption.** A paired installation's messages are authenticated, not encrypted: anyone in range can read them. Don't send passwords or tokens in clear; encrypt them in the application, or use ESP-NOW's encryption for unicast (see [Peers and frame size](#peers-and-frame-size)).
- **Impersonation.** Every key holder can impersonate every other: the key proves membership of the installation, not which node sent a message.
- **Spoofed discovery frames.** Without a key, anyone in range can forge discovery frames from any address, or replay recorded ones:
  - a goodbye reports that peer lost at once;
  - a moving notice moves channel-following nodes (from the mover's channel, or from the followed peer), and so does an anchor stating another channel (`ChannelPick::First`) or the followed peer stating one;
  - an announcement can add a fake peer or change a real one;
  - a forged time reference draws time sync.

  With a key and the default `security.requireAuthentication`, only key holders can do this. With `requireAuthentication = false`, unauthenticated frames still act, even on peers whose announcements are authenticated. Details, and what a capability downgrade can do against a keyed installation, are in docs/PROTOCOL.md ("What security does not cover").
- **Diagnostics.** Remote tuning (when enabled) and probe burst requests are accepted only from key holders.

Costs:
- **Size.** 17 bytes per message, plus 8 per ack.
- **First message.** The first message from a rebooted peer waits one challenge round trip. Only reliable messages retry through it.
- **Hashing.** A 16 KB message takes about 9–10 ms to hash on each side (ESP32 and ESP32-S3 at 160 MHz). In our tests, reliable 16 KB messages at 1 Mbps went from 100 to 70 KB/s, and small messages are barely affected.
- **Pairing.** It takes about 1 s, mostly two X25519 operations (about 0.2 s each).


### Network time

Every node estimates the clock of a *reference* node, so an instant can be named once and acted on everywhere:

```cpp
// Any node names an instant 300 ms ahead:
uint64_t at = transport.networkTimeUs() + 300000;
transport.send(nowtp::Mac::broadcast(), kPortStart, &at, sizeof(at));
// Every node, on receipt, schedules it on its own clock:
int64_t local = transport.localTimeUs(at);   // esp_timer_get_time() at that instant
esp_timer_start_once(timer, local - esp_timer_get_time());
```

- **Estimation.** Nodes run NTP-style exchanges with the reference, 8 per round. Each exchange is stamped when the radio reports the frames sent and received, so time spent in queues and waiting for the channel drops out; a round takes the median of its exchanges. A fit over recent rounds tracks clock drift, so the estimate holds between rounds and through short outages. Older nodes answer without send times, and rounds with them use queue times instead.
- **Calibration.** Even stamped on air, an exchange keeps a small bias: the radio driver reports requests and responses with slightly different delays, which put the follower about 20 µs behind on ESP32. So every `timeSync.calibrationIntervalMs` (10 s) the reference also measures each follower, in the other direction, where the bias shows up with the opposite sign. It tells the follower the difference, and the follower corrects its network time by the median of the last few measurements. `timeSyncStatus().calibrationUs` shows the correction.
- **Accuracy.** Measured with a wire between two boards: each one pulls a GPIO low at whole seconds of network time, and the other timestamps the edge in an interrupt.
  - Two ESP32-D0WD-V3 DEVKITs, with calibration: median within 2 µs, 95 % of the time within 12–16 µs, at worst 20 µs, whichever board is the reference. The correction settles at about −22 µs within 30 s. Without calibration, the follower runs about 18 µs behind, and 95 % stays within 28–32 µs.
  - Different chips (an ESP32-D0WDQ6 rev 1 with a D0WD-V3, before calibration): 95 % within 26–53 µs depending on which board is the reference. Their radios report with slightly different delays, and part of that is a fixed per-board offset that no exchange can see.
  - Without send times (older nodes): 95 % within about 42 µs on the same boards, with occasional rounds that delay one direction and throw the clock off by several hundred µs for half a minute.
  - Right after a node joins, the error is larger while the drift estimate settles.
- **Roles.** `timeSync.role` (or `setTimeRole()` at runtime, without a restart) says what a node does:
  - `Follow` (the default): synchronizes with the reference announced through discovery.
  - `Candidate`: follows too, and offers to take over. When no reference is heard for `timeSync.takeoverAfterMs` (5 s), one candidate becomes the reference: synchronized candidates first, then the lowest MAC; the next in line waits twice as long. A fleet of identical nodes, all candidates, needs no configuration. A candidate that boots later follows the reference already acting, even with a lower MAC. If two references meet (two groups that were out of range), the acting candidate with the higher MAC gives way.
  - `Reference`: always the reference. Followers prefer it to an acting candidate. `timeSync.reference = true` means the same.
  - `Off`: no synchronization; network time is the local clock.
- **Continuity.** A node that becomes the reference while synchronized keeps serving the network time it had: its estimate, extrapolated with the drift. Followers switch to it without a step, so the shared clock survives the loss of a reference. A reference that reboots comes back as a follower if a synchronized candidate took over.
- **Choosing the reference yourself.** `setTimeReference(mac)` synchronizes with a given node (in the Follow and Candidate roles), and `clearTimeReference()` returns to the announced one. A node synchronized to the reference also answers in network time, so a node out of the reference's range can synchronize through it.
- **Status.** `timeSyncStatus()` reports the role, whether this node acts as the reference, the reference's MAC, the offset, round trip, drift, rounds, and the age of the last round. Discovery reports each peer's `timeReference`, `timeCandidate` and `timeSynced`.
- **Other carriers.** `nowtp::TimeSync` itself is independent of ESP-NOW: it runs over any `TimeCarrier`, something that sends a short datagram to a device, says when it left, and delivers what arrives with a receive timestamp (UDP, for instance). Several at once: one election runs across them, peers named by their station MAC; a follower uses the first carrier in its order (`setCarrierOrder()`) that reaches the reference and fails over to the next, keeping its estimate; the reference answers each request on the carrier it came by; calibration is kept per carrier; `status().carrier` names the one in use. Carriers without discovery carry offer beacons instead. To let such a clock use ESP-NOW too, construct the `TimeSync` yourself and pass it to `transport.serveTimeSync(&core, wake)` before `begin()`: the transport then runs none of its own, adds its carrier (`timeCarrier()`, "nowtp") to it, queues what ESP-NOW brings for the core's `tick()` in your task, and `networkTimeUs()` and `localTimeUs()` read the core. `networkTime()`, `toNetwork()`, `toLocal()` and `synced()` may be called from any task. See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the rules.

### Streams

`sendStream()` moves data of any size up to the 16 MB stream cap (`Streams::kMaxStreamSize`), such as a firmware image, without holding it in memory:
- **Sending.** The sender's reader is called once per chunk, in order. A size beyond the cap is refused at once with `TooLarge`.
- **Receiving.** The receiving application accepts the stream in `onStream()`, based on its topic, size and a header of up to 200 bytes (a version, a hash), and provides a sink.
- **Delivery.** Chunks (4 KB by default) travel as reliable messages, two at a time, and are written into the sink strictly in order.
- **Checking.** A CRC-32 over the whole stream confirms the result on both sides.
- **Failures.** Chunks that fail are retried. A receiver that refuses or fails a write ends the stream with `Rejected`.

```cpp
transport.onStream([](const nowtp::StreamInfo& info, nowtp::StreamSink& sink) {
    if (info.topic != kFirmware || !Update.begin(info.size)) return false;
    sink.write = [](uint32_t, const uint8_t* d, size_t n) { return Update.write((uint8_t*)d, n) == n; };
    sink.done = [](nowtp::Status s) { if (s == nowtp::Status::Ok && Update.end()) ESP.restart(); };
    return true;
});
```

The reader and the sink run in the NowTP task. A flash write there pauses other NowTP traffic briefly; reliable messages ride it out.

### Ports

Every message is sent to a port (0–239; ports 240–255 are reserved, and `send()`/`listen()` reject them). `listen(port, handler)` sets that port's handler. Messages for a port with no handler are dropped, and reliable ones are answered with `Rejected`.

### Delivery modes

| | Broadcast | Unicast | Guarantee |
|---|---|---|---|
| default | ✓ | ✓ | Delivered whole and intact, or not at all; never twice |
| `reliable` | – | ✓ | Retransmitted until the receiver confirms, or `Timeout` / `Rejected` / `SendFailed` |
| `latestOnly` | ✓ | ✓ | Older queued or partial messages to the same peer and port are dropped (`Superseded`) |

`reliable` and `latestOnly` can be combined.

For unicast, ESP-NOW already acknowledges and retries each frame in hardware. Default mode is therefore quite dependable between two boards in range. `reliable` covers what remains: frames dropped in the receiver's queues, reassembly refused for memory, and acks lost on the way back.

### Threading

ESP-NOW calls its callbacks from the Wi-Fi driver task. NowTP only copies each event into a ring buffer there. Everything else runs elsewhere:

- With `runTask = true` (the default), protocol work and your receive and completion callbacks run in a dedicated NowTP task. It sleeps until its next timer is due, or until a frame or a call into NowTP gives it work.
- With `runTask = false`, they run inside `transport.poll()`, which you call from your loop, or from a task of yours that sleeps in between.

A task that polls needn't wake every few milliseconds. `poll()` returns how long it may sleep, at most 250 ms (also available as `pollDelayMs()`). Set `wake` to be told about new work before then: it is called when a frame arrives or the radio reports one sent, from the Wi-Fi driver's task, and when a call into NowTP from any task may have given it work, from that task once NowTP's lock is released. It always runs in task context, never in an interrupt. Keep it short and don't call NowTP from it:

```cpp
static void wakePoller(void* task) { xTaskNotifyGive(static_cast<TaskHandle_t>(task)); }

cfg.runTask = false;
cfg.wake = wakePoller;
cfg.wakeContext = xTaskGetCurrentTaskHandle();  // the task that polls
transport.begin(cfg);
for (;;) {
    uint32_t ms = transport.poll();
    ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(ms) + 1);  // a notification sent meanwhile isn't lost
}
```

Call `end()` from the task that polls, or stop polling first.

Callbacks run without NowTP's lock: receive handlers, completions, peer and channel events, and stream callbacks. A callback may therefore wait for a lock of your own even while another task that holds it calls NowTP. In turn, other tasks may call NowTP while a callback runs, so what a callback read earlier, from `peers()` for instance, may have changed by the time it acts. A completion may also run in a task whose own call into NowTP finished the message, before that call returns. NowTP's own services keep the lock.

Callbacks may call `send()`, `listen()` and the rest of the API, but not `end()` or the blocking calls (`sendAndWait()`, diagnostics, pairing). `end()` waits for callbacks still running in other tasks. Keep callbacks short, since the NowTP task handles nothing else meanwhile, and hand heavy work to your own task. `Message::data` is only valid during the receive callback. To keep a message reassembled from several frames without copying it, take its buffer: save `m.buffer`, set `m.buffer = nullptr`, and `free()` it when done. Single-frame messages have no buffer to take (`m.buffer` is null) and must be copied.

A handler that can't take a message now, for instance on a short heap, sets `m.refused = true`. A reliable sender is then told the receiver is busy, backs off and sends the message again, and the handler sees it as a new delivery. NowTP acknowledges a reliable message as complete only after its handler has returned without refusing it, so a sender that sees `Ok` knows the application took it. A refused unreliable message is dropped. Refusals are counted in `stats().messagesRefused`.

Sending works the other way round. `send()` copies the payload, so a large message briefly exists twice. `sendBuffer(dst, port, buf, len, capacity)` takes a `malloc()`ed buffer instead and frees it when done, including on errors. With `SendOptions::keepWhenFull`, a buffer refused with `QueueFull` stays yours, to send again once there is room. Allocate `len + nowtp::kSendOverhead` bytes so NowTP can write its frame headers, trailer and checksum without reallocating.

A completion handler per message is a `std::function`, which allocates on ESP32 when its captures exceed 8 bytes. An application that sends many messages can register one observer per port instead, and tell messages apart by a tag:

```cpp
transport.observeCompletions(1, [](uint32_t tag, nowtp::Status st) { /* message `tag` ended with st */ });
nowtp::SendOptions opts;
opts.reliable = true;
opts.tag = requestId;
transport.send(peer, 1, data, len, opts);  // no handler: reported to the port's observer
```

### Memory

The limits below are caps, not reservations: NowTP takes memory per message, while it is queued or being reassembled. All of it comes from `malloc()`, and on a short heap a message is refused (`NoMemory`, or a reassembly the sender retries), never an abort. Where the public API holds a `std::string` or `std::vector` (a discovered peer's name and metadata, for instance), NowTP first checks that the heap's largest free block leaves 4 KB to spare. If it doesn't, NowTP does without, for example by ignoring an announcement until the next one: with exceptions off, a failed `operator new` aborts. With a security key installed, reassembly takes memory only for a sender whose epoch it has verified. Unknown senders share a single reassembly slot, and an unauthenticated message where authentication is required is refused at its first fragment.

`memory()` reports what NowTP holds for messages at any moment: outgoing messages and their bytes, and messages being reassembled and the bytes reserved for them. Sample it next to the free heap to see whether a dip is NowTP's.

The defaults suit a board with 100 KB or more of free heap. On a tight heap, budget for `maxTxBytes + maxRxBytes`, about 5.5 KB of tables and buffers at rest on ESP32, plus 230 to 280 bytes per peer, and the event buffer (`eventBufferSize`, 8 KB; 6 KB still holds 4 frames of 1470 bytes). For example, with 30 to 50 KB free:

```cpp
cfg.protocol.maxMessageSize = 8 * 1024;
cfg.protocol.maxTxBytes = 12 * 1024;
cfg.protocol.maxTxBytesPerPeer = 8 * 1024 + nowtp::kSendOverhead;
cfg.protocol.maxRxBytes = 12 * 1024;
cfg.protocol.maxRxMessages = 3;
```

On chips with PSRAM (most ESP32-S3 modules, WROVER), NowTP takes its large buffers from it: message copies, reassembly and stream buffers (blocks of 256 bytes and more), and the event buffer. Internal RAM, which Wi-Fi, lwIP and DMA need, then only holds NowTP's tables and small messages. Without PSRAM, or when it is full, everything comes from internal RAM as before. `usePsram = false` turns this off.

### Leaving services out

Streams, network time, security and diagnostics can be left out of the build to save flash. All four together are about 31 KB in the ESP-IDF echo example. On ESP-IDF, turn them off in `idf.py menuconfig`, under Component config > NowTP. Elsewhere, define `NOWTP_STREAMS`, `NOWTP_TIMESYNC`, `NOWTP_SECURITY` or `NOWTP_DIAGNOSTICS` as 0 in your build flags, e.g. `build_flags = -DNOWTP_STREAMS=0` with PlatformIO. A service left out is never created, whatever `EspNowConfig` says, and its calls return `InvalidState`. Without diagnostics, peers can't run diagnostics against the node either. The code is only dropped when the compiler optimizes, which is the default.

### Peers and frame size

- **Peers.** Unknown unicast destinations are registered automatically as unencrypted peers on the current channel. The same happens for senders that need an ack. Set `EspNowConfig::autoAddPeers = false` to manage peers yourself with `addPeer()`. ESP-NOW allows at most 20 peers. When its table is full, the automatically added peer used least recently is removed to make room. Peers you registered with `addPeer()` are never removed that way, and a peer that discovery reports lost gives its automatic slot back.
- **Encryption.** Use `addPeer(mac, opts)` with `opts.encrypt` and `opts.lmk`, plus `setPrimaryKey()`. Both sides must register each other with the same keys.
- **Frame size.** Frames are 250 bytes by default, which every ESP-NOW version understands. If both sides run ESP-NOW v2 (ESP-IDF ≥ 5.4, or Arduino-ESP32 ≥ 3.2), larger frames of up to 1470 bytes cut the number of frames by about 6×. Discovery sets this up automatically. Without discovery, set `PeerOptions::maxFrameSize` in `addPeer()`. A v1 receiver silently drops frames larger than 250 bytes, and broadcast always uses `defaultMaxFrameSize` (250). If a peer's frame size shrinks while messages are queued for it (it comes back with ESP-NOW v1, say), they are cut again into smaller frames (`stats().messagesRecut`).

### Throughput and latency

At the default 1 Mbps, the PHY rate, not NowTP, sets the ceiling. Measured on an ESP32-S3 sending 8 KB broadcast messages:
- about 68 KB/s with 250-byte frames
- about 104 KB/s with 1470-byte frames

Between two boards, reliable unicast with negotiated 1470-byte frames reaches about 102 KB/s, and a 16 KB reliable echo takes about 310 ms round trip. Faster rates multiply that; see the rate table above.

A unicast frame to a peer that is off or out of range takes the driver about 100 ms to report as failed. With the default 2 retries, a send to an unreachable peer fails with `SendFailed` after about 300 ms.

### Configuration

`nowtp::EspNowConfig` holds the platform settings and a `protocol` member (`nowtp::Config`) with the protocol limits:

| Field | Default | Meaning |
|---|---|---|
| `protocol.maxMessageSize` | 16 KB | Largest message accepted, sending or receiving |
| `protocol.maxTxMessages` / `maxTxBytes` | 8 / 32 KB | Send queue limits (`QueueFull` beyond) |
| `protocol.maxTxMessagesPerPeer` / `maxTxBytesPerPeer` | 4 / 24 KB | Of those, for one destination, so an absent peer can't fill the queue for the others |
| `protocol.maxRxMessages` / `maxRxBytes` | 4 / 32 KB | Messages being reassembled at once, and their memory. Beyond them a new message is refused (the sender backs off and retries), never one in progress. |
| `protocol.maxRxMessagesPerSender` | 2 | Of those, from one sender |
| `protocol.receiverCredit` | true | Acks tell senders how much reassembly room is left for their next message. A sender holds a new multi-frame message that wouldn't fit, rather than send it only to be refused |
| `protocol.sendTimeoutMs` | 2000 | Default deadline for a whole message (`SendOptions::timeoutMs` overrides it) |
| `protocol.ackTimeoutMs` | 100 | Reliable mode: wait before probing the receiver again |
| `protocol.rxTimeoutMs` | 1000 | A partial incoming message is dropped after this long without progress |
| `protocol.recentSenders` / `recentEntries` / `recentTtlMs` | 20 / 32 / 5000 | Duplicate suppression: senders tracked (each over its last ~128 message IDs, 44 bytes), completed messages remembered across all senders, and for how long |
| `protocol.networkId` | 0 | Separates NowTP deployments on one channel (not a security feature) |
| `radio.initWifi`, `radio.channel`, `radio.powerSave` | true, 1, `None` | Radio setup (see above) |
| `radio.txPowerDbm`, `radio.broadcastRate`, `radio.unicastRate`, `radio.longRange`, `radio.countryCode` | driver, 1 Mbps, 1 Mbps, false, driver | Power, rate and Long Range (see above) |
| `enableDiscovery`, `discovery`, `negotiateFrameSize` | false, –, true | Discovery (see above) |
| `channel.follow`, `channel.findAnchor`, `channel.anchor` | true, false, false | Channel following (see above) |
| `channel.searchAfterMs`, `channel.dwellMs`, `channel.retryMs`, `channel.channels` | 2000, 250, 15000, 1–13 | Channel search timing |
| `channel.pick`, `channel.preferred` | `First`, 0 | Where a search settles, and the channel to start on and try first (see above) |
| `security.key`, `security.requireAuthentication`, `security.pairingCode`, `persistSecurityKey` | none, true, "", true | Security (see above) |
| `enableTimeSync`, `timeSync.role`, `timeSync.intervalMs`, `timeSync.takeoverAfterMs`, `timeSync.calibrationIntervalMs` | true, Follow, 5000, 5000, 10000 | Network time (see above) |
| `enableStreams` | true | Streams (see above) |
| `autoAddPeers`, `defaultMaxFrameSize` | true, 250 | Peer registration and default frame size |
| `runTask`, `taskStackSize`, `taskPriority`, `taskCore` | true, 4096, 5, any | NowTP task settings |
| `wake`, `wakeContext` | none | With `runTask = false`: called when `poll()` has new work (see Threading) |
| `usePsram` | true | Large buffers in PSRAM when the chip has it (see Memory) |
| `eventBufferSize` | 8 KB | Buffer for received frames between the Wi-Fi driver and NowTP (about 5 frames of 1470 bytes). Overflows are counted in `stats().droppedEvents` |

### Status codes

`send()` returns a `Status` right away. The completion callback receives the final one:

| Status | Meaning |
|---|---|
| `Ok` | Accepted / delivered |
| `QueueFull` | The send queue is full. Retry later |
| `TooLarge` | Larger than `maxMessageSize`, or than the destination announced it accepts |
| `InvalidArgument` | For example, `reliable` to broadcast |
| `InvalidState` | Not started, or `sendAndWait()` called where it would deadlock |
| `SendFailed` | The radio could not deliver a frame (peer unreachable) |
| `Timeout` | No confirmation before the deadline |
| `Rejected` | The receiver has no handler on that port, or the message is too large for it |
| `AuthFailed` | The receiver could not verify the message: it holds another installation key, or none |
| `Superseded` | Replaced by a newer `latestOnly` message |
| `Cancelled` | `end()` was called |
| `LinkError`, `NoMemory` | Driver or allocation failures |

### Troubleshooting

- **One board hears the other, but not the reverse.** Many cheap boards can't sustain full-power transmission from their supply. Their frames then never arrive, while they still receive normally.
  - **Detection.** By default NowTP lowers its power until the frames get through, and counts the link in `stats().oneWayLinks` once a lower power has proved it. A peer that acknowledges at no power at all (its receiver, not this board's supply) leaves the power and the count unchanged.
  - **Measuring.** `diagnose()` reports the exact limits. One of our test boards lost every frame at 20 dBm, and lost OFDM frames above 13 dBm.
  - **Avoiding the search.** Set `radio.txPowerDbm` to the reported value.
- **Two boards can't find each other.** Run `deepDiscover()` on one of them. It reports nodes on another channel, with another network ID, or only heard with Long Range.
- **Fast rates fail but 1 Mbps works.** The signal is too weak, or one board's transmitter is too distorted at that rate. Step down to 11 Mbps (802.11b), which held up on every board we tested.
- **Nothing arrives at all.** Check that both nodes are on the same channel with `radioInfo().channel`. A node connected to an AP follows the AP's channel.
- **Large unicast frames are lost.** One side probably runs ESP-NOW v1 (ESP-IDF < 5.4 or Arduino-ESP32 2.x). Use discovery, which negotiates the frame size, or leave the frame size at 250.

## Compatibility

- **Arduino-ESP32:** 2.x (ESP-IDF 4.4) and 3.x (ESP-IDF 5.x).
- **ESP-IDF:** 4.4 and later.
- **Chips:** any ESP32-family chip with Wi-Fi.

CI compiles the examples and test firmware for ESP32 and ESP32-C3 against ESP-IDF 4.4, 5.1, 5.4, 5.5 and the latest release, and against Arduino-ESP32 2.0.17 and 3.3.7. It also builds the libFuzzer harnesses with clang (ASan + UBSan) and runs `fuzz_frames` for 60 s on the hand-written seeds, so a harness that stops building, or a shallow crash, shows up on push. The core library is C++11.

Tested on hardware with two ESP32-S3 boards and two ESP32 boards:
- ESP-IDF 6.1 on all four
- Arduino-ESP32 3.3 on an S3 talking to Arduino-ESP32 2.0.17 on an ESP32 (ESP-NOW v2 ↔ v1)

## How it works

The wire format and the reliability scheme are described in [docs/PROTOCOL.md](docs/PROTOCOL.md). The code is in two layers:

- `nowtp::Engine` ([src/nowtp/engine.h](src/nowtp/engine.h)) is the protocol engine. It has no platform dependencies and does no I/O or timekeeping of its own. It runs on any `nowtp::Link`, an interface with two methods: send a frame, and report the largest frame size.
- `nowtp::Discovery` ([src/nowtp/discovery.h](src/nowtp/discovery.h)) is the discovery service. It is also platform-independent and runs on top of an `Engine`.
- The other services are platform-independent too, and are tested the same way:
  - `nowtp::ChannelFollower` ([src/nowtp/channel.h](src/nowtp/channel.h))
  - `nowtp::Security` ([src/nowtp/security.h](src/nowtp/security.h)), with portable SHA-256, HMAC, HKDF and X25519 in [src/nowtp/crypto.h](src/nowtp/crypto.h)
  - `nowtp::TimeSync` ([src/nowtp/timesync.h](src/nowtp/timesync.h))
  - `nowtp::Streams` ([src/nowtp/stream.h](src/nowtp/stream.h))
  - `nowtp::Diagnostics` ([src/nowtp/diagnostics.h](src/nowtp/diagnostics.h))
- `nowtp::EspNowTransport` ([src/nowtp/espnow_transport.h](src/nowtp/espnow_transport.h)) runs both on the ESP-NOW driver. It handles radio setup, the callbacks, locking, the NowTP task and peers.

## Development

For boards by hand, TesserKIT's `tk` flashes with a MAC check, opens the serial console without resetting the board, reads and writes the tree over HTTP or serial, makes backups, and runs host tests and lint for every sibling: see [TesserKIT's docs/DEVELOPING.md](https://github.com/leokeba/TesserKIT/blob/main/docs/DEVELOPING.md).

The protocol tests run on your computer, with AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
cmake -S . -B build && cmake --build build && ctest --test-dir build --output-on-failure
```

The tests use a simulated network with configurable loss in three places: on air, in the receiver's queue, and in lost MAC acks. Each node has its own skewed clock and radio channel.

- **Transport.** Fragmentation edge cases, loss recovery, duplicate suppression, latest-only ordering, malformed and random frames, and memory limits.
- **Crypto.** Test vectors from the RFCs.
- **Security.** Tampering, replays across reboots, and forged acks.
- **Pairing.** Both sides run in their own threads, scheduled deterministically.
- **Channels.** Following moves (only from our channel, the last node there with Busiest, or a followed peer), searching for a roaming anchor, sweeps that pick the busiest channel, a preferred channel, and pinning.
- **Network time.** Accuracy and drift.
- **Streams.** Transfers under loss.
- **Short heaps.** The engine, security and discovery run at every heap size from 0 to 24 KB above what they hold, in 512-byte steps. [test/heap_limit.h](test/heap_limit.h) gives the tests a heap with a size: past it, `operator new` aborts, as it does on ESP-IDF, and NowTP's `malloc()` returns null. The tests then check that traffic recovers and that no memory is left behind. `NOWTP_HEAP_SWEEP=1 ./build/nowtp_tests [filter]` runs every test at several heap sizes and prints each place where NowTP's `operator new` would have aborted.

[test/fuzz](test/fuzz) has a libFuzzer harness (clang, `-DNOWTP_FUZZ=ON`) for the receive path: one node with every service, fed frames, sealed messages, challenge answers, acks, time responses and announcements by fake peers.

[test/hardware](test/hardware) is an ESP-IDF test firmware that needs only one board. It runs the engine on the chip and checks the ESP-NOW adapter: start and stop, frame counts, throughput, failure reporting, queue limits, cancellation, poll mode, and leaks across restarts. It prints `PASS`/`FAIL` lines on the serial console:

```sh
cd test/hardware && idf.py set-target esp32s3 && idf.py -p PORT flash monitor
```

[test/pair](test/pair) is the two-board integration test. Flash the same firmware on two boards. They find each other through discovery, and the board with the lower MAC drives the tests. The boards go through five phases:
- nothing initialized
- a station started by the application
- one board as a soft-AP, with the other connected to it as a station
- both boards in Long Range mode, sweeping every unicast rate from 1 Mbps to MCS7 and LR, a faster broadcast rate, and transmit power from 2 to 17 dBm (checking that the receiver's RSSI follows)
- a Long Range node with a plain node (they must interoperate at normal rates, and LR frames must not get through)

The first three phases check echo in both directions, reliable and unreliable throughput, latest-only ordering, rejection and goodbyes. A sixth phase checks deep discovery: one board hides on channel 6, then on another network ID, and the other must find it.

A seventh phase covers:
- network time, checked against an independent measurement
- a 256 KB stream, and a refused one
- a move to another channel that the partner follows
- a silent channel change that the partner must search for
- pairing, with unauthenticated messages refused before it and authenticated echo and throughput after it

The tests contain no board-specific values. A board that can't sustain full power is handled by the library's own fallback and diagnosis, and that same code runs on every pair. Run the pair test with only the two boards under test running NowTP, and erase or power down the others: stray nodes running the same test firmware would confuse its sync.

### Releases

Every push to `main` that passes CI becomes a release `vX.Y.Z`, with a tag and a GitHub release. A release is a patch bump unless a commit since the last tag ends its message with a `Release: minor` or `Release: major` trailer; the largest wins. Nobody edits the version by hand: the release job runs `scripts/version.py X.Y.Z` on a commit that only the tag points at, so the manifests (`library.json`, `library.properties`, `idf_component.yml`) state the tag's version there, while `main` keeps the last version set on purpose. CI checks with `python3 scripts/version.py` that the manifests agree. TesserKIT's reusable workflow does the numbering, tagging and notes.

## Roadmap

- Continuous per-peer rate adaptation from MAC-level acknowledgements (today `optimizeLink()` tunes on demand)
- Per-node keys, so that a compromised node can be excluded without re-pairing everyone; optional payload encryption
- Persistent peer lists

## License

MIT. See [LICENSE](LICENSE).
