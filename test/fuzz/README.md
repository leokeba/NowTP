# Fuzz harnesses

libFuzzer harnesses, under ASan and UBSan, for what a radio neighbour controls.

| Harness | Input | Checks |
|---|---|---|
| `fuzz_frames` | two configuration bytes (installation key, authentication required, time role, heap limit, 250/1470-byte frames, remote tuning, long-range radio; reassembly and duplicate limits), then up to 256 operations by four fake peers (three that hear the target, one that doesn't) | sanitizers; the simulator's checks (no frame larger than its destination takes, one frame in flight); with the heap limit on, no operator new of NowTP's past it |

The target is one simulated node (`test/sim.h`) running the engine with discovery, security, time sync, streams, diagnostics and an application port that sometimes refuses a message or takes its buffer. The operations (`Harness::op()` in `fuzz_frames.cpp`):

- raw frames, of any length up to 1470 bytes;
- messages a peer builds on a port the input picks: single or fragmented (any fragment size, some fragments left out, reversed, a bad CRC), reliable, latest-only, ack-requesting, broadcast, and unsealed, sealed with the installation key, sealed with a chosen epoch and sequence number (the replay window), or with a bad tag;
- answers to the target's latest challenge, with a chosen epoch, sequence and capabilities (or a bad tag, or no capabilities);
- acks of the target's latest reliable message, any status, missing-fragment lists, credit byte, bound or unbound tags;
- time sync responses to the target's latest request, with times near the request's or anywhere, and calibration reports;
- a calibration round: a request asking the target (the acting reference) to measure this peer, with a chosen interval, then stamped responses to the target's round requests, so its calibration ends with something to report;
- a stream the target offers accepted, then its chunks acked one by one (each op acks the target's latest reliable frame, so repeated ops walk a whole stream to its end);
- discovery announcements with every field chosen (frame size, name, metadata, channel, move, time roles, message limit, device id);
- replays of recent frames, unchanged or with a byte flipped, from the same or another peer;
- "reflections": the target's own latest frame on a port, with a few bytes changed, sent back by a peer (requests become answers: stream offers, pairing, diagnostics);
- pairing, played honestly from either side: a joiner's request, proof and done message in the target's pairing window, or a member's offer and sealed installation key for the target's own pairing attempt (each with a tag the input may spoil);
- answers to the target's latest diagnostics request: a Pong, a Report, a BurstAck (possibly "busy"), an ApplyAck, a BurstDone, or burst probes, with the payload the input picks and either the request's session or a chosen one — or, automatically, the reply the pending request calls for (Ping→Pong, Collect→Report, BurstRequest→BurstAck, Apply→ApplyAck), so one operation answers whatever the procedure waits for;
- a peer running the diagnostics protocol against the target: a Ping, Collect, BurstRequest or Apply (chosen session, attempt number, the step table or rate and power from the input), then the target's answer read back — a busy BurstAck retried up to twice, a burst waited out to its BurstDone when asked;
- the target's own actions: messages (reliable, latest-only, broadcast, with a deadline), streams, a pairing window or a pairing attempt, a blocking diagnostics procedure against a peer — ping, measure, diagnose, optimize, deep discovery, with the procedure's arguments from the input (the peers' operations go on while it waits) — discovery queries and channel moves, a radio that refuses frames for a while, a peer rebooting;
- time passing.

The peers seal and tag as `Security` does, with the key the harness holds, so authenticated traffic gets past the tag checks into the replay window, the ack binding and the services behind it. What isn't covered: the ESP-NOW transport itself (platform code).

`NOWTP_FUZZ_VERBOSE=1` prints, after each input, what it reached: frames and messages in, challenges and verified epochs, replays rejected, peers, time sync rounds, streams (in, out, progress, and the last incoming and outgoing streams' done statuses), the key, the last pairing's outcome and the diagnostics procedures run.

## Running

clang with libFuzzer is needed (any clang ≥ 14; the official LLVM release tarball works without installing).

```sh
cmake -S . -B ../build-fuzz -DNOWTP_FUZZ=ON -DNOWTP_BUILD_TESTS=OFF \
      -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_CXX_FLAGS=-O1
cmake --build ../build-fuzz -j
python3 test/fuzz/seeds.py ../build-fuzz/seeds      # hand-written scenarios
mkdir -p ../build-fuzz/corpus
../build-fuzz/test/fuzz/fuzz_frames -max_len=4096 -max_total_time=1200 \
      ../build-fuzz/corpus ../build-fuzz/seeds/frames
```

`-fork=N -ignore_crashes=1` runs N workers and keeps going after a crash. A crash leaves `crash-<sha1>` in the current directory (or `-artifact_prefix`); `fuzz_frames crash-<sha1>` replays it. Each crash found becomes a host test in `test/test_main.cpp` with its fix.

## Nightly

`.github/workflows/fuzz-nightly.yml` runs `fuzz_frames` for 18 minutes a day (`-fork=4`, `-max_total_time=1080`) on the seeds above plus the corpus the previous nights grew: `build/corpus` is restored from the Actions cache and saved again after the run, and uploaded as an artifact every night, so every input libFuzzer keeps as interesting carries over.
The committed seeds are always the base — a cache miss starts over from them.

A crash fails the job and leaves `crash-<sha1>` (or `timeout-<sha1>`) in the run's artifacts: replay it and turn it into a host test in `test/test_main.cpp` with its fix, as above.
The job does not pass `-ignore_crashes`: one crash a night is enough to act on, and a green night means the run found none.

After the run the job replays every corpus input once with `NOWTP_FUZZ_VERBOSE=1` and counts the states the inputs reach — streams in and out, progress mid-transfer, time sync rounds, verified epochs, diagnostics procedures, pairings — the protocol-level coverage counters, next to libFuzzer's own `cov:` counters in the run's log.
The 60 s `fuzz-smoke` job in `ci.yml` stays the per-push check.
