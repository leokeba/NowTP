#!/usr/bin/env python3
"""Writes seed inputs for fuzz_frames (test/fuzz/README.md) into DIR/frames.

Each seed is a short scenario in the harness's input language: two
configuration bytes, then operations (see Harness::op() in fuzz_frames.cpp).
They reach the deeper states quickly: a verified epoch, a reassembled
message, a time reference followed, a calibration round run, a stream offered
and acked to its end, a stream left idle past its 30 s timeout, an offer left
unanswered past its deadline, a pairing
window, diagnostics procedures answered by the peers.

usage: seeds.py DIR
"""
import os
import struct
import sys

# Operation codes (Harness::op()).
RAW, MESSAGE, WAIT, CHALLENGE, ACK, TIME, ANNOUNCE, REPLAY, REFLECT, SEND, STREAM, PAIR, REBOOT, BUSY, DISCOVER, \
    JOINER, MEMBER, DIAGPROC, DIAGREPLY, CAL, STREAMRECV, DIAGREQ = (0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
                                                                     16, 17, 18, 19, 20, 21, 22)
# Port selectors of MESSAGE.
APP, STREAMS, TIMESYNC, SECURITY, DIAG, DISCOVERY = range(6)
# Mode bits.
KEY, OPTIONAL_AUTH, CANDIDATE, REFERENCE, HEAP_LIMIT, WIDE, LONGRANGE = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40


def u16(v):
    return struct.pack("<H", v)


def u32(v):
    return struct.pack("<I", v)


def wait(ms):
    # The harness reads the byte as ms-1 below 0x80, and as 10x the low bits
    # at or above it: exact only up to 128, then multiples of 10.
    return bytes([WAIT, 0, ms - 1]) if ms <= 128 else bytes([WAIT, 0, 0x80 | min(ms // 10, 127)])


def message(peer, port, payload, flags=0x01, how=0, extra=b""):
    """how: bit0 explicit id, bits1-2 auth (1 sealed, 2 chosen sequence, 3 bad tag),
    bit3 1470-byte frames, bit4 fragment, bit5 bad CRC, bit6 skip mask, bit7 reverse."""
    out = bytes([MESSAGE, peer, port]) + u16(len(payload)) + payload + bytes([flags, how]) + extra
    if how & 0x10 or len(payload) > 200:
        out += u16(100)  # fragment size
    return out


def diagproc(peer, b, extra=b""):
    """DIAGPROC: the target runs a blocking diagnostics procedure against `peer`.
    b & 7: 0 ping, 1 measure, 2 diagnose, 3 optimize, 4 deep discovery; the
    higher bits are the procedure's options (see op() case 18 in fuzz_frames.cpp).
    extra: the option bytes the procedure reads from the input, in order."""
    return bytes([DIAGPROC, peer, b]) + extra


def diagreply(peer, how, step=0, body=b"", flags=0, mhow=0):
    """DIAGREPLY: an answer to the target's latest diagnostics request to `peer`;
    the session is taken from that request, so a seed need not know it.
    how bits 0-6 pick the reply type (0 Pong, 1 Report, 2 BurstAck, 3 ApplyAck,
    4 BurstDone, 5 a burst probe, 7 any byte), 0x08 a chosen session (then u16),
    0x10 a resize one byte longer (then u8), 0x20 auto: the reply follows the
    request the target made (Ping->Pong, Collect->Report, BurstRequest->BurstAck,
    Apply->ApplyAck). 6 or 7 in the low bits pick any type byte (then u8).
    step: the reply-power / burst-step byte. body: the payload
    after the 4-byte header (type, session, step)."""
    out = bytes([DIAGREPLY, peer, how])
    if (how & 7) >= 6 and not how & 0x20:
        out += bytes([0])  # the type: any byte
    if how & 0x08 and not how & 0x20:
        out += u16(0x1234)  # the session
    out += bytes([step])
    out += bytes([len(body)]) + body
    if how & 0x10:
        out += bytes([len(body) + 5])  # resize one byte longer than the reply is
    return out + bytes([flags, mhow])


def diagreq(peer, how, body=b"", flags=0x01, mhow=0, session=None, attempt=None):
    """DIAGREQ: a peer sends a diagnostics request to the target and reads the
    answer back. how bits 0-2 pick the request (0 Ping, 1 Collect, 2 BurstRequest,
    3 Apply; >=4 a type byte from body), 0x08 a chosen session (then u16),
    0x10 an attempt number (then u8), 0x20 wait for BurstDone after a BurstRequest.
    body: for BurstRequest, perStep u8 + n u8 + 2n bytes (rate, power per step);
    for Apply, rate u8 + power u8; for type>=4, the type byte.
    session/attempt: written when the corresponding how bit is set.
    flags/mhow: the message() trailer (flags, how) appended after the body."""
    out = bytes([DIAGREQ, peer, how])
    if (how & 7) >= 4:
        out += body[:1]  # the type byte
        body = body[1:]
    if session is not None:
        out += u16(session)
    if attempt is not None:
        out += bytes([attempt])
    out += body
    out += bytes([flags, mhow])
    return out


def seeds():
    s = {}
    body = bytes(range(40))
    # Plain messages, single and fragmented, reliable, then acked duplicates.
    s["plain"] = bytes([0, 0]) + wait(50) + message(0, APP, body) + wait(20) + message(1, APP, bytes(600), how=0x10) + \
        wait(50) + bytes([REPLAY, 0, 0, 0]) + wait(20)
    # A sealed message: challenge, answer, then the retry is delivered.
    s["sealed"] = bytes([KEY, 0]) + wait(50) + message(0, APP, body, how=0x02) + wait(5) + \
        bytes([CHALLENGE, 0, 0, 3]) + wait(5) + message(0, APP, body, how=0x02) + wait(5) + \
        message(0, APP, body, how=0x04, extra=bytes([1])) + wait(5) + message(0, APP, bytes(900), how=0x12) + wait(50)
    # The replay window: numbers behind, ahead, and far ahead.
    s["window"] = bytes([KEY, 0]) + message(1, APP, body, how=0x02) + wait(3) + bytes([CHALLENGE, 1, 0x02]) + u32(100) + \
        bytes([3]) + wait(3) + message(1, APP, body, how=0x04, extra=bytes([0x80]) + u32(101)) + \
        message(1, APP, body, how=0x04, extra=bytes([0x80]) + u32(101)) + \
        message(1, APP, body, how=0x04, extra=bytes([0x80]) + u32(40)) + \
        message(1, APP, body, how=0x04, extra=bytes([0x80]) + u32(0xFFFFFFF0)) + wait(10)
    # Discovery: a peer announces a large frame size and is the time reference.
    ann = bytes([ANNOUNCE, 2, 0]) + u16(1470) + bytes([4]) + b"ref1" + bytes([0, 0x04 | 0x02, 1]) + u32(16384) + \
        bytes([0]) + bytes([0x80, 0])
    # Then answers a round of requests (one every 15 ms) with sensible times, twice.
    def response(prev):
        return bytes([TIME, 2, 0, 0]) + u32(300) + bytes([0]) + u32(50) + bytes([0, prev, 0]) + u32(0)
    round_ = b"".join(response(0xFF if i == 0 else i - 1) + wait(15) for i in range(8))
    s["timeref"] = bytes([WIDE, 0]) + ann + wait(30) + round_ + wait(900) + round_ + wait(20) + \
        bytes([TIME, 2, 0x02, 1, 3]) + u32(20) + wait(1000)
    # The target sends to a peer that announced 1470-byte frames, then the peer goes back to 250.
    small = bytes([ANNOUNCE, 0, 0]) + u16(250) + bytes([2]) + b"p0" + bytes([0, 0x04, 1]) + u32(16384) + bytes([0]) + \
        bytes([0x80, 0])
    big = bytes([ANNOUNCE, 0, 0]) + u16(1470) + bytes([2]) + b"p0" + bytes([0, 0x04, 1]) + u32(16384) + bytes([0]) + \
        bytes([0x80, 0])
    s["frame_size"] = bytes([WIDE, 0]) + big + wait(10) + bytes([SEND, 0]) + u16(3000) + bytes([0x11]) + wait(2) + \
        small + wait(5) + bytes([ACK, 0, 0x08 | 0x02]) + u16(0) + bytes([0, 2]) + u16(1) + u16(2) + bytes([40]) + wait(300)
    # A stream offered to the target, and one from it.
    offer = bytes([1]) + u32(7) + u32(1000) + u32(400) + bytes([0, 2, 3]) + b"hdr"
    s["stream"] = bytes([0, 0]) + message(0, STREAMS, offer) + wait(20) + \
        message(0, STREAMS, bytes([4]) + u32(7) + u32(0) + bytes(400), how=0x10) + wait(20) + \
        bytes([STREAM, 1]) + u16(5000) + u16(1000) + bytes([2, 0]) + wait(20) + bytes([REFLECT, 1, 0, 1, 0, 2, 0x01, 0]) + wait(100)
    # A stream offered to the target, then silence past the idle timeout:
    # the fuzz twin of stream_idle_timeout_ignores_invalid_chunks
    # (test/misc_tests.cpp:604). The offer below is the one the `stream` seed
    # uses (topic 0, so accept() takes it, chunk 400, window 2, size 1000);
    # the peer then sends nothing, so Streams::tick must give up with
    # Status::Timeout at lastActivity + kIdleTimeoutMs (30000, stream.h:83).
    # The waits total 25 * 1270 = 31750 ms, past 30 s; each wait() op
    # carries at most 1270 ms, hence the repeats.
    # kMaxSimMs (fuzz_frames.cpp:50) passes 30 s so the waits run, and
    # accept() records the done Status for report() to show as Timeout.
    s["stream_idle_timeout"] = bytes([0, 0]) + message(0, STREAMS, offer) + wait(1270) * 25
    # The outgoing twin of stream_idle_timeout: the target offers a stream,
    # the peer acks the offer frame (after a wait, so the offer has gone
    # out) but never answers it, so tick() finishes the offering stream
    # with Status::Timeout at its deadline (now + timeoutMs, the 10 s
    # default; stream.cpp:665-668). The waits total 9 * 1270 = 11430 ms,
    # past that deadline; without the ack the engine resends the offer and
    # the completion, not tick(), ends the stream. Case 11 records the
    # done Status for report() to show as Timeout.
    s["stream_offer_timeout"] = bytes([0, 0]) + bytes([STREAM, 0]) + u16(300) + u16(150) + bytes([12, 0]) + \
        wait(20) + bytes([ACK, 0, 0x00]) + u16(0) + bytes([0, 0]) + wait(1270) * 9
    # A follower asking the acting reference to measure it: a calibration
    # request (5 s interval), then stamped answers to the reference's round --
    # one request every 15 ms once the 2 s the request schedules it for is up,
    # so a CAL op every 15 ms from there walks the round to its end.
    s["calibrate"] = bytes([REFERENCE, 0]) + bytes([CAL, 0, 5]) + wait(250) * 8 + wait(1) + \
        b"".join(bytes([CAL, 0, 0]) + wait(15) for _ in range(9)) + wait(301) + wait(20)
    # A stream the target offers, accepted, and its chunks acked: the accept op
    # acks the target's latest reliable frame (a chunk once the chunks are out,
    # the offer while it waits), so repeated ops walk the stream to its end
    # frame, which gets acked too. The window byte's 0x08 bit asks for the
    # stream's progress, so the acks of its two chunks run the progress callback.
    s["streamack"] = bytes([0, 0]) + bytes([STREAM, 0]) + u16(300) + u16(150) + bytes([12, 0]) + wait(20) + \
        bytes([STREAMRECV, 0, 0x00]) + u16(0) + bytes([0, 0]) + wait(20) + \
        bytes([ACK, 0, 0x00]) + u16(0) + bytes([1, 0]) + wait(20) + \
        bytes([ACK, 0, 0x00]) + u16(0) + bytes([0, 0]) + wait(20) + wait(20)
    # streamack under the heap limit: same walk, mode byte HEAP_LIMIT and limits
    # byte 0, so the Harness caps NowTP's operator new at heapUsed() + 4096.
    # The progress callback runs inside NowTP's chunkDone (counted by the
    # simulator), so this reaches that counted path under a limit by seed,
    # not only by mutation; it must not allocate there.
    s["streamack_heap"] = bytes([HEAP_LIMIT, 0]) + bytes([STREAM, 0]) + u16(300) + u16(150) + bytes([12, 0]) + wait(20) + \
        bytes([STREAMRECV, 0, 0x00]) + u16(0) + bytes([0, 0]) + wait(20) + \
        bytes([ACK, 0, 0x00]) + u16(0) + bytes([1, 0]) + wait(20) + \
        bytes([ACK, 0, 0x00]) + u16(0) + bytes([0, 0]) + wait(20) + wait(20)
    # A pairing window with a request in it, and an attempt to join.
    req = bytes([3]) + bytes(range(32)) + bytes(range(16))
    s["pairing"] = bytes([KEY, 0]) + bytes([PAIR, 0, 0x80 | 20]) + message(1, SECURITY, req) + wait(20) + \
        bytes([REFLECT, 1, 2, 1, 0, 4, 0x01, 0]) + wait(50) + bytes([PAIR, 0, 20]) + bytes([REFLECT, 1, 0x80 | 2, 0, 0x01, 0]) + wait(50)
    # Honest pairings, each way. Inside a procedure each operation runs at one
    # of its waits (a few ms); WAIT operations only let it run on.
    idle = bytes([WAIT, 0, 0]) * 12
    s["pair_member"] = bytes([KEY, 0]) + bytes([PAIR, 0, 0x80 | 100]) + bytes([JOINER, 1, 0]) + idle + \
        bytes([JOINER, 1, 1]) + idle + bytes([JOINER, 1, 2]) + idle + wait(10)
    s["pair_joiner"] = bytes([0, 0]) + bytes([PAIR, 0, 100]) + idle + bytes([MEMBER, 2, 0]) + idle + \
        bytes([MEMBER, 2, 1]) + idle + wait(50) + message(2, APP, bytes(20), how=0x02) + wait(5) + \
        bytes([CHALLENGE, 2, 0, 3]) + wait(5) + message(2, APP, bytes(20), how=0x02) + wait(20)
    # Diagnostics: a ping and a burst request.
    s["diag"] = bytes([0, 0]) + message(0, DIAG, bytes([8, 1, 0, 0])) + wait(20) + \
        message(0, DIAG, bytes([4, 2, 0, 0, 5, 2, 1, 40, 2, 40])) + wait(300)
    # The target's blocking diagnostics procedures, answered by the peers.
    # Inside a procedure each operation runs at one of its waits (a few ms);
    # a reply that arrives when nothing of its kind is pending is dropped, as
    # on a real network. The auto replies follow whatever request the target
    # made (Ping->Pong, Collect->Report, BurstRequest->BurstAck,
    # Apply->ApplyAck), so they answer a procedure's requests whenever they
    # land; BurstDone and the busy answer are explicit. A diagnose run needs
    # about fifty operations — its burst phases eat one per step — so the
    # tails repeat an auto pair plus a BurstDone, which keeps every wait
    # answered without the seed having to know the schedule.
    # The Report body: 16 steps. Step 0 (20 dBm) lost with a very weak RSSI
    # (a weak signal to report), steps 1-5 (17 down to 8 dBm) received with
    # RSSI falling 1 dB per dB of power (a power response just under the 0.5
    # bound, so diagnose() reports it, and a ceiling below the driver's 20),
    # 5 and 2 dBm lost, and every OFDM step lost (OFDM fails at every power).
    mixed = bytes([16, 0, 150, 100, 199, 100, 198, 100, 197, 100, 196, 100, 195, 0, 0, 0, 0]) + \
        bytes([0, 0]) * 8
    auto = diagreply(0, 0x20, body=mixed)  # follows whatever request the target made
    done = diagreply(0, 4)  # BurstDone
    busy = diagreply(0, 2, body=bytes([0, 1]))  # a BurstAck: the peer stays busy (data[5] & 1)
    probe = [diagreply(0, 5, step=i % 4, body=bytes([0, 1])) for i in range(4)]  # burst probes, steps 0-3
    # The burst probes feed the reverse direction's counters, so the peer's
    # transmit ceiling gets found too.
    tail = (auto * 2 + done + probe[0] + probe[1] + probe[2] + probe[3]) * 8
    s["diag_ping"] = bytes([0, 0]) + diagproc(0, 0x08) + diagreply(0, 0x20, step=68, body=bytes([68])) * 3 + wait(100)
    # measure: two steps at 16 dBm B2M, two frames each way.
    s["diag_measure"] = bytes([0, 0]) + diagproc(0, 0x31, bytes([1, 1, 16, 1, 16, 1])) + \
        auto * 6 + probe[0] * 2 + probe[1] * 2 + probe[2] + probe[3] + done * 3 + wait(300)
    s["diag_diagnose"] = bytes([0, 0]) + diagproc(0, 0x02, bytes([0])) + tail + wait(500)
    # optimize: applies, so the peer answers ApplyAck; the reliable verify probe
    # is acknowledged by the peer's engine.
    s["diag_optimize"] = bytes([0, 0]) + diagproc(0, 0x43, bytes([0, 242])) + tail + auto * 4 + wait(1000)
    # a peer that stays busy: measure()'s reverse direction yields up to twenty
    # times and then reports QueueFull. Each cycle eats the busy answer and one
    # operation for the yield.
    s["diag_busy"] = bytes([0, 0]) + diagproc(0, 0x21, bytes([0, 0, 16, 0])) + busy * 45
    # a ping answered only at reduced power: the first attempt's 400 ms wait
    # eats one operation per 5 ms (80 waits), the second attempt gets a Pong,
    # and the full-power retry goes unanswered — diagnose() then reports that
    # the peer only heard us at lower power.
    s["diag_retry"] = bytes([0, 0]) + diagproc(0, 0x02, bytes([0])) + wait(1) * 80 + auto + wait(1) * 2
    # a diagnose whose peer never answers: every attempt times out, and the
    # report says PeerUnresponsive.
    s["diag_noreply"] = bytes([0, 0]) + diagproc(0, 0x02, bytes([0]))
    # A peer that hears none of our frames: Reports with no step received, so
    # diagnose() reports DoesNotHearUs for both sides.
    blank = diagreply(0, 0x20)  # auto, no body
    s["diag_blank"] = bytes([0, 0]) + diagproc(0, 0x02, bytes([0])) + (blank * 2 + done) * 14 + wait(500)
    # The target's radio has Long Range (mode bit), and the peer's Report
    # receives every rate but the two long-range steps -- the ladder with
    # Long Range on has 16 steps, B1M through MCS7 then LR500K and LR250K:
    # the long-range steps come back empty, so diagnose() reports
    # LongRangeUnavailable. The Report body: 16 steps, the first 14 received
    # (100 clamps to the frames per step), the two long-range ones not.
    lronly = bytes([16]) + bytes([100, 199]) * 14 + bytes([0, 0]) * 2
    lr_auto = diagreply(0, 0x20, body=lronly)  # follows whatever request the target made
    lr_tail = (lr_auto * 2 + done + probe[0] + probe[1] + probe[2] + probe[3]) * 8
    s["diag_longrange"] = bytes([LONGRANGE, 0]) + diagproc(0, 0x02, bytes([0])) + lr_tail + wait(500)
    # deep discovery: while the channels are scanned, one peer sends foreign
    # (non-NowTP) traffic and the peers announce; the last announcement (from
    # another channel, 250-byte frames only) is the one the report sees.
    ann = bytes([ANNOUNCE, 0, 0]) + u16(1470) + bytes([2]) + b"a0" + bytes([0, 0x04, 1]) + u32(16384) + bytes([0])
    ann2 = bytes([ANNOUNCE, 0, 0]) + u16(250) + bytes([2]) + b"a1" + bytes([0, 0x04, 7]) + u32(16384) + bytes([0])
    raw = bytes([RAW, 0]) + u16(8) + bytes([0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0])
    s["diag_deep"] = bytes([0, 0]) + diagproc(0, 0x34, bytes([1])) + \
        raw + ann + ann + ann2 + wait(2000)
    # Inbound diagnostics: a peer runs the protocol against the target.
    # Ping with attempt>0: the target lowers the reply power (187-188).
    s["diag_inbound_ping"] = bytes([0, 0]) + diagreq(0, 0x10, attempt=2) + wait(50)
    # Collect: burst frames feed the counter, then Collect reads them back.
    s["diag_inbound_collect"] = bytes([0, 0]) + \
        b"".join(message(0, DIAG, bytes([1, 7, 0, st, 0])) for st in range(3)) + wait(5) + \
        diagreq(0, 0x09, session=7) + wait(5) + \
        diagreq(0, 0x09, session=9) + wait(50)
    # Apply then Ping: the peer rate changes, so the Ping reply reports it (193, 305-317).
    s["diag_inbound_apply"] = bytes([0x80, 0]) + \
        diagreq(0, 0x0B, body=bytes([2, 60]), session=1) + wait(5) + \
        diagreq(0, 0x00) + wait(50)
    # BurstRequest with unusable rates (LR without Long Range, invalid): tick skips (353-354).
    s["diag_inbound_burst"] = bytes([0, 0]) + \
        diagreq(0, 0x2A, body=bytes([2, 3, 21, 40, 200, 40, 1, 40]), session=5) + wait(300)
    # A busy target (its own procedure running): BurstRequest and Apply get busy acks (274-276).
    s["diag_inbound_busy"] = bytes([0x80, 0]) + \
        diagproc(0, 0x21, bytes([0, 0, 16, 0])) + \
        diagreq(0, 0x0A, body=bytes([2, 1, 1, 40]), session=3) + bytes([1, 0]) * 3 + \
        diagreq(0, 0x0B, body=bytes([2, 60]), session=4) + bytes([1, 0]) * 3 + \
        diagreply(0, 0x02, body=bytes([0, 1])) * 45
    # Wrong session: a second BurstRequest finishes the first (finishBurst path).
    s["diag_inbound_session"] = bytes([0, 0]) + \
        diagreq(0, 0x0A, body=bytes([2, 2, 1, 40, 1, 40]), session=0x11) + wait(3) + \
        diagreq(0, 0x0A, body=bytes([2, 2, 1, 40, 1, 40]), session=0x22) + wait(300)
    # Queue full: fill the tx queue (busyReplies holds the frames), then a
    # BurstRequest whose acknowledgement cannot be sent (restore on send failure).
    s["diag_inbound_queuefull"] = bytes([0, 0]) + \
        bytes([BUSY, 0, 7]) + \
        b"".join(bytes([SEND, 0]) + u16(4) + bytes([0]) for _ in range(4)) + \
        b"".join(bytes([SEND, 0]) + u16(4) + bytes([8]) for _ in range(4)) + \
        diagreq(0, 0x0A, body=bytes([2, 2, 1, 40, 1, 40]), session=6) + wait(400)
    return s


def trailing_wait_ms(data):
    """Total of the trailing WAIT ops, in ms. WAIT ops are 3 bytes,
    [WAIT, peer, t], with t < 0x80 meaning t + 1 ms and t >= 0x80 meaning
    10 * (t & 0x7F) ms."""
    total, i = 0, len(data) - 3
    while i >= 0 and data[i] == WAIT:
        t = data[i + 2]
        total += 10 * (t & 0x7F) if t & 0x80 else t + 1
        i -= 3
    return total


def check_idle_timeout_seed(data):
    """The trailing WAIT ops of stream_idle_timeout must total past
    Streams::kIdleTimeoutMs (30000, src/nowtp/stream.h:83): below it the
    idle deadline never fires."""
    total = trailing_wait_ms(data)
    assert total > 30000, f"stream_idle_timeout waits only {total} ms"


def check_offer_timeout_seed(data):
    """The trailing WAIT ops of stream_offer_timeout must total past the
    default step deadline, Streams::kDefaultStreamTimeoutMs (10000,
    src/nowtp/stream.h:42): below it the unanswered offer never times out."""
    total = trailing_wait_ms(data)
    assert total > 10000, f"stream_offer_timeout waits only {total} ms"


def check_streamack_heap_seed(streamack, streamack_heap):
    """streamack_heap must be streamack with only the mode byte changed to
    HEAP_LIMIT (limits byte stays 0): the same STREAM op and accept/ack walk,
    under the heap limit and nothing else."""
    assert streamack_heap == bytes([HEAP_LIMIT, 0]) + streamack[2:], \
        "streamack_heap must differ from streamack only in its mode byte"


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    all_seeds = seeds()
    check_idle_timeout_seed(all_seeds["stream_idle_timeout"])
    check_offer_timeout_seed(all_seeds["stream_offer_timeout"])
    check_streamack_heap_seed(all_seeds["streamack"], all_seeds["streamack_heap"])
    out = os.path.join(sys.argv[1], "frames")
    os.makedirs(out, exist_ok=True)
    for name, data in all_seeds.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(data)
    print(f"frames: {len(all_seeds)} seeds in {out}")


if __name__ == "__main__":
    main()
