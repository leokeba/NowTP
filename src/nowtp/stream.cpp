// NowTP - transport protocol over ESP-NOW
// SPDX-License-Identifier: MIT
#include "stream.h"

#include <algorithm>

namespace nowtp {

using wire::getU32;
using wire::putU32;

namespace {

constexpr size_t kDataHeader = 9;       // type, id, offset
constexpr size_t kOfferFixed = 15;      // type, id, size, chunk, topic, window
constexpr size_t kMaxHeldBytes = 64 * 1024;
// Total bytes an offered stream may claim. Streams carry firmware images and
// files, so this is past any real image; an offer beyond it is refused, since
// its one small valid chunk every <30 s would keep an incoming slot alive
// forever (each data frame refreshes lastActivity) and starve other peers.
constexpr size_t kMaxStreamSize = 16 * 1024 * 1024;
// A reliable message can still fail, e.g. when the radio loses one frame
// three times in a row; over a long stream that happens, so steps are retried.
constexpr uint8_t kAttempts = 5;

enum ResultCode : uint8_t { kResultOk = 0, kResultChecksum = 1, kResultIncomplete = 2 };
enum RejectReason : uint8_t { kRefused = 0, kTooLarge = 1, kBusy = 2 };

inline bool reached(uint32_t now, uint32_t deadline) {
    return static_cast<int32_t>(now - deadline) >= 0;
}

constexpr uint32_t kRetryMs = 5;  // a chunk the send queue (or the heap) refused
// Heap a stored callback takes (see Callback): a std::function and its control block.
constexpr size_t kCallbackBytes = 64;

SendOptions reliableWithin(uint32_t timeoutMs) {
    SendOptions o;
    o.reliable = true;
    o.timeoutMs = timeoutMs;
    return o;
}

}  // namespace

constexpr size_t Streams::kMaxHeader;
constexpr size_t Streams::kMaxOutgoing;
constexpr size_t Streams::kMaxIncoming;
constexpr uint32_t Streams::kIdleTimeoutMs;

struct Streams::Out {
    struct Chunk {
        uint32_t offset;
        Bytes frame;  // data message, kept until acknowledged; malloc()ed
        size_t len;   // of the data in it
        uint8_t attempts;
        bool queued;
    };
    uint32_t id = 0;
    // Names it in chunk completions, with the chunk's index: they capture no
    // more than std::function holds without heap (8 bytes on a 32-bit ESP32).
    uint16_t tag = 0;
    Mac dst;
    uint32_t size = 0;
    // Callbacks run with the lock let go (CallbackGate), when another task may
    // finish the stream: each call holds its own reference.
    Callback<bool(uint32_t, uint8_t*, size_t)> read;
    Callback<void(Status)> done;
    StreamOptions options;
    Callback<void(uint32_t, uint32_t)> progress;
    bool reading = false;  // in `read`: chunks are read in order, once each
    enum Phase : uint8_t { Offering, Sending } phase = Offering;
    std::vector<uint8_t> offer;
    uint8_t offerAttempts = 0;
    uint32_t next = 0;       // next offset to read
    uint32_t confirmed = 0;  // bytes acknowledged
    uint32_t crc = 0;        // over the bytes read so far
    std::vector<Chunk> chunks;  // at most `window`, reserved
    bool endQueued = false;
    uint8_t endAttempts = 0;
    uint32_t deadline = 0;
};

struct Streams::In {
    // A chunk that arrived early: the message's reassembly buffer, taken
    // over, or a copy of a single-frame one. `block` is malloc()ed.
    struct Held {
        uint32_t offset;
        uint8_t* block;
        const uint8_t* data;
        size_t len;
    };
    ~In() {
        for (size_t i = 0; i < heldCount; ++i) heap::release(held[i].block);
        heap::release(held);
    }
    Mac src;
    uint32_t id = 0;
    uint32_t size = 0;
    uint32_t chunk = 0;
    uint8_t window = 1;
    uint32_t expected = 0;
    uint32_t crc = 0;
    Callback<bool(uint32_t, const uint8_t*, size_t)> write;  // the StreamSink, as for Out's callbacks
    Callback<void(Status)> done;
    bool writing = false;  // in `write`: bytes are written in order, once each
    Held* held = nullptr;  // window - 1 entries, malloc()ed
    size_t heldCount = 0;
    uint32_t lastActivity = 0;
};

Streams::Streams(Engine& engine, std::function<uint32_t()> random) : engine_(engine), random_(std::move(random)) {
    out_.reserve(kMaxOutgoing);
    in_.reserve(kMaxIncoming);
    if (!random_) random_ = [] { return 1u; };
}

Streams::~Streams() {
    stop();
}

void Streams::start() {
    running_ = true;
    engine_.listen(kStreamPort, [this](const Message& m) { handle(m); });
}

void Streams::stop() {
    if (!running_) return;
    engine_.listen(kStreamPort, ReceiveHandler());
    running_ = false;
    while (!out_.empty()) finishOut(out_.front()->id, Status::Cancelled);
    while (!in_.empty()) finishIn(in_.front()->src, in_.front()->id, Status::Cancelled);
}

Streams::Out* Streams::findOut(uint32_t id) {
    for (auto& o : out_) {
        if (o->id == id) return o.get();
    }
    return nullptr;
}

Streams::In* Streams::findIn(const Mac& src, uint32_t id) {
    for (auto& i : in_) {
        if (i->id == id && i->src == src) return i.get();
    }
    return nullptr;
}

void Streams::control(const Mac& dst, uint8_t type, uint32_t id, uint8_t value, bool withValue) {
    uint8_t msg[6];
    msg[0] = type;
    putU32(msg + 1, id);
    msg[5] = value;
    engine_.send(dst, kStreamPort, msg, withValue ? 6 : 5, reliableWithin(5000), CompletionHandler(), now_);
}

// ---------------------------------------------------------------------------
// Sending

Status Streams::send(const Mac& dst, uint32_t size, StreamReader read, StreamDone done, const StreamOptions& options,
                     uint32_t now, uint32_t* idOut) {
    now_ = now;
    if (!running_) return Status::InvalidState;
    if (dst.isBroadcast() || !read || options.header.size() > kMaxHeader || options.chunkSize == 0 ||
        options.window == 0) {
        return Status::InvalidArgument;
    }
    if (size > kMaxStreamSize) return Status::TooLarge;
    if (uint64_t{options.chunkSize} + kDataHeader > engine_.config().maxMessageSize) return Status::TooLarge;
    if (out_.size() >= kMaxOutgoing) return Status::QueueFull;

    std::unique_ptr<Out> o(new Out());
    do {
        o->id = random_();
    } while (o->id == 0 || findOut(o->id));
    do {
        o->tag = ++nextTag_;
    } while (o->tag == 0 || [this, &o] {
        for (const auto& x : out_) {
            if (x->tag == o->tag) return true;
        }
        return false;
    }());
    o->dst = dst;
    o->size = size;
    o->read.set(std::move(read));
    o->done.set(std::move(done));
    o->options = options;
    if (o->options.timeoutMs == 0) o->options.timeoutMs = kDefaultStreamTimeoutMs;  // 0 is "the default"
    o->progress.set(options.progress);
    o->chunks.reserve(options.window);

    o->offer.resize(kOfferFixed + options.header.size());
    o->offer[0] = kOffer;
    putU32(o->offer.data() + 1, o->id);
    putU32(o->offer.data() + 5, size);
    putU32(o->offer.data() + 9, options.chunkSize);
    o->offer[13] = options.topic;
    o->offer[14] = options.window;
    if (!options.header.empty()) memcpy(o->offer.data() + kOfferFixed, options.header.data(), options.header.size());
    uint32_t id = o->id;
    out_.push_back(std::move(o));
    Status st = sendOffer(id);
    if (st != Status::Ok) {
        // Not started: report through the return value only.
        for (size_t i = 0; i < out_.size(); ++i) {
            if (out_[i]->id == id) out_.erase(out_.begin() + static_cast<std::ptrdiff_t>(i));
        }
        return st;
    }
    if (idOut) *idOut = id;
    return Status::Ok;
}

Status Streams::sendOffer(uint32_t id) {
    Out* o = findOut(id);
    if (!o) return Status::InvalidState;
    o->offerAttempts++;
    o->deadline = now_ + 2 * o->options.timeoutMs;  // the engine reports a lost offer first
    return engine_.send(o->dst, kStreamPort, o->offer.data(), o->offer.size(), reliableWithin(o->options.timeoutMs),
                        [this, id](Status s) {
                            now_ = engine_.now();
                            Out* x = findOut(id);
                            if (!x || x->phase != Out::Offering) return;
                            if (s == Status::Ok) {
                                x->deadline = now_ + x->options.timeoutMs;  // for the answer
                                return;
                            }
                            if (s == Status::Rejected || x->offerAttempts >= kAttempts || sendOffer(id) != Status::Ok) {
                                finishOut(id, s);
                            }
                        },
                        now_);
}

Status Streams::cancel(uint32_t id, uint32_t now) {
    now_ = now;
    Out* o = findOut(id);
    if (!o) return Status::InvalidArgument;
    control(o->dst, kAbort, id);
    finishOut(id, Status::Cancelled);
    return Status::Ok;
}

// `key`: the stream's tag, then the chunk's index (both 16 bits; only
// `window` chunks are in flight, so the index can't be mistaken).
void Streams::chunkDone(uint32_t key, Status s) {
    now_ = engine_.now();
    Out* o = nullptr;
    for (auto& x : out_) {
        if (x->tag == key >> 16) o = x.get();
    }
    if (!o) return;
    uint32_t id = o->id;
    size_t i = 0;
    while (i < o->chunks.size() && ((o->chunks[i].offset / o->options.chunkSize) & 0xFFFF) != (key & 0xFFFF)) ++i;
    if (i == o->chunks.size()) return;
    if (s == Status::Ok) {
        o->confirmed += static_cast<uint32_t>(o->chunks[i].len);
        o->chunks.erase(o->chunks.begin() + static_cast<std::ptrdiff_t>(i));
        if (o->progress) {
            Callback<void(uint32_t, uint32_t)> progress = o->progress;
            uint32_t confirmed = o->confirmed, size = o->size;
            GateScope open(engine_.callbackGate());
            progress(confirmed, size);
        }
    } else if (s == Status::Rejected || s == Status::Cancelled || s == Status::AuthFailed ||
               o->chunks[i].attempts >= kAttempts) {
        control(o->dst, kAbort, id);
        finishOut(id, s);
        return;
    } else {
        o->chunks[i].queued = false;  // send it again; the receiver ignores a duplicate
    }
    pump(id);
}

void Streams::pump(uint32_t id) {
    for (;;) {
        Out* o = findOut(id);
        // A task in the reader carries on from there once it returns.
        if (!o || o->phase != Out::Sending || o->reading) return;

        if (o->confirmed == o->size && o->chunks.empty()) {
            if (o->endQueued) return;
            uint8_t end[9];
            end[0] = kEnd;
            putU32(end + 1, id);
            putU32(end + 5, o->crc);
            o->endAttempts++;
            Status st = engine_.send(o->dst, kStreamPort, end, sizeof(end), reliableWithin(o->options.timeoutMs),
                                     [this, id](Status s) {
                                         now_ = engine_.now();
                                         Out* x = findOut(id);
                                         if (!x) return;
                                         if (s == Status::Ok) {
                                             x->deadline = now_ + x->options.timeoutMs;  // for the result
                                             return;
                                         }
                                         if (s == Status::Rejected || x->endAttempts >= kAttempts) {
                                             finishOut(id, s);
                                             return;
                                         }
                                         x->endQueued = false;  // tick() sends it again
                                         x->deadline = now_;  // spent on the result: a refused resend retries from here
                                     },
                                     now_);
            o = findOut(id);  // a completion may have finished the stream meanwhile
            if (!o) return;
            if (st == Status::QueueFull) {
                if (reached(now_, o->deadline)) o->deadline = now_ + kRetryMs;  // tick() retries by time
                return;
            }
            if (st != Status::Ok) {
                finishOut(id, st);
                return;
            }
            o->endQueued = true;
            o->deadline = now_ + 2 * o->options.timeoutMs;
            return;
        }

        Out::Chunk* c = nullptr;
        for (Out::Chunk& x : o->chunks) {
            if (!x.queued) {
                c = &x;
                break;
            }
        }
        if (!c) {
            // At most `window` chunks past the oldest unacknowledged one, so
            // the receiver never holds more than window - 1 early chunks.
            uint64_t span = o->chunks.empty() ? 0 : o->next - o->chunks.front().offset;
            if (o->next >= o->size || span >= static_cast<uint64_t>(o->options.window) * o->options.chunkSize) return;
            uint32_t len = std::min(o->options.chunkSize, o->size - o->next);
            Out::Chunk fresh;
            fresh.offset = o->next;
            fresh.len = len;
            fresh.attempts = 0;
            fresh.queued = false;
            fresh.frame.reset(static_cast<uint8_t*>(heap::allocate(kDataHeader + len)));
            if (!fresh.frame) {
                if (reached(now_, o->deadline)) o->deadline = now_ + kRetryMs;  // short heap: tick() tries again
                return;
            }
            fresh.frame[0] = kData;
            putU32(fresh.frame.get() + 1, id);
            putU32(fresh.frame.get() + 5, o->next);
            Callback<bool(uint32_t, uint8_t*, size_t)> read = o->read;
            uint32_t offset = o->next;
            o->reading = true;
            bool ok;
            {
                GateScope open(engine_.callbackGate());
                ok = read(offset, fresh.frame.get() + kDataHeader, len);
            }
            o = findOut(id);  // the reader, or another task, may have finished the stream
            if (!o) return;
            o->reading = false;
            if (!ok) {
                control(o->dst, kAbort, id);
                finishOut(id, Status::Cancelled);
                return;
            }
            o->crc = wire::crc32(fresh.frame.get() + kDataHeader, len, o->crc);
            o->next += len;
            o->chunks.push_back(std::move(fresh));  // within the reserved window
            continue;
        }

        uint32_t offset = c->offset;
        uint32_t key = static_cast<uint32_t>(o->tag) << 16 | ((offset / o->options.chunkSize) & 0xFFFF);
        Status st = engine_.send(o->dst, kStreamPort, c->frame.get(), kDataHeader + c->len,
                                 reliableWithin(o->options.timeoutMs), [this, key](Status s) { chunkDone(key, s); },
                                 now_);
        o = findOut(id);  // a completion may have finished the stream meanwhile
        if (!o) return;
        if (st == Status::QueueFull) {
            if (reached(now_, o->deadline)) o->deadline = now_ + kRetryMs;  // tick() retries by time
            return;
        }
        if (st != Status::Ok) {
            finishOut(id, st);
            return;
        }
        for (Out::Chunk& x : o->chunks) {
            if (x.offset != offset) continue;
            x.queued = true;
            x.attempts++;
        }
    }
}

void Streams::finishOut(uint32_t id, Status status) {
    for (size_t i = 0; i < out_.size(); ++i) {
        if (out_[i]->id != id) continue;
        std::unique_ptr<Out> o = std::move(out_[i]);  // detach, then call
        out_.erase(out_.begin() + static_cast<std::ptrdiff_t>(i));
        if (o->done) {
            GateScope open(engine_.callbackGate());
            o->done(status);
        }
        return;
    }
}

// ---------------------------------------------------------------------------
// Receiving

Streams::Write Streams::deliverChunk(const Mac& src, uint32_t id, const uint8_t* data, size_t len) {
    In* in = findIn(src, id);
    if (!in) return Write::Gone;
    if (in->expected + len > in->size) return Write::Failed;
    if (in->write) {
        Callback<bool(uint32_t, const uint8_t*, size_t)> write = in->write;
        uint32_t offset = in->expected;
        in->writing = true;
        bool ok;
        {
            GateScope open(engine_.callbackGate());
            ok = write(offset, data, len);
        }
        in = findIn(src, id);  // another task may have finished the stream
        if (!in) return Write::Gone;
        in->writing = false;
        if (!ok) return Write::Failed;
    }
    in->crc = wire::crc32(data, len, in->crc);
    in->expected += static_cast<uint32_t>(len);
    return Write::Ok;
}

void Streams::finishIn(const Mac& src, uint32_t id, Status status) {
    for (size_t i = 0; i < in_.size(); ++i) {
        if (in_[i]->id != id || in_[i]->src != src) continue;
        heap::Owned<In> s = std::move(in_[i]);
        in_.erase(in_.begin() + static_cast<std::ptrdiff_t>(i));
        if (s->done) {
            GateScope open(engine_.callbackGate());
            s->done(status);
        }
        return;
    }
}

void Streams::handle(const Message& m) {
    now_ = engine_.now();  // our last tick() may be long past
    if (m.len < 5) return;
    const uint8_t* d = m.data;
    uint32_t id = getU32(d + 1);
    switch (d[0]) {
        case kOffer: {
            if (m.len < kOfferFixed) return;
            if (findIn(m.src, id)) {
                control(m.src, kAccept, id);  // our accept was lost
                return;
            }
            uint32_t chunk = getU32(d + 9);
            uint8_t window = d[14];
            uint32_t size = getU32(d + 5);
            size_t headerLen = m.len - kOfferFixed;
            // In 64 bits: on the ESP32 a 32-bit sum wraps for a chunk near 2^32.
            if (chunk == 0 || window == 0 || uint64_t{chunk} + kDataHeader > engine_.config().maxMessageSize ||
                static_cast<size_t>(window - 1) * chunk > kMaxHeldBytes || headerLen > kMaxHeader ||
                size > kMaxStreamSize) {
                control(m.src, kReject, id, kTooLarge, true);
                return;
            }
            if (!acceptor_) {
                control(m.src, kReject, id, kRefused, true);
                return;
            }
            // Its state first, from malloc(); StreamInfo's header is a
            // std::vector, from operator new. Without the memory: busy.
            heap::Owned<In> in = heap::make<In>();
            if (in && window > 1) {
                in->held = static_cast<In::Held*>(heap::allocate((window - 1u) * sizeof(In::Held)));
                if (!in->held) in.reset();
            }
            if (in_.size() >= kMaxIncoming || !in || !heap::fits(headerLen + 2 * kCallbackBytes)) {
                control(m.src, kReject, id, kBusy, true);
                return;
            }
            StreamInfo info;
            info.peer = m.src;
            info.id = id;
            info.size = size;
            info.topic = d[13];
            info.header.assign(d + kOfferFixed, d + m.len);
            StreamSink sink;
            bool accepted;
            {
                Callback<bool(const StreamInfo&, StreamSink&)> acceptor = acceptor_;
                GateScope open(engine_.callbackGate());
                accepted = acceptor(info, sink);
            }
            if (!accepted) {
                control(m.src, kReject, id, kRefused, true);
                return;
            }
            // The acceptor re-entered, or another task called in meanwhile.
            if (!running_ || in_.size() >= kMaxIncoming || findIn(m.src, id)) {
                control(m.src, kReject, id, kBusy, true);
                if (sink.done) {
                    GateScope open(engine_.callbackGate());
                    sink.done(Status::Cancelled);
                }
                return;
            }
            in->src = m.src;
            in->id = id;
            in->size = info.size;
            in->chunk = chunk;
            in->window = window;
            in->write.set(std::move(sink.write));
            in->done.set(std::move(sink.done));
            in->lastActivity = now_;
            in_.push_back(std::move(in));  // within the reserved capacity
            control(m.src, kAccept, id);
            return;
        }
        case kAccept: {
            Out* o = findOut(id);
            if (!o || o->dst != m.src || o->phase != Out::Offering) return;
            o->phase = Out::Sending;
            o->deadline = now_;  // spent on the answer: a refusal below names its retry from here
            pump(id);
            return;
        }
        case kReject:
        case kAbort: {
            Out* o = findOut(id);
            if (o && o->dst == m.src) {
                finishOut(id, Status::Rejected);
                return;
            }
            if (d[0] == kAbort && findIn(m.src, id)) finishIn(m.src, id, Status::Cancelled);
            return;
        }
        case kData: {
            if (m.len < kDataHeader) return;
            In* in = findIn(m.src, id);
            if (!in) {
                control(m.src, kAbort, id);  // e.g. we restarted: tell the sender at once
                return;
            }
            if (in->writing) {
                m.refused = true;  // another task is in its sink: the sender sends this again
                return;
            }
            uint32_t offset = getU32(d + 5);
            const uint8_t* data = d + kDataHeader;
            size_t len = m.len - kDataHeader;
            if (len == 0 || len > in->chunk || offset < in->expected) return;  // duplicate
            in->lastActivity = now_;  // only chunks this case processes keep the slot alive
            if (offset > in->expected) {
                for (size_t i = 0; i < in->heldCount; ++i) {
                    if (in->held[i].offset == offset) return;
                }
                if (in->heldCount + 1 >= in->window) {
                    control(m.src, kAbort, id);
                    finishIn(m.src, id, Status::Rejected);
                    return;
                }
                In::Held h;
                h.offset = offset;
                h.len = len;
                h.data = data;
                h.block = m.buffer;  // a reassembled message's buffer: kept, not copied
                if (h.block) {
                    m.buffer = nullptr;
                } else {
                    h.block = static_cast<uint8_t*>(heap::allocate(len));
                    if (!h.block) {
                        m.refused = true;  // no memory to hold it: the sender sends it again
                        return;
                    }
                    memcpy(h.block, data, len);
                    h.data = h.block;
                }
                in->held[in->heldCount++] = h;
                return;
            }
            Write w = deliverChunk(m.src, id, data, len);
            for (bool progress = w == Write::Ok; progress && w == Write::Ok;) {
                progress = false;
                in = findIn(m.src, id);
                if (!in) return;
                for (size_t i = 0; i < in->heldCount; ++i) {
                    if (in->held[i].offset != in->expected) continue;
                    In::Held h = in->held[i];
                    in->held[i] = in->held[--in->heldCount];
                    w = deliverChunk(m.src, id, h.data, h.len);
                    heap::release(h.block);
                    progress = true;
                    break;
                }
            }
            if (w == Write::Failed) {
                control(m.src, kAbort, id);
                finishIn(m.src, id, Status::Rejected);
            }
            return;
        }
        case kEnd: {
            if (m.len < 9) return;
            In* in = findIn(m.src, id);
            if (!in) return;
            if (in->writing) {
                m.refused = true;  // its last bytes are still being written: the sender sends this again
                return;
            }
            uint8_t code = kResultOk;
            if (in->expected != in->size) {
                code = kResultIncomplete;
            } else if (getU32(d + 5) != in->crc) {
                code = kResultChecksum;
            }
            control(m.src, kResult, id, code, true);
            finishIn(m.src, id, code == kResultOk ? Status::Ok : Status::Rejected);
            return;
        }
        case kResult: {
            if (m.len < 6) return;
            Out* o = findOut(id);
            if (!o || o->dst != m.src || !o->endQueued) return;
            finishOut(id, d[5] == kResultOk ? Status::Ok : Status::Rejected);
            return;
        }
        default: return;
    }
}

// Chunks go out as earlier ones are acknowledged, which brings a tick(); only
// one the queue or the heap refused waits for one by time.
void Streams::nextTick(Deadline& d) const {
    if (!running_) return;
    for (const auto& o : out_) {
        if (o->phase == Out::Offering || o->endQueued) {
            d.at(o->deadline);
            continue;
        }
        bool more = o->confirmed == o->size && o->chunks.empty();  // the end, not queued
        for (const Out::Chunk& c : o->chunks) more = more || !c.queued;
        uint64_t span = o->chunks.empty() ? 0 : o->next - o->chunks.front().offset;
        more = more || (o->next < o->size && span < static_cast<uint64_t>(o->options.window) * o->options.chunkSize);
        if (more) d.at(o->deadline);  // the retry pump() set when it was refused, not "now + 5" per query
    }
    for (const auto& i : in_) d.at(i->lastActivity + kIdleTimeoutMs);
}

void Streams::tick(uint32_t now) {
    now_ = now;
    if (!running_) return;
    for (size_t i = 0; i < out_.size(); ++i) {
        Out* o = out_[i].get();
        uint32_t id = o->id;
        bool waiting = o->phase == Out::Offering || o->endQueued;  // for the receiver's answer
        if (waiting && reached(now, o->deadline)) {
            finishOut(id, Status::Timeout);
            --i;
            continue;
        }
        if (o->phase == Out::Sending) pump(id);
        if (i < out_.size() && out_[i]->id != id) --i;  // finished meanwhile
    }
    for (size_t i = 0; i < in_.size(); ++i) {
        if (reached(now, in_[i]->lastActivity + kIdleTimeoutMs)) {
            finishIn(in_[i]->src, in_[i]->id, Status::Timeout);
            --i;
        }
    }
}

}  // namespace nowtp
