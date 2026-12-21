// Host-side tests for the NowTP protocol engine: diagnostics.

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <random>
#include <string>
#include <vector>

#include "heap_limit.h"

#include "nowtp/channel.h"
#include "nowtp/crypto.h"
#include "nowtp/diagnostics.h"
#include "nowtp/credit_book.h"
#include "nowtp/discovery.h"
#include "nowtp/duplicate_filter.h"
#include "nowtp/engine.h"
#include "nowtp/frame_sizes.h"
#include "nowtp/link_monitor.h"
#include "nowtp/peer_table.h"
#include "nowtp/security.h"
#include "nowtp/send_tracker.h"
#include "nowtp/stream.h"
#include "nowtp/table.h"
#include "nowtp/timesync.h"
#include "nowtp/wire.h"
#include "sim.h"

using namespace nowtp;

#include "harness.h"
#include "helpers.h"

namespace {

// A spoofed Apply (rate 1 Mbps, 5 dBm) from `src`, without authentication.
void injectApply(sim::Network& net, size_t to, const Mac& src) {
    std::vector<uint8_t> payload = {6, 1, 0, 0, static_cast<uint8_t>(PhyRate::B1M), 20};
    wire::Header h;
    h.port = kDiagnosticsPort;
    std::vector<uint8_t> f(wire::kCommonHeaderSize);
    wire::encodeHeader(h, f.data());
    f.insert(f.end(), payload.begin(), payload.end());
    net.inject(to, src, f);
    net.run(500);
}

// Two nodes whose blocking procedures run under one scheduler, so they
// overlap in time as on real hardware: each node gets its own host.
struct BusyRig {
    sim::Network net{11};
    sim::Scheduler sched{net};
    std::vector<std::unique_ptr<Diagnostics>> diag;
    std::vector<std::unique_ptr<Discovery>> disc;
    std::vector<std::unique_ptr<sim::Scheduler::Host>> hosts;

    size_t add(const std::string& name = "", const Config& cfg = Config(), uint16_t maxFrame = 1470,
               const DiagnosticsConfig& dc = DiagnosticsConfig()) {
        size_t i = net.addNode(cfg);
        hosts.emplace_back(new sim::Scheduler::Host(sched));
        diag.emplace_back(new Diagnostics(net.engine(i), net.node(i).radio, *hosts.back(), dc));
        diag.back()->start();
        DiscoveryConfig dcfg;
        dcfg.name = name.empty() ? "n" + std::to_string(i) : name;
        disc.emplace_back(new Discovery(net.engine(i), dcfg, maxFrame, [this] { return static_cast<uint32_t>(net.rng()()); }));
        diag.back()->setDiscovery(disc.back().get());
        Diagnostics* d = diag.back().get();
        Discovery* ds = disc.back().get();
        net.tickers.push_back(sim::Ticker(
            [d, ds](uint32_t now) {
                d->tick(now);
                ds->tick(now);
            },
            [d, ds](Deadline& dl) {
                d->nextTick(dl);
                ds->nextTick(dl);
            },
            i));
        return i;
    }
};

}  // namespace

// ---------------------------------------------------------------------------
// Diagnostics
TEST(diag_ping_healthy_link) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    float req = 0, rep = 0;
    CHECK(rig.diag[a]->ping(rig.net.mac(b), &req, &rep) == Status::Ok);
    CHECK(req == 20.0f);
    CHECK(rep == 20.0f);
}

TEST(diag_ping_falls_back_to_lower_power) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    rig.net.linkModel = weakSupply(b);  // b's answers are lost at 20 dBm
    float req = 0, rep = 0;
    CHECK(rig.diag[a]->ping(rig.net.mac(b), &req, &rep) == Status::Ok);
    CHECK(rep <= 17.0f);
    CHECK(rig.net.node(b).radio.power == 20.0f);  // restored after the answer
}

TEST(diag_unresponsive_peer) {
    DiagRig rig;
    DiagnosticsConfig silent;
    silent.respond = false;
    size_t a = rig.add(), b = rig.add("", Config(), 1470, silent);
    LinkDiagnosis d;
    CHECK(rig.diag[a]->diagnose(rig.net.mac(b), d) == Status::Timeout);
    CHECK(!d.responds);
    CHECK(DiagRig::has(d.issues, IssueKind::PeerUnresponsive));
}

TEST(diag_measure_is_directional) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    // a's transmitter is distorted at 36 Mbps and above; b is fine.
    rig.net.linkModel = [a](size_t from, size_t, PhyRate rate, float) {
        return from == a && isOfdm(rate) && nominalKbps(rate) >= 36000 ? 1.0 : 0.0;
    };
    std::vector<ProbeStep> steps = {ProbeStep(PhyRate::B1M, 0), ProbeStep(PhyRate::G24M, 0),
                                    ProbeStep(PhyRate::G54M, 0)};
    std::vector<ProbeResult> fwd, rev;
    CHECK(rig.diag[a]->measure(rig.net.mac(b), steps, 10, &fwd, &rev) == Status::Ok);
    CHECK_EQ(fwd.size(), 3u);
    CHECK_EQ(rev.size(), 3u);
    CHECK_EQ(fwd[0].received, 10);
    CHECK_EQ(fwd[1].received, 10);
    CHECK_EQ(fwd[2].received, 0);
    CHECK_EQ(rev[2].received, 10);
    // Radio settings are back to normal on both nodes.
    CHECK(rig.net.node(a).radio.bcast == PhyRate::Default);
    CHECK(rig.net.node(b).radio.bcast == PhyRate::Default);
    CHECK(rig.net.node(b).radio.power == 20.0f);
}

// measure() validates its arguments before sending anything: no steps, no
// frames per step, more steps than the responder can count, or a per-step
// frame count above its bound all fail at once, and the node stays usable.
TEST(diag_measure_rejects_invalid_arguments) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    std::vector<ProbeResult> fwd, rev;
    CHECK(rig.diag[a]->measure(rig.net.mac(b), {}, 10, &fwd, &rev) == Status::InvalidArgument);
    CHECK(rig.diag[a]->measure(rig.net.mac(b), {ProbeStep(PhyRate::B1M, 0)}, 0, &fwd, &rev) ==
          Status::InvalidArgument);
    std::vector<ProbeStep> tooMany;
    for (size_t i = 0; i < 65; ++i) tooMany.push_back(ProbeStep(PhyRate::B1M, 0));  // kMaxSteps is 64 (private)
    CHECK(rig.diag[a]->measure(rig.net.mac(b), tooMany, 10, &fwd, &rev) == Status::InvalidArgument);
    CHECK(rig.diag[a]->measure(rig.net.mac(b), {ProbeStep(PhyRate::B1M, 0)}, 101, &fwd, &rev) ==
          Status::InvalidArgument);  // above the 100 frames-per-step bound
    CHECK(fwd.empty() && rev.empty());
    CHECK(rig.net.node(a).radio.power == 20.0f);  // nothing went out
    float req = 0;
    CHECK(rig.diag[a]->ping(rig.net.mac(b), &req) == Status::Ok);  // not left busy
}

TEST(diag_finds_weak_supply_on_both_sides) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    rig.net.linkModel = weakSupply(a);
    LinkDiagnosis fromA, fromB;
    CHECK(rig.diag[a]->diagnose(rig.net.mac(b), fromA) == Status::Ok);
    CHECK(fromA.ours.dsssDbm == 17.0f);
    CHECK(fromA.ours.ofdmDbm == 13.0f);
    CHECK(fromA.theirs.dsssDbm == 20.0f);
    CHECK(fromA.theirs.ofdmDbm == 20.0f);
    CHECK(DiagRig::has(fromA.issues, IssueKind::TxPowerLimited, true));
    CHECK(DiagRig::has(fromA.issues, IssueKind::OfdmPowerLimited, true));
    CHECK(!DiagRig::has(fromA.issues, IssueKind::TxPowerLimited, false));

    CHECK(rig.diag[b]->diagnose(rig.net.mac(a), fromB) == Status::Ok);
    CHECK(fromB.theirs.dsssDbm == 17.0f);
    CHECK(fromB.theirs.ofdmDbm == 13.0f);
    CHECK(DiagRig::has(fromB.issues, IssueKind::TxPowerLimited, false));
    CHECK(rig.net.node(a).radio.power == 20.0f);  // diagnosis alone changes nothing
}

TEST(diag_measures_power_response) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    // b's power setting hardly changes what it radiates.
    rig.net.rssiModel = [b](size_t from, size_t, float power) {
        return from == b ? static_cast<int>(-45 + power / 10) : static_cast<int>(-60 + power);
    };
    LinkDiagnosis d;
    CHECK(rig.diag[a]->diagnose(rig.net.mac(b), d) == Status::Ok);
    CHECK(d.ours.powerResponse > 0.9f && d.ours.powerResponse < 1.1f);
    CHECK(d.theirs.powerResponse < 0.3f);
    CHECK(DiagRig::has(d.issues, IssueKind::PowerControlIneffective, false));
    CHECK(!DiagRig::has(d.issues, IssueKind::PowerControlIneffective, true));
}

TEST(diag_long_range_on_one_side_only) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    rig.net.node(a).radio.lr = true;  // b has no Long Range
    LinkDiagnosis d;
    CHECK(rig.diag[a]->diagnose(rig.net.mac(b), d) == Status::Ok);
    CHECK(DiagRig::has(d.issues, IssueKind::LongRangeUnavailable));
    bool lrRateIssue = false;
    for (const Issue& i : d.issues) {
        lrRateIssue = lrRateIssue || ((i.kind == IssueKind::RateFailsForward || i.kind == IssueKind::RateFailsReverse) &&
                                      isLongRange(i.rate));
    }
    CHECK(!lrRateIssue);
    // b cannot send LR frames: it must not fake them at another rate.
    for (const ProbeResult& r : d.reverse) {
        if (isLongRange(r.step.rate)) CHECK_EQ(r.received, 0);
    }
}

TEST(diag_finds_rate_failures) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    rig.net.linkModel = [b](size_t from, size_t, PhyRate rate, float) {
        return from == b && (rate == PhyRate::G54M || rate == PhyRate::MCS7) ? 1.0 : 0.0;
    };
    LinkDiagnosis d;
    CHECK(rig.diag[a]->diagnose(rig.net.mac(b), d) == Status::Ok);
    bool sawG54 = false, sawMcs7 = false;
    for (const Issue& i : d.issues) {
        if (i.kind != IssueKind::RateFailsReverse) continue;
        sawG54 = sawG54 || i.rate == PhyRate::G54M;
        sawMcs7 = sawMcs7 || i.rate == PhyRate::MCS7;
    }
    CHECK(sawG54 && sawMcs7);
    CHECK(!DiagRig::has(d.issues, IssueKind::RateFailsForward));
}

// Our broadcast frames never reach the peer (the unicast control traffic
// does), so no tested power works for our transmitter: diagnose() must say
// DoesNotHearUs, not a rate problem, and still flag the weak signal in the
// other direction.
TEST(diag_reports_does_not_hear_us_and_weak_signal) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    // Every broadcast from a is lost (all of its measurement bursts), while
    // its unicasts get through, so b still answers the control traffic.
    rig.net.dropIf = [a](const sim::Frame& f) { return f.from == a && f.dst.isBroadcast(); };
    // b's frames arrive weakly.
    rig.net.rssiModel = [b](size_t from, size_t, float) { return from == b ? -85 : -60; };

    LinkDiagnosis d;
    CHECK(rig.diag[a]->diagnose(rig.net.mac(b), d) == Status::Ok);
    CHECK(d.responds);
    // Nothing a sent was received at any tested power, but this is not a
    // rate problem: the peer's transmitter measures fine.
    CHECK(d.ours.dsssDbm < 0);
    CHECK(d.theirs.dsssDbm > 0);
    CHECK(DiagRig::has(d.issues, IssueKind::DoesNotHearUs, true));
    // b's frames arrive at -85 dBm: weak signal.
    CHECK(DiagRig::has(d.issues, IssueKind::WeakSignal));
}

TEST(diag_optimize_picks_fastest_reliable_rates) {
    DiagRig rig;
    DiagnosticsConfig tunable;
    tunable.acceptRemoteTuning = true;
    size_t a = rig.add(), b = rig.add("", Config(), 1470, tunable);
    // Rates above 24 Mbps fail from a to b; b to a everything works.
    rig.net.linkModel = [a](size_t from, size_t, PhyRate rate, float) {
        return from == a && nominalKbps(rate) > 26000 ? 1.0 : 0.0;
    };
    OptimizeOptions opt;
    LinkProfile p;
    CHECK(rig.diag[a]->optimize(rig.net.mac(b), opt, p) == Status::Ok);
    CHECK(p.rateToPeer == PhyRate::MCS3);  // 26 Mbps
    CHECK(p.rateFromPeer == PhyRate::MCS7);
    CHECK(p.applied);
    CHECK(p.verified);
    CHECK(rig.net.node(a).radio.peerRate(rig.net.mac(b)) == PhyRate::MCS3);
    CHECK(rig.net.node(b).radio.peerRate(rig.net.mac(a)) == PhyRate::MCS7);

    // Data still flows with the new settings.
    Inbox inbox;
    rig.net.engine(b).listen(1, inbox.handler());
    auto msg = pattern(10000);
    Outcome out;
    SendOptions rel;
    rel.reliable = true;
    rig.net.engine(a).send(rig.net.mac(b), 1, msg.data(), msg.size(), rel, out.handler(), rig.net.now());
    CHECK(rig.net.runUntil([&] { return out.done; }));
    CHECK(out.status == Status::Ok);
}

TEST(diag_optimize_lowers_power_of_weak_board) {
    DiagRig rig;
    DiagnosticsConfig tunable;
    tunable.acceptRemoteTuning = true;
    size_t a = rig.add(), b = rig.add("", Config(), 1470, tunable);
    rig.net.linkModel = weakSupply(b);
    LinkProfile p;
    CHECK(rig.diag[a]->optimize(rig.net.mac(b), OptimizeOptions(), p) == Status::Ok);
    CHECK(p.verified);
    CHECK(rig.net.node(b).radio.power <= 17.0f);  // b was told its working power
    CHECK(isOfdm(p.rateFromPeer) ? rig.net.node(b).radio.power <= 13.0f : true);
    CHECK(rig.net.node(a).radio.power == 20.0f);
}

TEST(diag_optimize_without_ofdm) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    OptimizeOptions opt;
    opt.allowOfdm = false;
    opt.apply = false;
    LinkProfile p;
    CHECK(rig.diag[a]->optimize(rig.net.mac(b), opt, p) == Status::Ok);
    CHECK(p.rateToPeer == PhyRate::B11M);
    CHECK(!p.applied);
    CHECK(rig.net.node(a).radio.peerRate(rig.net.mac(b)) != PhyRate::B11M);
}

TEST(deep_discovery_reports_incompatibilities) {
    DiagRig rig;
    size_t a = rig.add("scanner");
    size_t sameChan = rig.add("good");
    size_t otherChan = rig.add("elsewhere");
    Config net7;
    net7.networkId = 7;
    size_t otherNet = rig.add("othernet", net7);
    size_t lrOnly = rig.add("faraway");
    size_t v1 = rig.add("old", Config(), 250);
    size_t deaf = rig.add("deaf");
    rig.net.node(otherChan).radio.chan = 6;
    rig.net.node(lrOnly).radio.lr = true;
    rig.net.node(lrOnly).radio.bcast = PhyRate::LR500K;
    rig.net.node(lrOnly).radio.unicastDefault = PhyRate::LR500K;
    // Frames from a never reach "deaf" above 11 dBm.
    rig.net.linkModel = [a, deaf](size_t from, size_t to, PhyRate, float power) {
        return from == a && to == deaf && power > 11.01f ? 1.0 : 0.0;
    };
    rig.startDiscovery();
    // Some non-NowTP ESP-NOW traffic during the scan.
    Mac foreign = {{0x02, 0xEE, 0, 0, 0, 1}};
    rig.net.tickers.push_back([&rig, a, foreign](uint32_t now) {
        if (now % 500 == 0) rig.net.inject(a, foreign, std::vector<uint8_t>{0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC});
    });

    DeepDiscoveryOptions opt;
    opt.channels = {1, 6, 11};
    DeepDiscoveryReport report;
    CHECK(rig.diag[a]->deepDiscover(opt, report) == Status::Ok);
    CHECK_EQ(report.homeChannel, 1);

    auto node = [&](size_t i) -> const DiscoveredNode* {
        for (const DiscoveredNode& n : report.nodes) {
            if (n.mac == rig.net.mac(i)) return &n;
        }
        return nullptr;
    };
    CHECK(node(sameChan) && node(sameChan)->compatible && node(sameChan)->hearsUs);
    CHECK(node(sameChan)->name == "good");
    CHECK(node(otherChan) && node(otherChan)->channel == 6 && !node(otherChan)->compatible);
    CHECK(node(otherNet) && node(otherNet)->networkId == 7 && !node(otherNet)->compatible);
    CHECK(node(lrOnly) && node(lrOnly)->longRangeOnly);
    CHECK(node(v1) && node(v1)->maxFrameSize == 250);
    CHECK(node(deaf) && node(deaf)->hearsUs && node(deaf)->hearsUsAtDbm <= 11.0f);
    CHECK(DiagRig::has(report.issues, IssueKind::OtherChannel));
    CHECK(DiagRig::has(report.issues, IssueKind::OtherNetworkId));
    CHECK(DiagRig::has(report.issues, IssueKind::LongRangeOnly));
    CHECK(DiagRig::has(report.issues, IssueKind::SmallFramesOnly));
    CHECK(DiagRig::has(report.issues, IssueKind::HearsUsOnlyAtLowerPower));
    CHECK(DiagRig::has(report.issues, IssueKind::ForeignTraffic));
    // Everything is restored.
    CHECK_EQ(rig.net.node(a).radio.chan, 1);
    CHECK(!rig.net.node(a).radio.lr);
    CHECK(rig.net.node(a).radio.power == 20.0f);
}

TEST(deep_discovery_channel_locked) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    rig.net.node(b).radio.chan = 6;
    rig.net.node(a).radio.channelLocked = true;
    rig.startDiscovery();
    DeepDiscoveryOptions opt;
    opt.channels = {1, 6};
    opt.checkLongRange = false;
    DeepDiscoveryReport report;
    CHECK(rig.diag[a]->deepDiscover(opt, report) == Status::Ok);
    CHECK(DiagRig::has(report.issues, IssueKind::ChannelScanUnavailable));
    CHECK(report.nodes.empty());
}

// A compatible node that never acknowledges our unicast frames, at any power:
// its radio does not hear us (a broken transmitter or receiver), while its
// announcements reach us. Deep discovery re-checks after a pause in case the
// node is away scanning or rebooting, then reports DoesNotHearUs.
TEST(deep_discovery_reports_a_node_that_never_acknowledges_us) {
    DiagRig rig;
    size_t a = rig.add("scanner");
    size_t deaf = rig.add("deaf");
    // Our frames never get a MAC acknowledgement from "deaf", whatever our
    // power: the radio reports them as failed. Its broadcasts reach us fine.
    rig.net.linkModel = [a, deaf](size_t from, size_t to, PhyRate, float) {
        return from == a && to == deaf ? 1.0 : 0.0;
    };
    rig.startDiscovery();

    DeepDiscoveryOptions opt;
    opt.channels = {1};  // home only: one dwell covers an announce interval
    opt.checkLongRange = false;
    DeepDiscoveryReport report;
    CHECK(rig.diag[a]->deepDiscover(opt, report) == Status::Ok);

    const DiscoveredNode* n = nullptr;
    for (const DiscoveredNode& x : report.nodes) {
        if (x.mac == rig.net.mac(deaf)) n = &x;
    }
    CHECK(n && n->compatible && !n->hearsUs);
    bool reported = false;
    for (const Issue& i : report.issues) {
        if (i.kind != IssueKind::DoesNotHearUs) continue;
        CHECK(i.local && i.peer == rig.net.mac(deaf));
        CHECK(i.detail.find("never acknowledges") != std::string::npos);
        reported = true;
    }
    CHECK(reported);
    // The power ladder is restored and the scan left us on the home channel.
    CHECK_EQ(rig.net.node(a).radio.chan, 1);
    CHECK(rig.net.node(a).radio.power == 20.0f);
}

// A node that speaks an older NowTP: its discovery hello does not decode as
// our version, but the scan still recognises it as NowTP traffic (the header
// parses once the version bits are patched) and reports its protocol version
// instead of treating it as foreign.
TEST(deep_discovery_reports_an_older_protocol_version) {
    DiagRig rig;
    size_t a = rig.add("scanner");
    Mac oldMac = {{0x02, 0xEE, 0, 0, 0, 9}};
    // A pre-0.5 discovery hello: version 0 in the top two bits (our decoders
    // reject it), our network id, the discovery port, a message id.
    std::vector<uint8_t> hello = {0x00, 0 /*network id*/, kDiscoveryPort, 0x2A, 0xB5};
    uint32_t t0 = rig.net.now();
    rig.net.tickers.push_back([&rig, a, oldMac, hello, t0](uint32_t now) {
        if (now - t0 == 300) rig.net.inject(a, oldMac, hello);  // during the home dwell
    });

    DeepDiscoveryOptions opt;
    opt.channels = {1};
    opt.checkLongRange = false;
    DeepDiscoveryReport report;
    CHECK(rig.diag[a]->deepDiscover(opt, report) == Status::Ok);

    const DiscoveredNode* n = nullptr;
    for (const DiscoveredNode& x : report.nodes) {
        if (x.mac == oldMac) n = &x;
    }
    CHECK(n && !n->compatible && n->protocolVersion == 0);
    CHECK_EQ(report.issues.size(), static_cast<size_t>(1));
    const Issue& i = report.issues.front();
    CHECK(i.kind == IssueKind::OtherProtocolVersion && !i.local && i.peer == oldMac);
    CHECK(i.detail.find("version 0") != std::string::npos);
}

// A deep discovery scan records where each node lives: a peer that states
// its channel in its announcement is placed on the stated channel, and a
// peer heard on two channels (a strong signal leaking into an adjacent one)
// keeps the strongest reception. The case leaves opt.channels empty, so the
// built-in list of all channels is used.
TEST(deep_discovery_places_nodes_by_stated_channel_and_signal) {
    DiagRig rig;
    size_t a = rig.add("scanner");
    size_t b = rig.add("leaker");  // on channel 6, never states its channel
    size_t c = rig.add("stated");  // stays home and states it in announcements
    rig.net.node(b).radio.chan = 6;
    // b's signal leaks into the adjacent channel: first heard weakly, then
    // more strongly, so the strongest reception must win.
    int seenB = 0;
    rig.net.rssiModel = [&seenB, b](size_t from, size_t, float) {
        return from == b ? (seenB++ == 0 ? -90 : -70) : -60;
    };
    // c tells its neighbours which channel it is on.
    rig.disc[c]->setChannelInfo(1, true, rig.net.now());
    rig.startDiscovery();

    DeepDiscoveryOptions opt;
    opt.checkLongRange = false;  // channels left empty: the built-in list of 1-13
    DeepDiscoveryReport report;
    CHECK(rig.diag[a]->deepDiscover(opt, report) == Status::Ok);

    auto node = [&](size_t i) -> const DiscoveredNode* {
        for (const DiscoveredNode& n : report.nodes) {
            if (n.mac == rig.net.mac(i)) return &n;
        }
        return nullptr;
    };
    // c states channel 1 in its announcements: it is placed there and, being
    // on our channel, is compatible.
    CHECK(node(c) && node(c)->channel == 1);
    CHECK(node(c)->compatible);
    // b never states a channel and was heard on 6, first at -90 then at -70:
    // the strongest reception wins.
    CHECK(node(b) && node(b)->channel == 6);
    CHECK_EQ(node(b)->rssi, static_cast<int8_t>(-70));
    CHECK(!node(b)->compatible);
}

TEST(diag_rejects_oversized_burst_requests) {
    DiagRig rig;
    size_t a = rig.add();
    Mac src = {{0x02, 9, 9, 9, 9, 9}};
    // 64 steps x 100 frames: far above maxBurstFrames.
    std::vector<uint8_t> payload = {4, 1, 0, 0, 100, 64};
    for (int i = 0; i < 64; ++i) {
        payload.push_back(static_cast<uint8_t>(PhyRate::B1M));
        payload.push_back(80);
    }
    wire::Header h;
    h.port = kDiagnosticsPort;
    std::vector<uint8_t> f(wire::kCommonHeaderSize);
    wire::encodeHeader(h, f.data());
    f.insert(f.end(), payload.begin(), payload.end());
    size_t before = rig.net.log.size();
    rig.net.inject(a, src, f);
    rig.net.run(500);
    CHECK_EQ(rig.net.log.size(), before);  // no reply, no burst
}

// A burst whose frames stay in flight past the 30 s safety net: nextTick()
// must name that moment, no later. Since v0.7.2 the NowTP task sleeps until
// the earliest deadline its parts name; a late one makes the device miss it.
TEST(diag_burst_safety_net_deadline) {
    DiagRig rig;
    // b's driver holds every frame in its queue for 40 s, and its engine must
    // not give up on them (frame sent report, message timeout) before the net
    // does: raise both of its send deadlines past 30 s.
    Config cfg;
    cfg.sendTimeoutMs = 60000;
    cfg.frameSentTimeoutMs = 60000;
    size_t a = rig.add();
    size_t b = rig.add("", cfg);
    rig.net.node(b).txQueueMs = 40000;

    // Idle: no burst, nothing due.
    Deadline idle(rig.net.now());
    rig.diag[b]->nextTick(idle);
    CHECK(!idle.set());

    uint32_t t = rig.net.now();
    // A burst request from a: one step at 54 Mbps and 10 dBm, four frames.
    std::vector<uint8_t> payload = {
        4,                            // kBurstRequest (private enum)
        7, 0,                         // session
        0,                            // attempt
        4,                            // perStep
        1,                            // nSteps
        static_cast<uint8_t>(PhyRate::G54M), 40,  // rate, power in quarter dBm (10 dBm)
    };
    wire::Header h;
    h.port = kDiagnosticsPort;
    std::vector<uint8_t> f(wire::kCommonHeaderSize);
    wire::encodeHeader(h, f.data());
    f.insert(f.end(), payload.begin(), payload.end());
    rig.net.inject(b, rig.net.mac(a), f);

    // The setup tick applies the step and puts two frames in flight (the
    // engine's one in-flight slot is held by the burst's acknowledgement).
    rig.net.run(5);
    CHECK(rig.net.node(b).radio.bcast == PhyRate::G54M);
    CHECK(rig.net.node(b).radio.power == 10.0f);

    Deadline d(rig.net.now());
    rig.diag[b]->nextTick(d);
    CHECK(d.set());
    // Waiting for its frames: the only deadline is the safety net, exact.
    CHECK_EQ(d.delay(), 29996u);
    CHECK_EQ(rig.net.now() + d.delay(), t + 30001u);  // named at the request

    uint32_t due = rig.net.now() + d.delay();
    rig.net.run(due - rig.net.now() - 1);
    // One millisecond before: still bursting, and the deadline is right there.
    CHECK(rig.net.node(b).radio.bcast == PhyRate::G54M);
    Deadline d2(rig.net.now());
    rig.diag[b]->nextTick(d2);
    CHECK(d2.set());
    CHECK_EQ(d2.delay(), 1u);

    rig.net.run(1);
    // At the deadline: the net ends the burst and restores the radio.
    CHECK(rig.net.node(b).radio.bcast == PhyRate::Default);
    CHECK(rig.net.node(b).radio.power == 20.0f);
    Deadline d3(rig.net.now());
    rig.diag[b]->nextTick(d3);
    CHECK(!d3.set());
}

// A burst that is requested but not set up yet: nextTick() must name "now",
// so the setup tick applies the step's rate and power at once instead of
// waiting for an event. The window is between the request's handling (which
// sends the acknowledgement) and b's first tick after it; attempt 0 keeps the
// ack from lowering the power, which would hold the burst back on its own.
TEST(diag_burst_setup_deadline_is_now) {
    DiagRig rig;
    size_t a = rig.add();
    // b reports its frames 100 ms late: the burst's frames stay in flight, so
    // the burst is still running when we look at it again.
    size_t b = rig.add();
    rig.net.node(b).txQueueMs = 100;

    uint32_t t = rig.net.now();
    // A burst request from a: one step at 54 Mbps and 10 dBm, four frames.
    std::vector<uint8_t> payload = {
        4,                            // kBurstRequest (private enum)
        7, 0,                         // session
        0,                            // attempt
        4,                            // perStep
        1,                            // nSteps
        static_cast<uint8_t>(PhyRate::G54M), 40,  // rate, power in quarter dBm (10 dBm)
    };
    wire::Header h;
    h.port = kDiagnosticsPort;
    std::vector<uint8_t> f(wire::kCommonHeaderSize);
    wire::encodeHeader(h, f.data());
    f.insert(f.end(), payload.begin(), payload.end());
    rig.net.inject(b, rig.net.mac(a), f);

    // The request is handled (burst active, ack sent) but b has not ticked:
    // the step is not set up yet, so the deadline is "now", before the net.
    Deadline d(rig.net.now());
    rig.diag[b]->nextTick(d);
    CHECK(d.set());
    CHECK_EQ(d.delay(), 0u);

    // The setup tick applies the step and queues two frames behind the ack;
    // with two in flight, only the safety net is due.
    rig.net.run(10);
    CHECK(rig.net.node(b).radio.bcast == PhyRate::G54M);
    CHECK(rig.net.node(b).radio.power == 10.0f);
    Deadline d2(rig.net.now());
    rig.diag[b]->nextTick(d2);
    CHECK(d2.set());
    CHECK_EQ(d2.delay(), t + 30001u - rig.net.now());

    // The frames are reported one by one, the last step ends, and the burst
    // is done: radio restored, kBurstDone out (type 10), nothing due.
    CHECK(rig.net.runUntil([&] {
        for (const sim::Frame& fr : rig.net.log) {
            if (fr.from == b && fr.data.size() > wire::kCommonHeaderSize + 3 &&
                fr.data[wire::kCommonHeaderSize] == 10 /* kBurstDone */) return true;
        }
        return false;
    }, 25000));
    CHECK(rig.net.node(b).radio.bcast == PhyRate::Default);
    CHECK(rig.net.node(b).radio.power == 20.0f);
    Deadline d3(rig.net.now());
    rig.diag[b]->nextTick(d3);
    CHECK(!d3.set());
}

// A burst whose first frame the send queue refused: nextTick() must name the
// retry (5 ms later), never "now", or a poller spinning on a full queue would
// wake every millisecond. b's queue is full at request time, so even the
// burst's acknowledgement is refused; once the queue drains, the retries put
// the frames out and the burst completes.
TEST(diag_burst_refused_frame_deadline_is_retry) {
    DiagRig rig;
    size_t a = rig.add();
    size_t b = rig.add();
    size_t c = rig.add();
    // b's driver holds every frame for 100 ms: the queue below stays full
    // well past the request, and drains long before the safety net.
    rig.net.node(b).txQueueMs = 100;

    // Fill b's send queue: eight messages (its max), four per destination
    // (the per-peer max is four).
    std::vector<Outcome> fillers(8);
    std::vector<uint8_t> filler(64, 9);
    for (int i = 0; i < 8; ++i) {
        const Mac& dst = i < 4 ? rig.net.mac(a) : rig.net.mac(c);
        CHECK(rig.net.engine(b).send(dst, 1, filler.data(), filler.size(), reliable(), fillers[i].handler(),
                                     rig.net.now()) == Status::Ok);
    }

    // A burst request from a: one step at 54 Mbps and 10 dBm, four frames.
    std::vector<uint8_t> payload = {
        4,                            // kBurstRequest (private enum)
        7, 0,                         // session
        0,                            // attempt
        4,                            // perStep
        1,                            // nSteps
        static_cast<uint8_t>(PhyRate::G54M), 40,  // rate, power in quarter dBm (10 dBm)
    };
    wire::Header h;
    h.port = kDiagnosticsPort;
    std::vector<uint8_t> f(wire::kCommonHeaderSize);
    wire::encodeHeader(h, f.data());
    f.insert(f.end(), payload.begin(), payload.end());
    rig.net.inject(b, rig.net.mac(a), f);

    // The setup tick applied the step; its first frame came back QueueFull
    // and armed the retry 5 ms after that tick (1 ms ago).
    rig.net.run(2);
    CHECK(rig.net.node(b).radio.bcast == PhyRate::G54M);
    Deadline d(rig.net.now());
    rig.diag[b]->nextTick(d);
    CHECK(d.set());
    CHECK_EQ(d.delay(), 4u);  // the sticky retry, not "now" and not the safety net

    // The queue drains; the retries then put the frames out and the burst
    // completes: radio restored, kBurstDone out (type 10), nothing due.
    CHECK(rig.net.runUntil([&] {
        for (const sim::Frame& fr : rig.net.log) {
            if (fr.from == b && fr.data.size() > wire::kCommonHeaderSize + 3 &&
                fr.data[wire::kCommonHeaderSize] == 10 /* kBurstDone */) return true;
        }
        return false;
    }, 25000));
    CHECK(rig.net.node(b).radio.bcast == PhyRate::Default);
    CHECK(rig.net.node(b).radio.power == 20.0f);
    // The acknowledgement was refused with the queue full, and it is never
    // re-sent: no kBurstAck (type 5) from b at all.
    bool ackSeen = false;
    for (const sim::Frame& fr : rig.net.log) {
        if (fr.from == b && fr.data.size() > wire::kCommonHeaderSize + 3 &&
            fr.data[wire::kCommonHeaderSize] == 5 /* kBurstAck */) ackSeen = true;
    }
    CHECK(!ackSeen);
    Deadline d3(rig.net.now());
    rig.diag[b]->nextTick(d3);
    CHECK(!d3.set());
}

// A burst whose first frame the send queue refused, driven with sparse
// ticks only: the retry time named by nextTick() must not move on every
// re-query while the frame is still refused, or a poller that runs only
// what is due never ticks at the retry and the burst stalls. b's queue is
// full at request time, so even the burst's acknowledgement is refused;
// once the queue drains, the retries put the frames out and the burst
// completes.
TEST(diag_burst_refused_frame_retry_is_sticky_under_sparse_ticks) {
    DiagRig rig;
    rig.net.sparse = true;  // tick only what is due, as a poller would
    size_t a = rig.add();
    size_t b = rig.add();
    size_t c = rig.add();
    // b's driver holds every frame for 100 ms: the queue below stays full
    // well past the request, and drains long before the safety net.
    rig.net.node(b).txQueueMs = 100;

    // Fill b's send queue: eight messages (its max), four per destination
    // (the per-peer max is four).
    std::vector<Outcome> fillers(8);
    std::vector<uint8_t> filler(64, 9);
    for (int i = 0; i < 8; ++i) {
        const Mac& dst = i < 4 ? rig.net.mac(a) : rig.net.mac(c);
        CHECK(rig.net.engine(b).send(dst, 1, filler.data(), filler.size(), reliable(), fillers[i].handler(),
                                      rig.net.now()) == Status::Ok);
    }

    // A burst request from a: one step at 54 Mbps and 10 dBm, four frames.
    std::vector<uint8_t> payload = {
        4,                            // kBurstRequest (private enum)
        7, 0,                         // session
        0,                            // attempt
        4,                            // perStep
        1,                            // nSteps
        static_cast<uint8_t>(PhyRate::G54M), 40,  // rate, power in quarter dBm (10 dBm)
    };
    wire::Header h;
    h.port = kDiagnosticsPort;
    std::vector<uint8_t> f(wire::kCommonHeaderSize);
    wire::encodeHeader(h, f.data());
    f.insert(f.end(), payload.begin(), payload.end());
    rig.net.inject(b, rig.net.mac(a), f);

    // The setup tick (woken by the request) applied the step; its first
    // frame came back QueueFull. The retry is still ahead of us.
    rig.net.run(2);
    CHECK(rig.net.node(b).radio.bcast == PhyRate::G54M);
    Deadline d(rig.net.now());
    rig.diag[b]->nextTick(d);
    CHECK(d.set());
    CHECK(d.delay() > 0u);  // the retry, not "now" and not the safety net
    uint32_t retryAt = rig.net.now() + d.delay();
    // Re-querying at later times, without ticking, must not move the named
    // retry: a relative delay would name now + 5 each time, so a poller
    // sleeping on the named time would never wake for it.
    for (uint32_t ahead = 1; ahead < d.delay(); ++ahead) {
        Deadline q(rig.net.now() + ahead);
        rig.diag[b]->nextTick(q);
        CHECK(q.set());
        CHECK_EQ(rig.net.now() + ahead + q.delay(), retryAt);
    }

    // With sparse ticks only, the queue drains and the retries then put
    // the frames out: the burst completes, radio restored, kBurstDone out
    // (type 10), nothing due.
    CHECK(rig.net.runUntil([&] {
        for (const sim::Frame& fr : rig.net.log) {
            if (fr.from == b && fr.data.size() > wire::kCommonHeaderSize + 3 &&
                fr.data[wire::kCommonHeaderSize] == 10 /* kBurstDone */) return true;
        }
        return false;
    }, 25000));
    CHECK(rig.net.node(b).radio.bcast == PhyRate::Default);
    CHECK(rig.net.node(b).radio.power == 20.0f);
    // The acknowledgement was refused with the queue full, and it is never
    // re-sent: no kBurstAck (type 5) from b at all.
    bool ackSeen = false;
    for (const sim::Frame& fr : rig.net.log) {
        if (fr.from == b && fr.data.size() > wire::kCommonHeaderSize + 3 &&
            fr.data[wire::kCommonHeaderSize] == 5 /* kBurstAck */) ackSeen = true;
    }
    CHECK(!ackSeen);
    Deadline d3(rig.net.now());
    rig.diag[b]->nextTick(d3);
    CHECK(!d3.set());
}

// A peer running its own procedure answers burst and apply requests with
// "busy", so the requester sees the busy flag and yields: while b measures a
// (forward only, which needs no answer from a's procedures) for as long as a
// takes, a asks b for a burst (expecting the busy kBurstAck) and then tries
// to apply settings on b (expecting applied == false after 20 yielded tries).
TEST(diag_busy_peer_answers_burst_and_apply_busy) {
    BusyRig rig;
    size_t a = rig.add();
    DiagnosticsConfig tunable;
    tunable.acceptRemoteTuning = true;
    size_t b = rig.add("", Config(), 1470, tunable);
    std::vector<ProbeStep> steps = {ProbeStep(PhyRate::B1M, 20), ProbeStep(PhyRate::G24M, 20)};

    Status stA = Status::Cancelled, stB = Status::Cancelled;
    LinkProfile p;
    rig.sched.run({
        [&] {  // b stays busy for the whole of a's procedure below.
            uint32_t start = rig.net.now();  // int32 difference: the ms clock wraps
            std::vector<ProbeResult> fwd;
            while (static_cast<int32_t>(rig.net.now() - start) < 32000)
                stB = rig.diag[b]->measure(rig.net.mac(a), steps, 5, &fwd, nullptr);
        },
        [&] {
            sim::Scheduler::Host& h = *rig.hosts[a];
            h.sleep(300);  // b is mid-measurement by now

            // A burst request from a: b answers busy (type 5, kBurstAck; private enum).
            // A message id a has never used: the duplicate filter would drop a
            // frame from a that repeats one of a's real ids.
            std::vector<uint8_t> payload = {4, 0xD0, 0x0F, 0, 5, 2, static_cast<uint8_t>(PhyRate::B1M), 80,
                                             static_cast<uint8_t>(PhyRate::G24M), 80};
            wire::Header hdr;
            hdr.port = kDiagnosticsPort;
            hdr.messageId = 0x7777;
            std::vector<uint8_t> f(wire::kCommonHeaderSize);
            wire::encodeHeader(hdr, f.data());
            f.insert(f.end(), payload.begin(), payload.end());
            rig.net.inject(b, rig.net.mac(a), f);

            // Apply on b (type 6, kApply): the caller gets applied == false.
            OptimizeOptions opt;
            LinkDiagnosis known;
            known.peer = rig.net.mac(b);
            known.responds = true;
            known.requestPowerDbm = 20.0f;
            known.replyPowerDbm = 20.0f;
            known.ours.limitDbm = 20.0f;
            known.ours.dsssDbm = 20.0f;
            known.ours.ofdmDbm = 20.0f;
            known.theirs.limitDbm = 20.0f;
            known.theirs.dsssDbm = 20.0f;
            known.theirs.ofdmDbm = 20.0f;
            stA = rig.diag[a]->optimize(rig.net.mac(b), opt, p, &known);
        },
    });

    // The burst request met a busy peer: the reply carries the busy bit.
    bool sawBusyBurstAck = false;
    for (const sim::Frame& f : rig.net.log) {
        if (f.from != b) continue;
        wire::Header h;
        size_t off = 0;
        if (!wire::decodeHeader(f.data.data(), f.data.size(), h, off) || h.port != kDiagnosticsPort) continue;
        const uint8_t* d = f.data.data() + off;
        if (f.data.size() >= off + 6 && d[0] == 5 /* kBurstAck */ && d[1] == 0xD0 && d[2] == 0x0F && (d[5] & 1)) {
            sawBusyBurstAck = true;
        }
    }
    CHECK(sawBusyBurstAck);

    // The apply met the same busy peer: after 20 yielded tries the caller
    // gets Ok with applied == false, and b's own procedure finished normally.
    CHECK(stA == Status::Ok);
    CHECK(!p.applied);
    CHECK(p.verified);
    CHECK(stB == Status::Ok);
}

// A measure whose reverse part keeps meeting a busy peer yields (serving the
// peer meanwhile) and gives up after 20 tries: the caller gets QueueFull, the
// forward results are still there, and the reverse ones are absent.
TEST(diag_measure_gives_up_on_a_busy_peer) {
    BusyRig rig;
    size_t a = rig.add();
    size_t b = rig.add();
    std::vector<ProbeStep> steps = {ProbeStep(PhyRate::B1M, 20), ProbeStep(PhyRate::G24M, 20)};

    Status stA = Status::Cancelled, stB = Status::Cancelled;
    std::vector<ProbeResult> fwd, rev;
    rig.sched.run({
        [&] {  // b stays busy past a's give-up below.
            uint32_t start = rig.net.now();  // int32 difference: the ms clock wraps
            std::vector<ProbeResult> f;
            while (static_cast<int32_t>(rig.net.now() - start) < 45000)
                stB = rig.diag[b]->measure(rig.net.mac(a), steps, 5, &f, nullptr);
        },
        [&] {
            sim::Scheduler::Host& h = *rig.hosts[a];
            h.sleep(300);  // b is mid-measurement by now
            stA = rig.diag[a]->measure(rig.net.mac(b), steps, 5, &fwd, &rev);
        },
    });

    CHECK(stA == Status::QueueFull);
    // The forward part (a's own bursts, counted by b) completed before the
    // reverse request met a busy peer.
    CHECK_EQ(fwd.size(), steps.size());
    for (const ProbeResult& pr : fwd) CHECK(pr.received > 0);
    // No reverse results: the peer never ran the burst for a.
    CHECK(rev.empty());
    // b's own procedure finished normally when its time ran out.
    CHECK(stB == Status::Ok);
}

TEST(diag_random_payloads_do_not_crash) {
    DiagRig rig;
    DiagnosticsConfig tunable;
    tunable.acceptRemoteTuning = true;
    size_t a = rig.add("", Config(), 1470, tunable);
    std::mt19937 rng(77);
    for (int i = 0; i < 20000; ++i) {
        std::vector<uint8_t> payload(rng() % 140);
        for (auto& x : payload) x = static_cast<uint8_t>(rng());
        if (!payload.empty()) payload[0] = static_cast<uint8_t>(1 + rng() % 10);
        wire::Header h;
        h.port = kDiagnosticsPort;
        h.messageId = static_cast<uint16_t>(i);
        std::vector<uint8_t> f(wire::kCommonHeaderSize);
        wire::encodeHeader(h, f.data());
        f.insert(f.end(), payload.begin(), payload.end());
        Mac src = {{0x02, 1, 1, 1, 1, static_cast<uint8_t>(rng() % 3)}};
        rig.net.inject(a, src, f);
        if (i % 20 == 0) rig.net.step();
    }
    rig.net.run(35000);  // any started burst finishes or times out
    // Random "apply" requests may legitimately tune power; it must stay valid.
    CHECK(rig.net.node(a).radio.power >= 2.0f && rig.net.node(a).radio.power <= 20.0f);
    CHECK(rig.net.node(a).radio.bcast == PhyRate::Default);
}

TEST(diag_remote_tuning_is_refused_by_default) {
    DiagRig rig;
    size_t a = rig.add(), b = rig.add();
    rig.net.linkModel = weakSupply(b);  // optimize() would lower b's power
    LinkProfile p;
    CHECK(rig.diag[a]->optimize(rig.net.mac(b), OptimizeOptions(), p) == Status::Ok);
    CHECK(!p.applied);
    CHECK(rig.net.node(b).radio.peerRate(rig.net.mac(a)) == PhyRate::Default);
    CHECK(rig.net.node(b).radio.power == 20.0f);
}

TEST(diag_remote_tuning_requires_authentication_with_a_key) {
    DiagRig rig;
    DiagnosticsConfig tunable;
    tunable.acceptRemoteTuning = true;
    size_t a = rig.add("", Config(), 1470, tunable);
    Mac src = {{0x02, 9, 9, 9, 9, 9}};

    // Without a key, an opted-in node accepts the request.
    injectApply(rig.net, a, src);
    CHECK(rig.net.node(a).radio.power == 5.0f);
    CHECK(rig.net.node(a).radio.peerRate(src) == PhyRate::B1M);

    // With a key, even in optional mode (plain messages delivered), it must be authenticated.
    rig.net.node(a).radio.power = 20.0f;
    SecurityConfig sc;
    sc.key = std::vector<uint8_t>(32, 0x42);
    sc.requireAuthentication = false;
    Security sec(rig.net.engine(a), rig.host, rig.net.mac(a), sc);
    sec.start();
    Mac other = {{0x02, 9, 9, 9, 9, 8}};
    size_t before = rig.net.log.size();
    injectApply(rig.net, a, other);
    CHECK(rig.net.node(a).radio.power == 20.0f);
    CHECK(rig.net.node(a).radio.peerRate(other) == PhyRate::Default);

    // Nor does an unauthenticated burst request start a burst.
    std::vector<uint8_t> payload = {4, 2, 0, 0, 5, 1, static_cast<uint8_t>(PhyRate::B1M), 80};
    wire::Header h;
    h.port = kDiagnosticsPort;
    std::vector<uint8_t> f(wire::kCommonHeaderSize);
    wire::encodeHeader(h, f.data());
    f.insert(f.end(), payload.begin(), payload.end());
    rig.net.inject(a, other, f);
    rig.net.run(500);
    CHECK_EQ(rig.net.log.size(), before);  // no reply, no burst
    sec.stop();
}

// The names are what operators read in logs: every value has one, no two share it.
TEST(issue_kind_names_are_non_empty_and_unique) {
    const IssueKind values[] = {IssueKind::PeerUnresponsive,      IssueKind::DoesNotHearUs,
                                IssueKind::HearsUsOnlyAtLowerPower, IssueKind::TxPowerLimited,
                                IssueKind::OfdmPowerLimited,      IssueKind::PowerControlIneffective,
                                IssueKind::RateFailsForward,      IssueKind::RateFailsReverse,
                                IssueKind::WeakSignal,            IssueKind::OtherChannel,
                                IssueKind::OtherNetworkId,        IssueKind::OtherProtocolVersion,
                                IssueKind::LongRangeOnly,         IssueKind::LongRangeUnavailable,
                                IssueKind::SmallFramesOnly,       IssueKind::ChannelScanUnavailable,
                                IssueKind::ForeignTraffic};
    for (const IssueKind k : values) CHECK(std::strlen(toString(k)) > 0);
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i)
        for (size_t j = i + 1; j < sizeof(values) / sizeof(values[0]); ++j)
            CHECK(std::strcmp(toString(values[i]), toString(values[j])) != 0);
    CHECK(std::strcmp(toString(static_cast<IssueKind>(255)), "Unknown") == 0);
}
