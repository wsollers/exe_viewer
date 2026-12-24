// SPDX-License-Identifier: BSD-2-Clause
#include "fake_endpoint.hpp"

#include <peelf/remote_client/subscription.hpp>

#include <iostream>
#include <string_view>
#include <utility>

namespace {
using namespace peelf::remote;

bool demonstrate(Platform platform) {
    auto started = Subscription::start(std::make_unique<fixture::FakeEndpoint>(platform),
                                       Request{.inspect = true});
    if (!started) return false;
    auto& session = **started;
    const auto first = session.next();
    if (!first) return false;
    const auto key = session.select(101);
    if (!key) return false;
    const auto detail = session.inspect(*key);
    if (!detail || detail->objects) return false;
    const auto second = session.next();
    if (!second) return false;
    const auto& frame = *second->frame;
    const auto cpu = frame.rates.at(0).one_core_percent(frame.counters.cpu_units_per_second);
    const auto available = frame.counters.host.value().memory_available_bytes.value();
    if (!cpu || !available) return false;
    const auto gap = session.next();
    if (!gap || gap->coalesced != 1 || gap->frame->rates.at(0).cpu.value()) return false;
    const auto lost = session.next();
    if (lost || lost.error() != Failure::Interrupted || !session.stale()) return false;
    auto recording = session.finish();
    if (!recording) return false;
    started->reset(); // Replay owns the recording and has no endpoint.
    peelf::ProcessReplay replay(std::move(*recording));
    const auto a = replay.next();
    const auto b = replay.next();
    const auto c = replay.next();
    if (!a || !b || !c || replay.next() || replay.end().status != peelf::RecordingStatus::Partial ||
        a->frame->sequence != 1 || b->frame->sequence != 2 || c->frame->sequence != 4 ||
        b->frame->rates.at(0).cpu.value() != frame.rates.at(0).cpu.value() ||
        c->frame->missed_before != 1 || c->frame->rates.at(0).cpu.value()) return false;

    std::cout << "{\"target\":\"" << (platform == Platform::Linux ? "linux" : "windows")
              << "\",\"synthetic\":true,\"available_bytes\":" << *available
              << ",\"pid\":" << key->instance.pid << ",\"created\":" << key->instance.creation.value
              << ",\"cpu_percent_one_core\":" << *cpu << ",\"threads\":" << detail->threads
              << ",\"objects\":null,\"objects_status\":\"denied\",\"lost_frames\":" << gap->coalesced
              << ",\"disconnected\":true,\"replay\":\"partial\",\"sequences\":["
              << a->frame->sequence << ',' << b->frame->sequence << ',' << c->frame->sequence << "]}\n";
    return true;
}
} // namespace

int main(int argc, char** argv) {
    if (argc == 2) {
        const std::string_view target{argv[1]};
        if (target == "linux") return demonstrate(Platform::Linux) ? 0 : 1;
        if (target == "windows") return demonstrate(Platform::Windows) ? 0 : 1;
    }
    std::cerr << "Usage: peelf_remote_demo linux|windows\n";
    return 2;
}
