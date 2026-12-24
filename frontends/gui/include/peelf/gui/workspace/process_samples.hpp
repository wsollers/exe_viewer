#pragma once
#include <peelf/monitoring/recording.hpp>
#include <peelf/monitoring/sample_table.hpp>

#include <array>
#include <future>

namespace viewer {
class BinaryModel;
class ProcessSamplesWindow {
public:
    bool visible{};
    void draw(BinaryModel& model);
private:
    std::optional<peelf::Subscription> live_;
    std::optional<peelf::ProcessReplay> replay_;
    std::future<peelf::Result<peelf::ProcessRecording>> loading_;
    peelf::SampleTable table_{};
    std::array<char, 2048> path_{};
    std::array<char, 128> filter_{};
    std::string status_{};
    std::optional<std::uint64_t> live_end_ns_{};
};
} // namespace viewer
