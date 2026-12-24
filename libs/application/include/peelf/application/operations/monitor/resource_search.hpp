#pragma once

#include <peelf/application/operations/monitor/detail_table.hpp>
#include <peelf/application/operations/monitor/run.hpp>
#include <peelf/monitoring/process_sampler.hpp>
#include <peelf/runtime/contracts/resource_use.hpp>

#include <chrono>
#include <future>
#include <iosfwd>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>

namespace viewer::monitor {

/// Parses what a person types: `:8080` or `8080` for a local port, `remote:443` for the port on
/// the other side, `listening` for all listening sockets, a path, or any other text. Anything
/// with a path separator and anything that exists on disk is a path.
[[nodiscard]] peelf::Result<peelf::ResourceQuery> parse_resource_target(std::string_view text);
/// Kinds such as `file` or `socket`, separated by commas.
[[nodiscard]] peelf::Result<std::uint32_t> parse_use_kinds(std::string_view text);
[[nodiscard]] peelf::Result<std::uint16_t> parse_port(std::string_view text);

/// The same columns for every interface. A process that is not known has the PID `unknown` or
/// `none`. `compact` leaves out columns without any value.
[[nodiscard]] DetailTable make_use_table(const peelf::ResourceUses& uses, bool compact);
/// How many users were found, or that there are none.
[[nodiscard]] std::string found_text(const peelf::ResourceUses& uses);
/// What the search could not see and what helps. Empty when it is complete.
[[nodiscard]] std::string gap_text(const peelf::ResourceUses& uses);

[[nodiscard]] Outcome run_find_uses(peelf::IFrameSource& source, const peelf::ResourceQuery& query,
                                    peelf::monitoring::OutputFormat format, std::ostream& out,
                                    std::ostream& diagnostics, std::stop_token stop);

/// One search at a time beside a dashboard. Destruction cancels it.
class BackgroundSearch {
public:
    explicit BackgroundSearch(std::shared_ptr<peelf::IFrameSource> source);
    ~BackgroundSearch();
    BackgroundSearch(const BackgroundSearch&) = delete;
    BackgroundSearch& operator=(const BackgroundSearch&) = delete;
    BackgroundSearch(BackgroundSearch&&) = delete;
    BackgroundSearch& operator=(BackgroundSearch&&) = delete;

    /// Starts over, usually with a parsed text. A mistake in it is reported as the result.
    void start(peelf::Result<peelf::ResourceQuery> query);
    void clear();
    /// Returns whether a result arrived.
    bool poll();
    [[nodiscard]] bool running() const noexcept { return pending_.valid(); }
    [[nodiscard]] const std::optional<peelf::Result<peelf::ResourceUses>>& result() const noexcept {
        return result_;
    }

private:
    void cancel();

    std::shared_ptr<peelf::IFrameSource> source_;
    std::stop_source stop_{};
    std::optional<peelf::Result<peelf::ResourceUses>> result_{};
    std::future<peelf::Result<peelf::ResourceUses>> pending_{};
};

} // namespace viewer::monitor
