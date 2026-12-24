#pragma once
#include <peelf/storage/bytes.hpp>

#include <peelf/analysis/graphs/call_graph.hpp>

#include <chrono>
#include <filesystem>
#include <stop_token>
#include <utility>

namespace viewer {

struct GraphLayoutNode {
    std::string node_id;
    double center_x = 0.0;
    double center_y = 0.0;
    double width = 0.0;
    double height = 0.0;
};

struct GraphLayout {
    double width = 0.0;
    double height = 0.0;
    std::vector<GraphLayoutNode> nodes;
};

enum class GraphRenderFormat : std::uint8_t {
    Svg,
    Png,
    Bmp,
    Plain
};

struct GraphRenderCommand {
    std::string executable;
    std::vector<std::string> arguments;
};

struct GraphRenderResult {
    bool success = false;
    std::int32_t exit_code = -1;
    std::string diagnostic;
};

class IProcessRunner {
public:
    virtual ~IProcessRunner() = default;
    [[nodiscard]] virtual GraphRenderResult run(std::string_view executable,
                                                std::span<const std::string> arguments) const = 0;
};

class DefaultProcessRunner final : public IProcessRunner {
public:
    DefaultProcessRunner() = default;
    explicit DefaultProcessRunner(std::chrono::milliseconds timeout,
                                  std::stop_token stop_token = {}) noexcept
        : timeout_(timeout), stop_token_(std::move(stop_token)) {}

    [[nodiscard]] GraphRenderResult run(std::string_view executable,
                                        std::span<const std::string> arguments) const override;

private:
    std::chrono::milliseconds timeout_{15000};
    std::stop_token stop_token_{};
};

[[nodiscard]] std::string to_dot(const CallGraph& graph);
[[nodiscard]] std::string_view graphviz_format_name(GraphRenderFormat format) noexcept;
[[nodiscard]] std::optional<GraphLayout> parse_graphviz_plain_layout(std::string_view plain);
[[nodiscard]] GraphRenderCommand make_graphviz_render_command(const std::filesystem::path& dot_path,
                                                              const std::filesystem::path& output_path,
                                                              GraphRenderFormat format,
                                                              std::string dot_executable = {});
[[nodiscard]] peelf::Result<peelf::storage::ByteLease> render_graph_with_graphviz(
                                                           const CallGraph& graph,
                                                           GraphRenderFormat format,
                                                           const IProcessRunner& runner);

} // namespace viewer
