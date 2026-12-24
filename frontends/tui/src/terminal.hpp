#pragma once

#include <peelf/foundation/error.hpp>
#include <peelf/tui/dashboard.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <string_view>

namespace viewer::tui {

/// The controlling terminal in full-screen mode. Destruction restores what was there before.
class Terminal {
public:
    [[nodiscard]] static peelf::Result<std::unique_ptr<Terminal>> open();
    ~Terminal();
    Terminal(const Terminal&) = delete;
    Terminal& operator=(const Terminal&) = delete;
    Terminal(Terminal&&) = delete;
    Terminal& operator=(Terminal&&) = delete;

    [[nodiscard]] Size size() const;
    /// Waits for input for at most `timeout`. Empty when there was none, an error when the
    /// terminal has gone.
    [[nodiscard]] peelf::Result<std::string> read(std::chrono::milliseconds timeout);
    [[nodiscard]] peelf::Result<void> write(std::string_view bytes);

private:
    struct Native;
    explicit Terminal(std::unique_ptr<Native> native) noexcept;
    std::unique_ptr<Native> native_;
};

} // namespace viewer::tui
