#include "terminal.hpp"

#include <array>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace viewer::tui {
namespace {

constexpr std::string_view kEnter = "\x1b[?1049h\x1b[?25l\x1b[2J";
constexpr std::string_view kLeave = "\x1b[0m\x1b[?25h\x1b[?1049l";

} // namespace

#ifdef _WIN32

struct Terminal::Native {
    HANDLE input{INVALID_HANDLE_VALUE};
    HANDLE output{INVALID_HANDLE_VALUE};
    DWORD input_mode{}, output_mode{};
    UINT code_page{};
    std::wstring unpaired{};
    bool changed{};

    Native() = default;
    Native(const Native&) = delete;
    Native& operator=(const Native&) = delete;
    Native(Native&&) = delete;
    Native& operator=(Native&&) = delete;
    ~Native() {
        if (changed) {
            ::SetConsoleOutputCP(code_page);
            ::SetConsoleMode(input, input_mode);
            ::SetConsoleMode(output, output_mode);
        }
        for (const HANDLE handle : {input, output}) {
            if (handle != INVALID_HANDLE_VALUE) {
                ::CloseHandle(handle);
            }
        }
    }
};

peelf::Result<std::unique_ptr<Terminal>> Terminal::open() {
    auto native = std::make_unique<Native>();
    const auto open_console = [](const wchar_t* name) {
        return ::CreateFileW(name, GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    };
    native->input = open_console(L"CONIN$");
    native->output = open_console(L"CONOUT$");
    if (::GetConsoleMode(native->input, &native->input_mode) == 0 ||
        ::GetConsoleMode(native->output, &native->output_mode) == 0) {
        return peelf::make_error("The terminal dashboard needs a console");
    }
    native->code_page = ::GetConsoleOutputCP();
    native->changed = true;
    constexpr DWORD kCooked = ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT;
    if (::SetConsoleMode(native->input, (native->input_mode & ~kCooked) |
                                            ENABLE_VIRTUAL_TERMINAL_INPUT) == 0 ||
        ::SetConsoleMode(native->output, native->output_mode | ENABLE_PROCESSED_OUTPUT |
                                             ENABLE_VIRTUAL_TERMINAL_PROCESSING) == 0 ||
        ::SetConsoleOutputCP(CP_UTF8) == 0) {
        return peelf::make_error("This console does not support the terminal dashboard");
    }
    std::unique_ptr<Terminal> terminal{new Terminal{std::move(native)}};
    if (auto entered = terminal->write(kEnter); !entered) {
        return std::unexpected(entered.error());
    }
    return terminal;
}

Size Terminal::size() const {
    CONSOLE_SCREEN_BUFFER_INFO info{};
    if (::GetConsoleScreenBufferInfo(native_->output, &info) == 0) {
        return {};
    }
    return {.rows = static_cast<std::size_t>(info.srWindow.Bottom - info.srWindow.Top + 1),
            .columns = static_cast<std::size_t>(info.srWindow.Right - info.srWindow.Left + 1)};
}

peelf::Result<std::string> Terminal::read(std::chrono::milliseconds timeout) {
    std::string bytes;
    switch (::WaitForSingleObject(native_->input, static_cast<DWORD>(timeout.count()))) {
    case WAIT_OBJECT_0:
        break;
    case WAIT_TIMEOUT:
        return bytes;
    default:
        return peelf::make_error("The console was closed");
    }
    std::array<INPUT_RECORD, 128> records{};
    DWORD count = 0;
    if (::ReadConsoleInputW(native_->input, records.data(), static_cast<DWORD>(records.size()),
                            &count) == 0) {
        return peelf::make_error("The console was closed");
    }
    std::wstring text = std::exchange(native_->unpaired, {});
    for (DWORD i = 0; i < count; ++i) {
        const auto& record = records[i];
        if (record.EventType == KEY_EVENT && record.Event.KeyEvent.bKeyDown != 0 &&
            record.Event.KeyEvent.uChar.UnicodeChar != 0) {
            text.append(record.Event.KeyEvent.wRepeatCount,
                        record.Event.KeyEvent.uChar.UnicodeChar);
        }
    }
    // The second half of a character can be in the next batch.
    if (!text.empty() && IS_HIGH_SURROGATE(text.back())) {
        native_->unpaired = text.back();
        text.pop_back();
    }
    if (!text.empty()) {
        const int length = static_cast<int>(text.size());
        const int size =
            ::WideCharToMultiByte(CP_UTF8, 0, text.data(), length, nullptr, 0, nullptr, nullptr);
        bytes.resize(static_cast<std::size_t>(size));
        ::WideCharToMultiByte(CP_UTF8, 0, text.data(), length, bytes.data(), size, nullptr,
                              nullptr);
    }
    return bytes;
}

peelf::Result<void> Terminal::write(std::string_view bytes) {
    while (!bytes.empty()) {
        DWORD written = 0;
        if (::WriteFile(native_->output, bytes.data(), static_cast<DWORD>(bytes.size()), &written,
                        nullptr) == 0) {
            return peelf::make_error("The console was closed");
        }
        bytes.remove_prefix(written);
    }
    return {};
}

#else

struct Terminal::Native {
    int device{-1};
    termios original{};
    bool changed{};

    Native() = default;
    Native(const Native&) = delete;
    Native& operator=(const Native&) = delete;
    Native(Native&&) = delete;
    Native& operator=(Native&&) = delete;
    ~Native() {
        if (changed) {
            ::tcsetattr(device, TCSAFLUSH, &original);
        }
        if (device >= 0) {
            ::close(device);
        }
    }
};

peelf::Result<std::unique_ptr<Terminal>> Terminal::open() {
    auto native = std::make_unique<Native>();
    native->device = ::open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (native->device < 0 || ::tcgetattr(native->device, &native->original) != 0) {
        return peelf::make_error("The terminal dashboard needs a terminal");
    }
    auto raw = native->original;
    ::cfmakeraw(&raw);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    native->changed = true;
    if (::tcsetattr(native->device, TCSAFLUSH, &raw) != 0) {
        return peelf::make_error("The terminal could not be prepared");
    }
    std::unique_ptr<Terminal> terminal{new Terminal{std::move(native)}};
    if (auto entered = terminal->write(kEnter); !entered) {
        return std::unexpected(entered.error());
    }
    return terminal;
}

Size Terminal::size() const {
    winsize window{};
    if (::ioctl(native_->device, TIOCGWINSZ, &window) != 0 || window.ws_row == 0 ||
        window.ws_col == 0) {
        return {};
    }
    return {.rows = window.ws_row, .columns = window.ws_col};
}

peelf::Result<std::string> Terminal::read(std::chrono::milliseconds timeout) {
    std::string bytes;
    pollfd ready{.fd = native_->device, .events = POLLIN, .revents = 0};
    const int count = ::poll(&ready, 1, static_cast<int>(timeout.count()));
    if (count < 0 && errno != EINTR) {
        return peelf::make_error("The terminal was closed");
    }
    if (count <= 0) {
        return bytes;
    }
    if ((ready.revents & POLLIN) == 0) {
        return peelf::make_error("The terminal was closed");
    }
    std::array<char, 512> buffer{};
    const auto got = ::read(native_->device, buffer.data(), buffer.size());
    if (got == 0 || (got < 0 && errno != EINTR && errno != EAGAIN)) {
        return peelf::make_error("The terminal was closed");
    }
    bytes.assign(buffer.data(), got > 0 ? static_cast<std::size_t>(got) : 0);
    return bytes;
}

peelf::Result<void> Terminal::write(std::string_view bytes) {
    while (!bytes.empty()) {
        const auto written = ::write(native_->device, bytes.data(), bytes.size());
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return peelf::make_error("The terminal was closed");
        }
        bytes.remove_prefix(static_cast<std::size_t>(written));
    }
    return {};
}

#endif

Terminal::Terminal(std::unique_ptr<Native> native) noexcept : native_(std::move(native)) {}

Terminal::~Terminal() { static_cast<void>(write(kLeave)); }

} // namespace viewer::tui
