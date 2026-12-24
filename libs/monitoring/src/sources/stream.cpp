#include "../publisher.hpp"

#include <peelf/monitoring/sources.hpp>

#include <array>
#include <exception>
#include <istream>
#include <mutex>
#include <streambuf>
#include <string>
#include <thread>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <fcntl.h>
#include <io.h>

#include <chrono>
#include <cstdio>
#include <future>
#else
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace peelf::monitoring {
namespace {

#ifdef _WIN32

/// Reads standard input as bytes. The C library would translate line ends and return one
/// character at a time.
class NativeInput final : public std::streambuf {
protected:
    int_type underflow() override {
        DWORD count = 0;
        if (!::ReadFile(::GetStdHandle(STD_INPUT_HANDLE), buffer_.data(),
                        static_cast<DWORD>(buffer_.size()), &count, nullptr) ||
            count == 0) {
            return traits_type::eof();
        }
        setg(buffer_.data(), buffer_.data(), buffer_.data() + count);
        return traits_type::to_int_type(*gptr());
    }

private:
    std::array<char, 16'384> buffer_{};
};

#else

class Descriptor {
public:
    explicit Descriptor(int fd = -1) noexcept : fd_(fd) {}
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    Descriptor(Descriptor&&) = delete;
    Descriptor& operator=(Descriptor&&) = delete;
    ~Descriptor() { reset(); }

    void reset(int fd = -1) noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
        }
        fd_ = fd;
        if (fd_ >= 0) {
            ::fcntl(fd_, F_SETFD, FD_CLOEXEC);
        }
    }
    [[nodiscard]] int get() const noexcept { return fd_; }

private:
    int fd_;
};

/// Reads standard input directly and can be interrupted while it waits for data. Anything that
/// was read through std::cin or stdin before has left the descriptor and is not seen here.
class InterruptibleInput final : public std::streambuf {
public:
    InterruptibleInput() {
        std::array<int, 2> ends{-1, -1};
        if (::pipe(ends.data()) == 0) {
            wake_read_.reset(ends[0]);
            wake_write_.reset(ends[1]);
        }
    }
    [[nodiscard]] bool usable() const noexcept { return wake_read_.get() >= 0; }

    void interrupt() noexcept {
        const char byte = 0;
        // One byte in an empty pipe always fits, and it stays there for every later wait.
        [[maybe_unused]] const auto written = ::write(wake_write_.get(), &byte, 1);
    }

protected:
    int_type underflow() override {
        const int input = ::fileno(stdin);
        while (true) {
            std::array<pollfd, 2> sources{{{input, POLLIN, 0}, {wake_read_.get(), POLLIN, 0}}};
            if (::poll(sources.data(), sources.size(), -1) < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return traits_type::eof();
            }
            if (sources[1].revents != 0) {
                return traits_type::eof();
            }
            const auto count = ::read(input, buffer_.data(), buffer_.size());
            if (count < 0 && (errno == EINTR || errno == EAGAIN)) {
                continue;
            }
            if (count <= 0) {
                return traits_type::eof();
            }
            setg(buffer_.data(), buffer_.data(), buffer_.data() + count);
            return traits_type::to_int_type(*gptr());
        }
    }

private:
    Descriptor wake_read_{}, wake_write_{};
    std::array<char, 16'384> buffer_{};
};

#endif

}  // namespace

/// Reading starts with the first subscriber. Until then the data waits in the pipe, so a finite
/// input loses nothing to a race between opening and subscribing.
///
/// Closing while a read is blocked:
/// - POSIX standard input is interrupted.
/// - On Windows the pending synchronous read of the reader thread is cancelled.
/// - Any other POSIX stream buffer offers no way to interrupt a read. The destructor then
///   returns when that read does: at the next data, at the end of the input or on an error.
///   Whoever owns the transport ends it first, for example by terminating the ssh child.
struct StreamSource::Impl {
    /// Without a stream it reads standard input.
    Impl(std::unique_ptr<std::istream> source, std::string label) : input(std::move(source)) {
        state->status.kind = SourceKind::Stream;
        state->status.label = std::move(label);
#ifdef _WIN32
        if (!input) {
            standard_input = std::make_unique<NativeInput>();
            input = std::make_unique<std::istream>(standard_input.get());
        }
#else
        if (!input) {
            standard_input = std::make_unique<InterruptibleInput>();
            input = std::make_unique<std::istream>(standard_input.get());
        }
#endif
        reader = std::jthread([this](std::stop_token stop) {
            run(stop);
#ifdef _WIN32
            done.set_value();
#endif
        });
    }
    Impl(const Impl&) = delete;
    Impl& operator=(const Impl&) = delete;
    Impl(Impl&&) = delete;
    Impl& operator=(Impl&&) = delete;
    ~Impl() {
        end({});
        reader.request_stop();
#ifdef _WIN32
        // The request can arrive just before the read starts, so repeat it until the thread left.
        const auto left = done.get_future();
        while (left.wait_for(std::chrono::milliseconds{10}) != std::future_status::ready) {
            ::CancelSynchronousIo(reader.native_handle());
        }
#else
        if (standard_input) {
            standard_input->interrupt();
        }
#endif
    }

    /// Ends the source. An error means that something was lost.
    void end(std::optional<Error> why) {
        const std::scoped_lock lock(state->mutex);
        if (!state->closed) {
            const bool lost = why.has_value();
            state->status.failed += lost ? 1u : 0u;
            state->end(std::move(why), lost);
        }
    }

    void run(const std::stop_token& stop) {
        try {
            {
                std::unique_lock lock(state->mutex);
                if (!state->changed.wait(lock, stop, [&] { return !state->clients.empty(); })) {
                    return;
                }
            }
            read_all(stop);
        } catch (...) {
            end(Error{"process.stream_failed"});
        }
    }

    void read_all(const std::stop_token& stop) {
        SampleDecoder decoder;
        SampleBuilder builder;
        std::array<char, 16'384> chunk{};
        while (!stop.stop_requested()) {
            // Take what has arrived and wait only for the first byte, so a frame is shown as
            // soon as it is complete.
            const auto first = input->get();
            if (stop.stop_requested()) {
                return;
            }
            if (first == std::istream::traits_type::eof()) {
                return end(Error{decoder.at_boundary() ? "process.stream_ended"
                                                       : "process.stream_cut"});
            }
            chunk[0] = std::istream::traits_type::to_char_type(first);
            const auto more = input->readsome(chunk.data() + 1, chunk.size() - 1);
            decoder.feed({chunk.data(), 1 + static_cast<std::size_t>(std::max<std::streamsize>(more, 0))});
            while (true) {
                auto sample = decoder.next();
                if (decoder.end()) {
                    // Whatever follows the final record is not part of the stream.
                    const auto& final = *decoder.end();
                    return end(final.status == RecordingStatus::Complete
                                   ? std::nullopt
                                   : std::optional{Error{final.note.empty()
                                                             ? "process.recording_partial"
                                                             : final.note}});
                }
                if (!sample) {
                    return end(std::move(sample.error()));
                }
                if (!*sample) {
                    break;
                }
                auto frame = builder.build(std::move(**sample), decoder.interval());
                const std::scoped_lock lock(state->mutex);
                if (state->closed) {
                    return;
                }
                ++state->status.collections;
                state->latest = frame;
                state->publish(frame);
            }
        }
    }

    std::shared_ptr<PublisherState> state = std::make_shared<PublisherState>();
#ifdef _WIN32
    std::promise<void> done{};
    std::unique_ptr<NativeInput> standard_input{};
#else
    std::unique_ptr<InterruptibleInput> standard_input{};
#endif
    std::unique_ptr<std::istream> input;
    std::jthread reader{};
};

StreamSource::StreamSource(std::unique_ptr<std::istream> input, std::string label)
    : impl_(std::make_unique<Impl>(std::move(input), std::move(label))) {}
StreamSource::StreamSource(StandardInput, std::string label)
    : StreamSource(std::unique_ptr<std::istream>{}, std::move(label)) {}
StreamSource::~StreamSource() = default;

Result<Subscription> StreamSource::subscribe(SampleRequest request, std::size_t capacity) {
    return read_recorded(impl_->state, std::move(request), capacity);
}

Result<ProcessDetail> StreamSource::detail(DetailRequest, std::stop_token) {
    return make_error("process.not_captured");
}

SourceStatus StreamSource::status() const { return status_of(*impl_->state); }

void use_binary_standard_output() {
#ifdef _WIN32
    ::_setmode(::_fileno(stdout), _O_BINARY);
#endif
}

}  // namespace peelf::monitoring
