// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <exception>
#include <functional>
#include <limits>
#include <memory>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

namespace peelf::index {

// One worker at a time owns the sink. Later workers can produce a bounded
// prefix, then wait and stream directly, even for an arbitrarily large item.
class OrderedStream {
  public:
    template <class Write> void send(Write write) {
        if (!active_ && pending_.size() < 4096 && turn_.load() != index_) {
            // libc++ 18 lacks move_only_function. Only noncopyable writes need a holder.
            if constexpr (std::is_copy_constructible_v<Write>)
                pending_.emplace_back(std::move(write));
            else
                pending_.emplace_back(
                    [fn = std::make_shared<Write>(std::move(write))] { (*fn)(); });
            return;
        }
        drain();
        write();
    }

    // produce must send self-contained writes, not references to its local data.
    // It may also throw: propagate the first failure in input order after joining.
    template <class Produce>
    static void run(std::size_t count, unsigned workers, const Produce& produce) {
        std::atomic_size_t next{}, turn{};
        std::exception_ptr failure;
        const auto work = [&] {
            while (true) {
                const auto index = next.fetch_add(1);
                if (index >= count || turn.load() == cancelled)
                    return;
                OrderedStream stream(turn, index);
                try {
                    produce(index, stream);
                    stream.drain();
                } catch (...) {
                    if (stream.acquire()) {
                        failure = std::current_exception();
                        turn.store(cancelled);
                        turn.notify_all();
                    }
                    return;
                }
                turn.store(index + 1);
                turn.notify_all();
            }
        };
        {
            std::vector<std::jthread> helpers;
            for (unsigned i = 1; i < std::min<std::size_t>(count, workers); ++i)
                helpers.emplace_back(work);
            work();
        }
        if (failure)
            std::rethrow_exception(failure);
    }

  private:
    static constexpr auto cancelled = std::numeric_limits<std::size_t>::max();
    struct Cancelled {};
    std::atomic_size_t& turn_;
    std::size_t index_;
    bool active_;
    std::vector<std::function<void()>> pending_;

    OrderedStream(std::atomic_size_t& turn, std::size_t index)
        : turn_(turn), index_(index), active_(turn.load() == index) {}

    bool acquire() {
        for (auto n = turn_.load(); n != index_; n = turn_.load()) {
            if (n == cancelled)
                return false;
            turn_.wait(n);
        }
        return true;
    }

    void drain() {
        if (active_)
            return;
        if (!acquire())
            throw Cancelled{};
        active_ = true;
        for (auto& write : pending_)
            write();
        pending_.clear();
    }
};
} // namespace peelf::index
