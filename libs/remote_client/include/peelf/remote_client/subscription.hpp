// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/monitoring/recording.hpp>
#include <peelf/remote_contracts/session.hpp>

#include <memory>

namespace peelf::remote {

// Serial, owning subscription. Use a fresh endpoint after loss. No reconnection
// or live lookup is possible through the recording returned by finish().
class Subscription final {
  public:
    [[nodiscard]] static Reply<std::unique_ptr<Subscription>>
    start(std::unique_ptr<Endpoint>, const Request& request = {});
    ~Subscription();
    Subscription(const Subscription&) = delete;
    Subscription& operator=(const Subscription&) = delete;

    [[nodiscard]] const Agreement& agreement() const noexcept { return agreement_; }
    [[nodiscard]] Reply<Delivery> next(std::stop_token = {});
    [[nodiscard]] Reply<ProcessInstanceKey> select(ProcessId) const;
    [[nodiscard]] Reply<Inspection> inspect(const ProcessInstanceKey&, std::stop_token = {});
    [[nodiscard]] std::optional<Failure> interruption() const noexcept { return interruption_; }
    [[nodiscard]] bool stale() const noexcept { return !endpoint_ && last_ != nullptr; }
    [[nodiscard]] std::shared_ptr<const SampleFrame> last() const noexcept { return last_; }
    [[nodiscard]] Reply<ProcessRecording> finish();

  private:
    explicit Subscription(Agreement agreement);
    [[nodiscard]] std::unexpected<Failure> interrupt(Failure) noexcept;

    Agreement agreement_;
    std::unique_ptr<Endpoint> endpoint_;
    std::optional<Failure> interruption_;
    std::shared_ptr<const SampleFrame> last_;
    SampleBuilder builder_;
    std::optional<ProcessRecording> recording_;
    bool gap_{};
};

} // namespace peelf::remote
