// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/reports/operations/export.hpp>
#include <peelf/foundation/sha256.hpp>

#include <chrono>
#include <utility>

namespace peelf::operations::report {

enum class Format { Json, Text, C };

[[noreturn]] void fail(ErrorCode code, std::string message);
[[noreturn]] void storage_failure(const storage::StorageError& error);

// Internal synchronous sink. Errors unwind through the staged transaction to
// the two public entry points. No incomplete document is returned or published.
class Writer {
  public:
    Writer(const OperationLimits& limits, std::stop_token stop)
        : limits_(limits), stop_(std::move(stop)) {}

    void check() const;
    void attach(storage::StagedOutput& output) { output_ = &output; }
    void append(std::string_view bytes);
    void flush();
    [[nodiscard]] std::string take_string() && { return std::move(buffer_); }
    [[nodiscard]] ExportReceipt receipt(const std::filesystem::path& path);

  private:
    const OperationLimits& limits_;
    std::stop_token stop_;
    std::chrono::steady_clock::time_point start_{std::chrono::steady_clock::now()};
    storage::StagedOutput* output_{};
    std::string buffer_;
    Sha256Hasher hash_;
    std::uint64_t size_{};
};

[[nodiscard]] Format validate(AnalysisReport source, std::string_view format, const Writer& writer);
void encode(Writer& writer, AnalysisReport source, Format format);

} // namespace peelf::operations::report
