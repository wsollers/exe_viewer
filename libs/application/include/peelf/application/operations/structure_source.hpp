#pragma once

#include <peelf/application/sessions/binary_model.hpp>
#include <peelf/analysis/types/structure_interpreter.hpp>

#include <utility>

namespace viewer {

class BinaryModelStructureByteSource final : public IStructureByteSource {
public:
    explicit BinaryModelStructureByteSource(
        const BinaryModel& model,
        std::function<std::string(std::uint64_t)> custom_annotator = {})
        : model_(model),
          custom_annotator_(std::move(custom_annotator)) {}

    [[nodiscard]] peelf::MemorySample read_bytes(
        std::uint64_t address,
        bool is_file_offset,
        std::size_t size) const override;

    [[nodiscard]] std::optional<std::uint64_t> to_virtual_address(
        std::uint64_t address,
        bool is_file_offset) const noexcept override;

    [[nodiscard]] std::optional<std::uint64_t> to_window_offset(
        std::uint64_t address,
        bool is_file_offset) const noexcept override;

    [[nodiscard]] std::string describe_pointer(std::uint64_t target_va) const override;

private:
    const BinaryModel& model_;
    std::function<std::string(std::uint64_t)> custom_annotator_{};
};

} // namespace viewer
