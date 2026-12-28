// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/symbols/index/type_detail.hpp>

#include <cstddef>
#include <functional>

namespace peelf::codeview {

constexpr std::uint16_t kCvPropForwardRef = 0x0080u;
constexpr std::uint16_t kCvPropUniqueName = 0x0200u;
constexpr std::uint16_t kLfVtShape = 0x000au;
constexpr std::uint16_t kLfModifier = 0x1001u;
constexpr std::uint16_t kLfPointer = 0x1002u;
constexpr std::uint16_t kLfProcedure = 0x1008u;
constexpr std::uint16_t kLfMFunction = 0x1009u;
constexpr std::uint16_t kLfArgList = 0x1201u;
constexpr std::uint16_t kLfFieldList = 0x1203u;
constexpr std::uint16_t kLfBitfield = 0x1205u;
constexpr std::uint16_t kLfMethodList = 0x1206u;
constexpr std::uint16_t kLfBClass = 0x1400u;
constexpr std::uint16_t kLfVBClass = 0x1401u;
constexpr std::uint16_t kLfIVBClass = 0x1402u;
constexpr std::uint16_t kLfIndex16 = 0x0404u;
constexpr std::uint16_t kLfIndex = 0x1404u;
constexpr std::uint16_t kLfVFuncTab = 0x1409u;
constexpr std::uint16_t kLfFriendClass = 0x140bu;
constexpr std::uint16_t kLfVFuncOff = 0x140cu;
constexpr std::uint16_t kLfEnumerate = 0x1502u;
constexpr std::uint16_t kLfArray = 0x1503u;
constexpr std::uint16_t kLfClass = 0x1504u;
constexpr std::uint16_t kLfStructure = 0x1505u;
constexpr std::uint16_t kLfUnion = 0x1506u;
constexpr std::uint16_t kLfEnum = 0x1507u;
constexpr std::uint16_t kLfAlias = 0x150au;
constexpr std::uint16_t kLfFriendFcn = 0x150cu;
constexpr std::uint16_t kLfMember = 0x150du;
constexpr std::uint16_t kLfStMember = 0x150eu;
constexpr std::uint16_t kLfMethod = 0x150fu;
constexpr std::uint16_t kLfNestType = 0x1510u;
constexpr std::uint16_t kLfOneMethod = 0x1511u;
constexpr std::uint16_t kLfNestTypeEx = 0x1512u;
constexpr std::uint16_t kLfInterface = 0x1519u;
constexpr std::uint16_t kLfBInterface = 0x151au;
constexpr std::uint16_t kLfFuncId = 0x1601u;
constexpr std::uint16_t kLfMFuncId = 0x1602u;
constexpr std::uint16_t kLfSubstrList = 0x1604u;
constexpr std::uint16_t kLfStringId = 0x1605u;
constexpr std::uint16_t kLfUdtSrcLine = 0x1606u;
constexpr std::uint16_t kLfUdtModSrcLine = 0x1607u;

struct Leaf {
    std::uint16_t kind{};
    std::span<const std::uint8_t> data;
};

struct Integer {
    std::uint64_t value{};
    bool is_signed{};
};

// The scan borrows one record at a time. A lookup borrows the caller's
// scratch when a requested record crosses an MSF block boundary.
class TypeAccess {
  public:
    enum class Status { Complete, Unsupported, Malformed, Limited };
    using Visitor = std::function<bool(std::uint32_t, Leaf)>;
    virtual ~TypeAccess() = default;
    virtual Leaf lookup(std::uint32_t id, std::vector<std::uint8_t>& scratch, bool ipi = false) = 0;
    virtual Status scan(bool ipi, const Visitor& visit, index::TypeRecord& stopped) = 0;
    virtual Status signature(std::uint32_t id, index::CallSignature& sig) = 0;
    virtual Status describe(index::TypeRef& type) = 0;
    virtual std::string filename(std::uint32_t offset) = 0;
    [[nodiscard]] virtual bool limited() const = 0;
};

[[nodiscard]] std::optional<Integer> integer(std::span<const std::uint8_t> data,
                                             std::size_t& cursor);
[[nodiscard]] bool candidate(std::uint16_t kind, bool ipi);
[[nodiscard]] index::TypeDetails read_types(TypeAccess& types, std::optional<std::uint32_t> id,
                                            std::string_view name, bool sources);

} // namespace peelf::codeview
