// SPDX-License-Identifier: BSD-2-Clause
#include <peelf/symbols/index/variable_records.hpp>

#include <peelf/foundation/endian_reader.hpp>
#include <peelf/foundation/parse_budget.hpp>

#include <algorithm>
#include <cstddef>
#include <format>
#include <limits>
#include <map>
#include <utility>

namespace peelf::index {
namespace {

using Mapper =
    std::function<std::optional<std::uint64_t>(std::uint16_t, std::uint32_t, std::uint32_t)>;

constexpr std::uint16_t kEnd = 0x0006, kThunk = 0x1102, kBlock = 0x1103, kRegister = 0x1106,
                        kBpRel = 0x110b, kRegRel = 0x1111, kSepCode = 0x1132, kLocal = 0x113e,
                        kDefRange = 0x113f, kDefRegister = 0x1141, kDefFrame = 0x1142,
                        kDefSubfield = 0x1143, kDefFullScope = 0x1144, kDefRegRel = 0x1145,
                        kInline = 0x114d, kInlineEnd = 0x114e, kProcEnd = 0x114f, kInline2 = 0x115d;

constexpr std::size_t kMaxRecords = 65536;
constexpr std::size_t kMaxDepth = 256;
constexpr std::size_t kMaxGaps = 262144;

bool procedure(std::uint16_t kind) {
    return kind == 0x110f || kind == 0x1110 || kind == 0x1146 || kind == 0x1147 || kind == 0x1155 ||
           kind == 0x1156;
}

std::optional<std::string> name_at(const EndianReader& body, std::size_t at) {
    if (at >= body.size())
        return {};
    auto name = body.read_c_string(at, body.size() - at);
    if (!name || name->size() == body.size() - at)
        return {};
    return std::move(*name);
}

struct Symbol {
    std::uint32_t offset;
    std::uint16_t kind;
    EndianReader body;
};

struct Frame {
    std::size_t scope;
    std::uint32_t end;
    bool site, opaque;
    std::optional<VariableRange> bound;
};

// Keep all recorded alternatives, but flag any competing live homes for the
// same piece. Overlapping envelopes alone aren't enough: first remove the gaps.
const VariableLocation* overlap(const std::vector<VariableLocation>& locations) {
    if (locations.size() < 2)
        return nullptr;
    struct Piece {
        std::uint64_t start, end;
        const VariableLocation* home;
    };
    std::vector<Piece> pieces;
    for (const auto& home : locations) {
        if (!home.range)
            continue;
        auto start = home.range->start;
        for (const auto gap : home.gaps) {
            if (start < gap.start)
                pieces.push_back({start, gap.start, &home});
            start = gap.end;
        }
        if (start < home.range->end)
            pieces.push_back({start, home.range->end, &home});
    }
    std::ranges::sort(pieces, {},
                      [](const Piece& p) { return std::pair{p.start, p.home->offset}; });
    std::uint64_t any = 0, whole = 0;
    std::map<std::uint32_t, std::uint64_t> fields;
    for (const auto& piece : pieces) {
        const auto field = piece.home->subfield_offset;
        if (piece.start < whole || piece.start < (field ? fields[*field] : any))
            return piece.home;
        if (field)
            fields[*field] = piece.end;
        else
            whole = piece.end;
        any = std::max(any, piece.end);
    }
    return nullptr;
}

class Decoder {
  public:
    explicit Decoder(const Mapper& map) : map_(map) {}

    Result<VariableRecords> read(std::span<const std::uint8_t> records, std::uint32_t offset) {
        if (!map_ || records.size() < 8 || records.size() > max_procedure_bytes ||
            records.size() > std::numeric_limits<std::uint32_t>::max() - offset)
            return make_error("Invalid or oversized CodeView procedure packet or missing RVA map");
        const auto end = offset + static_cast<std::uint32_t>(records.size()) - 4u;
        std::size_t count = 0;
        while (!records.empty()) {
            const EndianReader input(records, Endianness::Little);
            const auto size = input.read_u16(0).value_or(0) + 2u;
            if (size < 4 || size > records.size() || ++count > kMaxRecords)
                return make_error(
                    std::format("Invalid or excessive CodeView records at {}", offset));
            const Symbol symbol{
                offset, *input.read_u16(2), {records.subspan(4, size - 4), Endianness::Little}};
            const auto next = offset + size;
            if (count == 1) {
                if (!open_procedure(symbol, end) || next > end)
                    return make_error(std::format("Invalid CodeView procedure at {}", offset));
            } else if (!visit(symbol, next)) {
                return make_error(std::format("Invalid or excessive CodeView scope at {}", offset));
            }
            if (gaps_.exhausted())
                return make_error(std::format("Excessive CodeView live-range gaps at {}", offset));
            records = records.subspan(size);
            offset = next;
        }
        if (!frames_.empty())
            return make_error("Missing CodeView procedure end");
        for (const auto& var : out_.variables) {
            if (var.flags && var.locations.empty() && !var.optimized_out)
                out_.losses.push_back({var.offset, var.scope, var.offset, var.record_kind,
                                       "missing-location", "Recorded S_DEFRANGE for this S_LOCAL"});
            if (const auto* home = overlap(var.locations))
                out_.losses.push_back({home->offset, var.scope, var.offset, home->record_kind,
                                       "overlapping-locations",
                                       "Unambiguous live locations for the same variable piece"});
        }
        return std::move(out_);
    }

  private:
    const Mapper& map_;
    VariableRecords out_;
    std::vector<Frame> frames_;
    std::optional<std::uint32_t> active_;
    bool frame_seen_{};
    detail::ParseBudget gaps_{kMaxGaps};

    const VariableScope& scope() const { return out_.scopes[frames_.back().scope]; }

    void loss(const Symbol& s, const char* code, const char* needed) {
        out_.losses.push_back({s.offset, scope().offset, active_, s.kind, code, needed});
    }

    std::optional<VariableRange> extent(std::uint16_t segment, std::uint32_t offset,
                                        std::uint32_t length) const {
        if (!segment || !length ||
            offset > std::numeric_limits<std::uint32_t>::max() - (length - 1u))
            return {};
        const auto start = map_(segment, offset, length);
        if (!start)
            return {};
        const auto end = checked_add_u64(*start, length);
        const auto bound = frames_.empty() ? std::nullopt : frames_.back().bound;
        if (!end || (bound && (*start < bound->start || *end > bound->end)))
            return {};
        return VariableRange{*start, *end};
    }

    bool open_procedure(const Symbol& s, std::uint32_t end) {
        const auto& b = s.body;
        auto name = name_at(b, 35);
        if (!procedure(s.kind) || !name || *b.read_u32(4) != end)
            return false;
        auto range = extent(*b.read_u16(32), *b.read_u32(28), *b.read_u32(12));
        out_.scopes.push_back({s.offset, {}, "procedure", std::move(*name), {}, range, s.kind, {}});
        frames_.push_back({0, end, false, false, range});
        if (!range)
            loss(s, "unmapped-procedure", "Contiguous mapped procedure extent");
        return true;
    }

    bool open_scope(const Symbol& s, std::uint32_t next) {
        const auto& b = s.body;
        if (b.size() < 8 || frames_.size() >= kMaxDepth)
            return false;
        const auto end = *b.read_u32(4);
        const auto parent = frames_.back();
        if (end < next || end > parent.end - 4u)
            return false;
        const bool site = s.kind == kInline || s.kind == kInline2;
        if (*b.read_u32(0) != scope().offset || s.kind == kThunk || s.kind == kSepCode) {
            if (*b.read_u32(0) != scope().offset)
                loss(s, "invalid-scope-parent", "Direct enclosing CodeView parent offset");
            else
                loss(s, "unsupported-scope", "Lexical ownership inside separated code or thunks");
            frames_.push_back({parent.scope, end, site, true, parent.bound});
            return true;
        }
        VariableScope child;
        child.offset = s.offset;
        child.parent = scope().offset;
        child.record_kind = s.kind;
        if (site) {
            child.kind = "inline";
            if (b.size() >= (s.kind == kInline ? 12u : 16u))
                child.inlinee = *b.read_u32(8);
            else
                loss(s, "malformed-inline", "Complete CodeView inline-site header");
        } else {
            child.kind = "block";
            if (auto name = name_at(b, 18)) {
                child.name = std::move(*name);
                child.range = extent(*b.read_u16(16), *b.read_u32(12), *b.read_u32(8));
                if (!child.range)
                    loss(s, "unmapped-block", "Contiguous block extent within the enclosing scope");
            } else {
                loss(s, "malformed-block", "Complete S_BLOCK32 with terminated name");
            }
        }
        const auto bound = child.range ? child.range : parent.bound;
        frames_.push_back({out_.scopes.size(), end, site, false, bound});
        out_.scopes.push_back(std::move(child));
        return true;
    }

    bool visit(const Symbol& s, std::uint32_t next) {
        if (frames_.empty())
            return false;
        const auto& frame = frames_.back();
        if (s.offset == frame.end) {
            const bool close = frame.site
                                   ? s.kind == kInlineEnd
                                   : s.kind == kEnd || (frames_.size() == 1 && s.kind == kProcEnd);
            if (!close || s.body.size())
                return false;
            frames_.pop_back();
            active_.reset();
            return true;
        }
        if (next > frame.end)
            return false;
        if (frame.opaque)
            return true;
        if (procedure(s.kind) || s.kind == kEnd || s.kind == kInlineEnd || s.kind == kProcEnd)
            return false;
        if ((s.kind >= kDefRange && s.kind <= kDefRegRel) || s.kind == 0x1150 || s.kind == 0x1157) {
            if (!active_)
                loss(s, "orphan-location", "Immediately preceding S_LOCAL in this scope");
            else if (s.kind < kDefRegister || s.kind > kDefRegRel)
                loss(s, "unsupported-location", "Decoder for this CodeView defrange format");
            else
                defrange(s);
            return true;
        }
        active_.reset();
        switch (s.kind) {
        case kBlock:
        case kInline:
        case kInline2:
        case kThunk:
        case kSepCode:
            return open_scope(s, next);
        case kLocal:
        case kRegister:
        case kBpRel:
        case kRegRel:
            variable(s);
            break;
        case 0x1012: // S_FRAMEPROC
            if (frames_.size() != 1) {
                loss(s, "misplaced-frame", "S_FRAMEPROC directly inside a procedure");
                break;
            }
            out_.rsp_frame.reset();
            if (const auto flags = s.body.read_u32(22)) {
                const auto bytes = *s.body.read_u32(0);
                out_.procedure_frames.push_back({s.offset, bytes, *s.body.read_u32(12), *flags});
                if (!frame_seen_ && !(*flags & 1u) && ((*flags >> 16u) & 3u) == 1u)
                    out_.rsp_frame = bytes;
            } else {
                loss(s, "malformed-frame", "Complete S_FRAMEPROC layout and flags");
            }
            frame_seen_ = true;
            break;
        case 0x113a: // S_FRAMECOOKIE
            if (frames_.size() != 1)
                loss(s, "misplaced-cookie", "S_FRAMECOOKIE directly inside a procedure");
            else if (s.body.size() != 8)
                loss(s, "malformed-cookie", "Complete S_FRAMECOOKIE location and kind");
            else
                out_.frame_cookies.push_back({s.offset, *s.body.read_i32(0), *s.body.read_u16(4),
                                              *s.body.read_u8(6), *s.body.read_u8(7)});
            break;
        case 0x1105: // S_LABEL32
        case 0x1139: // S_CALLSITEINFO
        case 0x115a: // S_CALLEES
        case 0x115b: // S_CALLERS
            break;
        default:
            loss(s, "unsupported-record", "Variable semantics for this CodeView symbol kind");
        }
        return true;
    }

    void variable(const Symbol& s) {
        const auto& b = s.body;
        const bool relative = s.kind == kBpRel || s.kind == kRegRel;
        auto name = name_at(b, s.kind == kRegRel ? 10 : relative ? 8 : 6);
        if (!name) {
            loss(s, "malformed-variable", "Complete CodeView variable with terminated name");
            return;
        }
        VariableRecord var;
        var.offset = s.offset;
        var.scope = scope().offset;
        var.record_kind = s.kind;
        var.name = std::move(*name);
        var.type_id = *b.read_u32(relative ? 4 : 0);
        if (s.kind == kLocal) {
            active_ = s.offset;
            var.flags = *b.read_u16(4);
            var.kind = (*var.flags & 1u) ? "parameter" : "local";
            var.optimized_out = (*var.flags & 0x0100u) != 0; // CV_LVARFLAGS.fIsOptimizedOut
        } else {
            var.kind = "unknown";
            auto& home = var.locations.emplace_back();
            home.offset = s.offset;
            home.record_kind = s.kind;
            home.kind = s.kind == kRegister ? "register"
                        : s.kind == kBpRel  ? "bp_relative"
                                            : "register_relative";
            if (relative)
                home.displacement = *b.read_i32(0);
            if (s.kind != kBpRel)
                home.register_id = *b.read_u16(relative ? 8 : 4);
            out_.losses.push_back({s.offset, var.scope, var.offset, s.kind, "unclassified-home",
                                   "S_LOCAL flags and explicit live ranges for this legacy home"});
        }
        out_.variables.push_back(std::move(var));
    }

    void defrange(const Symbol& s) {
        const auto& b = s.body;
        const bool full = s.kind == kDefFullScope;
        const std::size_t header = s.kind == kDefRegRel || s.kind == kDefSubfield ? 8 : 4;
        if (full ? b.size() != 4 : b.size() < header + 8 || b.size() % 4 != 0) {
            loss(s, "malformed-location", "Complete location header, range and whole gap entries");
            return;
        }
        VariableLocation home;
        home.offset = s.offset;
        home.record_kind = s.kind;
        if (full || s.kind == kDefFrame) {
            home.kind = full ? "frame_relative_full_scope" : "frame_relative";
            home.displacement = *b.read_i32(0);
        } else {
            home.register_id = *b.read_u16(0);
            home.attributes = *b.read_u16(2);
            if (s.kind == kDefRegRel) {
                home.kind = "register_relative";
                home.displacement = *b.read_i32(4);
                if (home.attributes & 1u)
                    home.subfield_offset = home.attributes >> 4u;
            } else if (s.kind == kDefSubfield) {
                home.kind = "subfield_register";
                home.subfield_offset = *b.read_u32(4);
            } else {
                home.kind = "register";
            }
        }
        if (full) {
            home.range = scope().range;
            if (!home.range)
                loss(s, "unknown-full-scope", "Exact extent of the declaring scope");
        } else {
            const auto length = *b.read_u16(header + 6);
            home.range = extent(*b.read_u16(header + 4), *b.read_u32(header), length);
            if (!gaps_.charge((b.size() - header - 8) / 4))
                return;
            std::uint32_t previous_end = 0;
            for (auto at = header + 8; at < b.size(); at += 4) {
                const auto start = *b.read_u16(at);
                const auto size = *b.read_u16(at + 2);
                if (!size || start < previous_end || start + size > length) {
                    loss(s, "invalid-location-gaps",
                         "Ordered nonoverlapping holes inside the range");
                    return;
                }
                previous_end = static_cast<std::uint32_t>(start) + size;
                if (home.range)
                    home.gaps.push_back(
                        {home.range->start + start, home.range->start + previous_end});
            }
            if (!home.range)
                loss(s, "unmapped-location", "Contiguous live range within the enclosing scope");
        }
        auto& var = out_.variables.back();
        if (var.optimized_out)
            loss(s, "conflicting-location", "Consistent optimized-out flag and location records");
        var.locations.push_back(std::move(home));
    }
};

} // namespace

Result<VariableRecords> read_variable_records(std::span<const std::uint8_t> records,
                                              std::uint32_t proc_offset, const Mapper& map) {
    return Decoder(map).read(records, proc_offset);
}

} // namespace peelf::index
