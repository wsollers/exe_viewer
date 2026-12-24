// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#include <peelf/symbols/demangle/demangle.hpp>
#include <peelf/symbols/index/symbol_index.hpp>

namespace viewer::detail {
[[nodiscard]] inline SymbolRecord enrich_sym_display(const SymbolRecord& rec) {
    SymbolRecord copy = rec;
    if (copy.demangled_name.empty() && !copy.raw_name.empty()) {
        copy.demangled_name = peelf::demangle_symbol(copy.raw_name).demangled;
    } else if (copy.demangled_name.empty() && !copy.name.empty()) {
        copy.demangled_name = peelf::demangle_symbol(copy.name).demangled;
    }
    if (!copy.demangled_name.empty()) copy.name = copy.demangled_name;
    return copy;
}

} // namespace viewer::detail
