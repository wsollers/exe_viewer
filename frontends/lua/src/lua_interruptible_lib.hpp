#pragma once

struct lua_State;

namespace peelf::detail {

/// Called at regular intervals by the library functions below. It must raise a Lua error
/// to stop the script and return normally to let it continue.
using LuaInterruptPoll = void (*)(lua_State* L);

/// Replaces the `string` and `table` functions whose single-call running time a script can
/// make arbitrarily long (`find`, `match`, `gmatch`, `gsub`, `rep`, `concat`, `insert`,
/// `move`, `remove`, `sort`, `unpack`) with equivalents that call `poll` while they work.
///
/// Lua debug hooks only run between VM instructions and calls, so the stock C versions
/// cannot be stopped by a script time limit. Call after opening the `string` and `table`
/// libraries, from protected mode: this function can raise Lua errors.
void install_interruptible_lua_functions(lua_State* L, LuaInterruptPoll poll);

} // namespace peelf::detail
