#pragma once

#include <peelf/execution/scripts/script_transaction.hpp>

struct lua_State;

namespace peelf {

struct SampleTable;

/// RAII custom deleter closing an embedded `lua_State*` via `lua_close`.
struct LuaStateDeleter {
    void operator()(lua_State* state) const noexcept;
};

using UniqueLuaState = std::unique_ptr<lua_State, LuaStateDeleter>;

/// Creates a standalone default-allocated `lua_State` owned immediately by `UniqueLuaState`.
[[nodiscard]] UniqueLuaState make_unique_lua_state() noexcept;

/// Hermetic, quota-enforced MIT Lua 5.4 scripting host with transactional read-your-writes.
class LuaScriptingEngine {
public:
    LuaScriptingEngine() = default;

    [[nodiscard]] ScriptExecutionResult execute(
        std::string_view script_source,
        ScriptContext& context,
        const ScriptLimits& limits = {},
        std::stop_token stop_token = {},
        std::string_view chunk_name = "script.lua",
        const SampleTable* sample = nullptr) const;
};

/// Convenience entry point executing a Lua 5.4 script with transactional staging.
[[nodiscard]] inline ScriptExecutionResult execute_lua_script(
    std::string_view script_source,
    ScriptContext& context,
    const ScriptLimits& limits = {},
    std::stop_token stop_token = {},
    std::string_view chunk_name = "script.lua") {
    const LuaScriptingEngine engine{};
    return engine.execute(script_source, context, limits, std::move(stop_token), chunk_name);
}

} // namespace peelf
