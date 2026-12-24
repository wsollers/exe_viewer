#pragma once

#include "lua_interruptible_lib.hpp"

#include <peelf/monitoring/process_sampler.hpp>

#include <memory>
#include <stop_token>

struct lua_State;

namespace peelf::detail {

/// Everything behind the global `monitor` table. It must outlive the Lua state. Scripts only
/// receive copied tables, so no handle to a process, frame or subscription can escape.
class LuaMonitor {
public:
    struct Impl;

    LuaMonitor(IFrameSource& source, std::stop_token stop);
    ~LuaMonitor();
    LuaMonitor(const LuaMonitor&) = delete;
    LuaMonitor& operator=(const LuaMonitor&) = delete;
    LuaMonitor(LuaMonitor&&) = delete;
    LuaMonitor& operator=(LuaMonitor&&) = delete;

    /// Call from protected mode: this function can raise Lua errors.
    void install(lua_State* L, LuaInterruptPoll poll);

private:
    std::unique_ptr<Impl> impl_;
};

} // namespace peelf::detail
