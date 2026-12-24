#pragma once
#ifdef _WIN32

#include "../common/native_autostart.hpp"

#include <string>
#include <vector>

namespace peelf::autostart {

struct ScheduledAction {
    AutostartEntry entry{};     ///< Without its program.
    std::string class_id{};     ///< Of the COM object that runs, when it is not a command.
};
struct ScheduledTasks {
    std::vector<ScheduledAction> actions{};
    bool available{};
    std::size_t unreadable{};   ///< Tasks and folders that refused to be read.
};
/// All tasks with a trigger that this account may see. Needs COM.
[[nodiscard]] ScheduledTasks read_scheduled_tasks(const Limits& limits);

}  // namespace peelf::autostart
#endif
