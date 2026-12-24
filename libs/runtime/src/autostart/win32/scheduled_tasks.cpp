#ifdef _WIN32
#include "scheduled_tasks.hpp"

#include "com_win32.hpp"

#include <taskschd.h>

#include <algorithm>
#include <format>
#include <utility>

namespace peelf::autostart {
namespace {

/// Calls a getter that returns a text. Empty when it fails.
template <class T, class Getter> [[nodiscard]] std::string text_from(T* object, Getter getter) {
    ComText text;
    return SUCCEEDED((object->*getter)(text.put())) ? text.text() : std::string{};
}

[[nodiscard]] VARIANT index_of(LONG index) {
    VARIANT out{};
    out.vt = VT_I4;
    out.lVal = index;
    return out;
}

/// `15m` for the period `PT15M`.
[[nodiscard]] std::string period_text(std::string period) {
    std::erase(period, 'P');
    std::erase(period, 'T');
    std::ranges::transform(period, period.begin(), [](char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
    });
    return period;
}

[[nodiscard]] std::string trigger_text(ITrigger* trigger) {
    TASK_TRIGGER_TYPE2 type{};
    if (FAILED(trigger->get_Type(&type))) {
        return "trigger";
    }
    // `2024-05-01T03:00:00`
    const auto start = text_from(trigger, &ITrigger::get_StartBoundary);
    const auto time = start.size() >= 16 ? " " + start.substr(11, 5) : std::string{};
    std::string out;
    switch (static_cast<int>(type)) {
    case TASK_TRIGGER_EVENT:
        out = "event";
        break;
    case TASK_TRIGGER_TIME:
        out = start.size() >= 16 ? "once " + start.substr(0, 10) + time : "once";
        break;
    case TASK_TRIGGER_DAILY: {
        ComPointer<IDailyTrigger> daily;
        short days = 1;
        if (daily.query(trigger)) {
            static_cast<void>(daily->get_DaysInterval(&days));
        }
        out = days > 1 ? std::format("every {} days{}", days, time) : "daily" + time;
        break;
    }
    case TASK_TRIGGER_WEEKLY:
        out = "weekly" + time;
        break;
    case TASK_TRIGGER_MONTHLY:
    case TASK_TRIGGER_MONTHLYDOW:
        out = "monthly" + time;
        break;
    case TASK_TRIGGER_IDLE:
        out = "idle";
        break;
    case TASK_TRIGGER_REGISTRATION:
        out = "when the task is saved";
        break;
    case TASK_TRIGGER_BOOT:
        out = "boot";
        break;
    case TASK_TRIGGER_LOGON:
        out = "logon";
        break;
    case TASK_TRIGGER_SESSION_STATE_CHANGE:
        out = "lock or session change";
        break;
    default:
        out = "system event";
        break;
    }
    ComPointer<IRepetitionPattern> repetition;
    if (SUCCEEDED(trigger->get_Repetition(repetition.put())) && repetition) {
        if (const auto period = text_from(repetition.get(), &IRepetitionPattern::get_Interval);
            !period.empty()) {
            out += ", every " + period_text(period);
        }
    }
    return out;
}

class TaskReader {
  public:
    TaskReader(ScheduledTasks& out, const Limits& limits) : out_(out), limits_(limits) {}

    void folder(ITaskFolder* folder, int depth) {
        ComPointer<IRegisteredTaskCollection> tasks;
        LONG count = 0;
        if (FAILED(folder->GetTasks(TASK_ENUM_HIDDEN, tasks.put())) ||
            FAILED(tasks->get_Count(&count))) {
            ++out_.unreadable;
        }
        for (LONG i = 1; i <= count && !limits_.over(); ++i) {
            ComPointer<IRegisteredTask> task;
            if (FAILED(tasks->get_Item(index_of(i), task.put())) || !read(task.get())) {
                ++out_.unreadable;
            }
        }
        ComPointer<ITaskFolderCollection> folders;
        count = 0;
        if (depth > 32 || FAILED(folder->GetFolders(0, folders.put())) ||
            FAILED(folders->get_Count(&count))) {
            ++out_.unreadable;
            return;
        }
        for (LONG i = 1; i <= count && !limits_.over(); ++i) {
            ComPointer<ITaskFolder> next;
            if (SUCCEEDED(folders->get_Item(index_of(i), next.put()))) {
                this->folder(next.get(), depth + 1);
            } else {
                ++out_.unreadable;
            }
        }
    }

  private:
    [[nodiscard]] bool read(IRegisteredTask* task) {
        ComPointer<ITaskDefinition> definition;
        ComPointer<ITriggerCollection> triggers;
        ComPointer<IActionCollection> actions;
        LONG trigger_count = 0, action_count = 0;
        if (FAILED(task->get_Definition(definition.put())) ||
            FAILED(definition->get_Triggers(triggers.put())) ||
            FAILED(triggers->get_Count(&trigger_count)) ||
            FAILED(definition->get_Actions(actions.put())) ||
            FAILED(actions->get_Count(&action_count))) {
            return false;
        }
        if (trigger_count == 0) {
            return true; // Only runs when someone asks for it.
        }
        AutostartEntry entry{.kind = AutostartKind::Task,
                             .name = text_from(task, &IRegisteredTask::get_Name),
                             .location =
                                 "Task Scheduler " + text_from(task, &IRegisteredTask::get_Path)};
        VARIANT_BOOL enabled = VARIANT_TRUE;
        static_cast<void>(task->get_Enabled(&enabled));
        for (LONG i = 1; i <= trigger_count; ++i) {
            ComPointer<ITrigger> trigger;
            VARIANT_BOOL active = VARIANT_TRUE;
            if (FAILED(triggers->get_Item(i, trigger.put())) ||
                FAILED(trigger->get_Enabled(&active)) || active == VARIANT_FALSE) {
                continue;
            }
            if (const auto when = trigger_text(trigger.get()); !entry.when.contains(when)) {
                entry.when += (entry.when.empty() ? "" : "; ") + when;
            }
        }
        entry.enabled = enabled != VARIANT_FALSE && !entry.when.empty();
        ComPointer<IRegistrationInfo> about;
        if (SUCCEEDED(definition->get_RegistrationInfo(about.put())) && about) {
            entry.title = text_from(about.get(), &IRegistrationInfo::get_Description);
            if (entry.title.starts_with("$(@")) {
                entry.title.clear(); // Points to a text in some other file.
            }
        }
        ComPointer<IPrincipal> principal;
        if (SUCCEEDED(definition->get_Principal(principal.put())) && principal) {
            entry.account = text_from(principal.get(), &IPrincipal::get_UserId);
            if (entry.account.empty()) {
                entry.account = text_from(principal.get(), &IPrincipal::get_GroupId);
            }
        }
        for (LONG i = 1; i <= action_count; ++i) {
            ComPointer<IAction> action;
            if (FAILED(actions->get_Item(i, action.put()))) {
                return false;
            }
            ScheduledAction row{.entry = entry};
            ComPointer<IExecAction> command;
            ComPointer<IComHandlerAction> handler;
            if (command.query(action.get())) {
                auto path = text_from(command.get(), &IExecAction::get_Path);
                // The path is a field of its own, so its spaces never end it.
                if (path.contains(' ') && !path.starts_with('"')) {
                    path = '"' + path + '"';
                }
                const auto arguments = text_from(command.get(), &IExecAction::get_Arguments);
                row.entry.command = arguments.empty() ? path : path + " " + arguments;
            } else if (handler.query(action.get())) {
                row.class_id = text_from(handler.get(), &IComHandlerAction::get_ClassId);
                row.entry.command = "COM object " + row.class_id;
            } else {
                row.entry.command = "message or mail";
            }
            out_.actions.push_back(std::move(row));
        }
        return true;
    }

    ScheduledTasks& out_;
    const Limits& limits_;
};

} // namespace

ScheduledTasks read_scheduled_tasks(const Limits& limits) {
    ScheduledTasks out;
    ComPointer<ITaskService> service;
    ComPointer<ITaskFolder> root;
    const VARIANT none{};
    const ComText path(L"\\");
    if (FAILED(::CoCreateInstance(__uuidof(TaskScheduler), nullptr, CLSCTX_INPROC_SERVER,
                                  __uuidof(ITaskService),
                                  reinterpret_cast<void**>(service.put()))) ||
        FAILED(service->Connect(none, none, none, none)) ||
        FAILED(service->GetFolder(path.get(), root.put()))) {
        return out;
    }
    out.available = true;
    TaskReader(out, limits).folder(root.get(), 0);
    return out;
}

} // namespace peelf::autostart
#endif
