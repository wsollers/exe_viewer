#ifdef _WIN32
#include "handle_table.hpp"

#include "../common/native_observer.hpp"

#include <peelf/runtime/processes/common/resource_match.hpp>

#include <psapi.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace peelf::sampling {
namespace {

using win32::ScopedHandle;

[[nodiscard]] std::wstring to_wide(std::string_view text) {
    const auto size = static_cast<int>(text.size());
    const int needed = ::MultiByteToWideChar(CP_UTF8, 0, text.data(), size, nullptr, 0);
    std::wstring out(static_cast<std::size_t>(std::max(needed, 0)), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, text.data(), size, out.data(), needed);
    return out;
}

[[nodiscard]] bool is_folder(HANDLE file) {
    FILE_STANDARD_INFO info{};
    return ::GetFileInformationByHandleEx(file, FileStandardInfo, &info, sizeof(info)) != FALSE &&
           info.Directory != FALSE;
}

[[nodiscard]] bool is_administrator() {
    HANDLE raw = nullptr;
    if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &raw) == FALSE) {
        return false;
    }
    const ScopedHandle token(raw);
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    return ::GetTokenInformation(token.h, TokenElevation, &elevation, sizeof(elevation), &size) !=
               FALSE &&
           elevation.TokenIsElevated != 0;
}

struct Wanted {
    std::vector<std::string> paths{};
    bool folder{};
    bool missing{};
    std::vector<ProcessId> users{};  ///< Processes that the file system itself names.
};

/// Processes that have the file open or mapped. The file system answers this for every account,
/// also about processes that may not be opened.
[[nodiscard]] std::vector<ProcessId> file_users(HANDLE file) {
    struct StatusBlock {
        PVOID status;
        ULONG_PTR information;
    };
    struct ProcessIds {
        ULONG count;
        ULONG_PTR ids[1];
    };
    using NtQueryInformationFileFn = LONG(WINAPI*)(HANDLE, StatusBlock*, PVOID, ULONG, ULONG);
    constexpr ULONG kFileProcessIdsUsingFile = 47;
    const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    const auto query = ntdll == nullptr
                           ? nullptr
                           : reinterpret_cast<NtQueryInformationFileFn>(reinterpret_cast<void*>(
                                 ::GetProcAddress(ntdll, "NtQueryInformationFile")));
    if (query == nullptr) {
        return {};
    }
    std::vector<ULONG_PTR> buffer(8192);
    StatusBlock status{};
    const auto size = static_cast<ULONG>(buffer.size() * sizeof(ULONG_PTR));
    if (query(file, &status, buffer.data(), size, kFileProcessIdsUsingFile) < 0) {
        return {};
    }
    const auto* found = reinterpret_cast<const ProcessIds*>(buffer.data());
    std::vector<ProcessId> out;
    for (ULONG i = 0; i < std::min<ULONG>(found->count, 8000); ++i) {
        out.push_back(static_cast<ProcessId>(found->ids[i]));
    }
    return out;
}

[[nodiscard]] Wanted resolve(const ResourceQuery& query) {
    Wanted out;
    if (query.target != ResourceQuery::Target::Path) {
        return out;
    }
    const auto given = to_wide(query.text);
    std::vector<wchar_t> full(32'768);
    const DWORD length = ::GetFullPathNameW(given.c_str(), static_cast<DWORD>(full.size()),
                                            full.data(), nullptr);
    out.paths.push_back(length > 0 && length < full.size()
                            ? win32::plain_path(win32::to_utf8(full.data(), length))
                            : query.text);
    // Asking for attributes only never disturbs another user of the file.
    const ScopedHandle file(::CreateFileW(
        given.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!file.valid()) {
        // A file can also be there and refuse to be opened.
        const auto attributes = ::GetFileAttributesW(given.c_str());
        out.missing = attributes == INVALID_FILE_ATTRIBUTES &&
                      (::GetLastError() == ERROR_FILE_NOT_FOUND || ::GetLastError() == ERROR_PATH_NOT_FOUND);
        out.folder = attributes == INVALID_FILE_ATTRIBUTES ||
                     (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        return out;
    }
    if (auto real = win32::final_path(file.h); !real.empty()) {
        out.paths.push_back(std::move(real));
    }
    out.folder = is_folder(file.h);
    if (!out.folder) {
        out.users = file_users(file.h);
    }
    return out;
}

/// Turns `\Device\HarddiskVolume3\file` into `C:\file`.
class DeviceNames {
public:
    DeviceNames() {
        std::array<wchar_t, 4096> target{};
        for (wchar_t letter = L'A'; letter <= L'Z'; ++letter) {
            const std::array<wchar_t, 3> drive{letter, L':', L'\0'};
            const DWORD size = ::QueryDosDeviceW(drive.data(), target.data(),
                                                 static_cast<DWORD>(target.size()));
            if (size != 0) {
                names_.emplace_back(win32::to_utf8(target.data(), ::wcslen(target.data())),
                                    std::string{static_cast<char>(letter), ':'});
            }
        }
    }
    [[nodiscard]] std::string path(std::string name) const {
        for (const auto& [device, drive] : names_) {
            if (name.size() > device.size() && name.starts_with(device) &&
                name[device.size()] == '\\') {
                return name.replace(0, device.size(), drive);
            }
        }
        constexpr std::string_view kNetwork = R"(\Device\Mup)";
        if (name.starts_with(kNetwork)) {
            name.replace(0, kNetwork.size(), R"(\)");
        }
        return name;
    }

private:
    std::vector<std::pair<std::string, std::string>> names_{};
};

/// Files mapped into a process, each once. Empty when it may not be read.
[[nodiscard]] std::optional<std::vector<std::string>> mapped_files(ProcessId pid,
                                                                   const DeviceNames& devices,
                                                                   const std::atomic<bool>& stop) {
    const ScopedHandle process(
        ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!process.valid()) {
        return std::nullopt;
    }
    std::set<std::string> names;
    std::vector<wchar_t> name(32'768);
    MEMORY_BASIC_INFORMATION region{};
    const void* last = nullptr;
    std::uintptr_t address = 0;
    while (!stop && ::VirtualQueryEx(process.h, reinterpret_cast<LPCVOID>(address), &region,
                                     sizeof(region)) == sizeof(region)) {
        if (region.State == MEM_COMMIT && (region.Type == MEM_IMAGE || region.Type == MEM_MAPPED) &&
            region.AllocationBase != last) {
            last = region.AllocationBase;
            const DWORD size = ::GetMappedFileNameW(process.h, region.BaseAddress, name.data(),
                                                    static_cast<DWORD>(name.size()));
            if (size != 0) {
                names.insert(devices.path(win32::to_utf8(name.data(), size)));
            }
        }
        const auto next = reinterpret_cast<std::uintptr_t>(region.BaseAddress) + region.RegionSize;
        if (next <= address) {
            break;
        }
        address = next;
    }
    return std::vector<std::string>{names.begin(), names.end()};
}

[[nodiscard]] std::string program_of(ProcessId pid) {
    const ScopedHandle process(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    std::vector<wchar_t> path(32'768);
    auto size = static_cast<DWORD>(path.size());
    if (!process.valid() ||
        ::QueryFullProcessImageNameW(process.h, 0, path.data(), &size) == FALSE) {
        return {};
    }
    return win32::to_utf8(path.data(), size);
}

[[nodiscard]] UseKind kind_of(ProcessHandleKind kind) noexcept {
    switch (kind) {
    case ProcessHandleKind::File:          return UseKind::File;
    case ProcessHandleKind::Pipe:          return UseKind::Pipe;
    case ProcessHandleKind::Device:        return UseKind::Device;
    case ProcessHandleKind::KeyOrRegistry: return UseKind::RegistryKey;
    default:                               return UseKind::Object;
    }
}

/// `DOMAIN\name` of an account that is given as `S-1-...`, or the same text when it has no name.
[[nodiscard]] std::string account_name(const std::string& sid) {
    PSID raw = nullptr;
    if (::ConvertStringSidToSidW(to_wide(sid).c_str(), &raw) == FALSE) {
        return sid;
    }
    const std::unique_ptr<void, decltype(&::LocalFree)> owned(raw, &::LocalFree);
    std::array<wchar_t, 256> name{};
    std::array<wchar_t, 256> domain{};
    auto name_size = static_cast<DWORD>(name.size());
    auto domain_size = static_cast<DWORD>(domain.size());
    SID_NAME_USE use = SidTypeUnknown;
    if (::LookupAccountSidW(nullptr, raw, name.data(), &name_size, domain.data(), &domain_size,
                            &use) == FALSE) {
        return sid;
    }
    const auto account = win32::to_utf8(name.data(), name_size);
    return domain_size == 0 ? account
                            : win32::to_utf8(domain.data(), domain_size) + "\\" + account;
}

struct Found {
    ProcessId pid{};
    UseKind kind{};
    std::string type{};
    std::string target{};
    std::string access{};
    std::optional<std::uint64_t> handle{};
};

/// Everything that the workers share. A worker that hangs in the system keeps it alive after
/// the search has gone on without it.
struct Work {
    explicit Work(ResourceMatcher wanted) : matcher(std::move(wanted)) {}

    ResourceMatcher matcher;
    bool files_only{};  ///< Only names of files can match, so other objects need no look.
    std::optional<win32::SystemHandleTable> table{};
    std::vector<const win32::SystemHandle*> handles{};
    std::map<ProcessId, ScopedHandle> processes{};
    std::map<USHORT, std::string> types{};
    std::vector<ProcessId> maps{};  ///< Processes whose address space is searched.
    std::map<ProcessId, std::string> programs{};
    DeviceNames devices{};

    std::atomic<std::size_t> next{};
    std::atomic<bool> stop{};
    std::mutex mutex{};
    std::vector<Found> found{};           ///< Guarded.
    std::set<ProcessId> unreadable{};     ///< Guarded.

    [[nodiscard]] std::size_t size() const noexcept { return maps.size() + handles.size(); }
};

struct Worker {
    std::atomic<std::size_t> item{};
    std::atomic<std::int64_t> since{};  ///< Start of the item, or 0 between two of them.
    std::atomic<bool> abandoned{};
    std::atomic<bool> done{};
};

[[nodiscard]] std::int64_t ticks() noexcept { return Clock::now().time_since_epoch().count(); }

void search_handle(Work& work, const Worker& self, const win32::SystemHandle& handle) {
    const auto pid = static_cast<ProcessId>(handle.pid);
    const auto process = work.processes.find(pid);
    if (process == work.processes.end()) {
        return;
    }
    const auto type = work.types.find(handle.type_index);
    if (work.files_only && type != work.types.end() && type->second != "File") {
        return;
    }
    const auto copy = win32::duplicate(process->second.h, handle);
    if (!copy.valid()) {
        return;  // Closed since the list was read, or never meant to be copied.
    }
    ProcessHandleEntry entry;
    win32::describe_object(copy.h, entry);
    auto kind = kind_of(entry.kind);
    const bool file = kind == UseKind::File;
    if (!work.matcher.name(kind, entry.target) &&
        !(file && work.matcher.name(UseKind::Folder, entry.target))) {
        return;
    }
    if (file && is_folder(copy.h)) {
        kind = UseKind::Folder;
    }
    if (!work.matcher.name(kind, entry.target)) {
        return;
    }
    const auto access = kind == UseKind::File
                            ? access_text((handle.access & FILE_READ_DATA) != 0,
                                          (handle.access & (FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0)
                            : std::string{};
    const std::lock_guard lock(work.mutex);
    if (!self.abandoned) {
        work.found.push_back({pid, kind, kind == UseKind::Object ? entry.type_name : std::string{},
                              std::move(entry.target), access,
                              static_cast<std::uint64_t>(handle.value)});
    }
}

void search_maps(Work& work, const Worker& self, ProcessId pid) {
    const auto files = mapped_files(pid, work.devices, work.stop);
    const auto program = work.programs.find(pid);
    const std::lock_guard lock(work.mutex);
    if (self.abandoned) {
        return;
    }
    if (!files) {
        work.unreadable.insert(pid);
        return;
    }
    for (const auto& path : *files) {
        if ((program == work.programs.end() || path != program->second) &&
            work.matcher.name(UseKind::Mapped, path)) {
            work.found.push_back({.pid = pid, .kind = UseKind::Mapped, .target = path});
        }
    }
}

void run_worker(const std::shared_ptr<Work>& work, const std::shared_ptr<Worker>& self) {
    while (!work->stop && !self->abandoned) {
        const auto item = work->next.fetch_add(1);
        if (item >= work->size()) {
            break;
        }
        self->item = item;
        self->since = ticks();
        try {
            if (item < work->maps.size()) {
                search_maps(*work, *self, work->maps[item]);
            } else {
                search_handle(*work, *self, *work->handles[item - work->maps.size()]);
            }
        } catch (...) {
            const std::lock_guard lock(work->mutex);
            work->unreadable.insert(item < work->maps.size()
                                        ? work->maps[item]
                                        : static_cast<ProcessId>(
                                              work->handles[item - work->maps.size()]->pid));
        }
        self->since = 0;
    }
    self->done = true;
}

class Search {
public:
    Search(ResourceUses& out, const ResourceQuery& query, const CounterFrame& frame,
           const ProcessTable& processes, std::stop_token stop)
        : out_(out), query_(query), frame_(frame), processes_(processes), stop_(std::move(stop)),
          wanted_(resolve(query)), work_(std::make_shared<Work>(ResourceMatcher(
                                       query, wanted_.paths, wanted_.folder, true))),
          end_(Clock::now() + query.time_limit) {
        out_.path_missing = wanted_.missing;
        out_.administrator = is_administrator();
    }

    void run() {
        if (work_->matcher.wants_names()) {
            search_names();
        }
        if (work_->matcher.wants_sockets()) {
            search_sockets();
        }
        name_owners();
    }

private:
    /// Few accounts own all the processes, so each one is looked up once.
    void name_owners() {
        std::map<std::string, std::string> names;
        for (auto& row : out_.rows) {
            if (row.owner.empty()) {
                continue;
            }
            const auto [it, added] = names.try_emplace(row.owner, row.owner);
            if (added && !stop_.stop_requested() && Clock::now() < end_) {
                it->second = account_name(it->first);
            }
            row.owner = it->second;
        }
    }

    [[nodiscard]] bool selected(ProcessId pid) const noexcept {
        return !query_.pid || *query_.pid == pid;
    }

    void add(ResourceUse row) {
        if (out_.rows.size() >= query_.max_rows) {
            out_.rows_capped = true;
            return;
        }
        out_.rows.push_back(std::move(row));
    }

    [[nodiscard]] ResourceUse named(ProcessId pid) const {
        const auto it = processes_.find(pid);
        return it != processes_.end() ? use_of(frame_, *it->second) : ResourceUse{.pid = pid};
    }

    void search_names() {
        constexpr auto kFiles = use_mask({UseKind::File, UseKind::Folder, UseKind::Mapped,
                                          UseKind::Program, UseKind::WorkingFolder,
                                          UseKind::RootFolder, UseKind::Socket});
        constexpr auto kOpen = use_mask({UseKind::File, UseKind::Folder, UseKind::Device,
                                         UseKind::Pipe, UseKind::RegistryKey, UseKind::Object});
        auto& work = *work_;
        const auto kinds = query_.kinds & kAllUses;
        work.files_only =
            query_.target == ResourceQuery::Target::Path || (kinds & ~kFiles) == 0;
        const bool wants_handles = (kinds & kOpen) != 0;
        const bool wants_maps = query_.wants(UseKind::Mapped);

        for (const auto& [pid, process] : processes_) {
            if (!selected(pid) || pid <= 4) {  // The system process holds only kernel handles.
                continue;
            }
            ++out_.processes;
            auto program = program_of(pid);
            if (!program.empty() && work.matcher.name(UseKind::Program, program)) {
                auto row = named(pid);
                row.kind = UseKind::Program;
                row.target = program;
                add(std::move(row));
            }
            work.programs.emplace(pid, std::move(program));
            if (wants_maps) {
                work.maps.push_back(pid);
            }
            if (wants_handles) {
                if (ScopedHandle handle(::OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid)); handle.valid()) {
                    work.processes.emplace(pid, std::move(handle));
                } else {
                    work.unreadable.insert(pid);
                }
            }
        }
        if (wants_handles) {
            read_handles();
        }
        run_workers();
        const std::lock_guard lock(work.mutex);
        std::set<ProcessId> holders;
        for (auto& found : work.found) {
            holders.insert(found.pid);
            auto row = named(found.pid);
            row.kind = found.kind;
            row.type = std::move(found.type);
            row.target = std::move(found.target);
            row.access = std::move(found.access);
            row.handle = found.handle;
            add(std::move(row));
        }
        for (const auto& row : out_.rows) {
            holders.insert(row.pid);
        }
        // What is left are processes that may not be opened.
        for (const auto pid : wanted_.users) {
            if (selected(pid) && pid != ::GetCurrentProcessId() && holders.insert(pid).second &&
                query_.wants(UseKind::File)) {
                auto row = named(pid);
                row.kind = UseKind::File;
                row.target = wanted_.paths.back();
                add(std::move(row));
            }
        }
        // The answer of the file system covers processes that could not be read.
        out_.unreadable = wanted_.users.empty() ? work.unreadable.size() : 0;
    }

    void read_handles() {
        auto& work = *work_;
        work.table = win32::SystemHandleTable::read();
        if (!work.table) {
            out_.source_failed = true;
            return;
        }
        std::map<USHORT, int> attempts;
        for (const auto& handle : work.table->handles()) {
            const auto process = work.processes.find(static_cast<ProcessId>(handle.pid));
            if (process == work.processes.end()) {
                continue;
            }
            work.handles.push_back(&handle);
            constexpr int kAttempts = 8;
            if (!work.types.contains(handle.type_index) && attempts[handle.type_index] < kAttempts) {
                ++attempts[handle.type_index];
                const auto copy = win32::duplicate(process->second.h, handle);
                if (auto type = copy.valid() ? win32::object_type(copy.h) : std::string{};
                    !type.empty()) {
                    work.types.emplace(handle.type_index, std::move(type));
                }
            }
        }
    }

    /// Asking a handle for its name can block for as long as another thread waits on the same
    /// file. Such a worker is left behind and replaced. It ends when the system lets it go.
    void run_workers() {
        constexpr auto kPatience = std::chrono::milliseconds{500};
        constexpr std::size_t kMostLost = 16;
        auto& work = *work_;
        if (work.size() == 0) {
            return;
        }
        std::vector<std::shared_ptr<Worker>> workers;
        const auto launch = [&] {
            auto self = std::make_shared<Worker>();
            std::thread(run_worker, work_, self).detach();
            workers.push_back(std::move(self));
        };
        const auto wanted = std::clamp<std::size_t>(std::thread::hardware_concurrency() / 2, 1, 4);
        for (std::size_t i = 0; i < wanted; ++i) {
            launch();
        }
        std::size_t lost = 0;
        while (!workers.empty()) {
            std::this_thread::sleep_for(std::chrono::milliseconds{2});
            out_.timed_out = out_.timed_out || Clock::now() >= end_;
            work.stop = out_.timed_out || stop_.stop_requested() || lost >= kMostLost;
            std::erase_if(workers, [](const auto& worker) { return worker->done.load(); });
            for (std::size_t i = 0; i < workers.size();) {
                const auto since = workers[i]->since.load();
                const auto item = workers[i]->item.load();
                const bool map = item < work.maps.size();
                const auto taken = Clock::duration{ticks() - since};
                if (since == 0 || taken < (map && !work.stop ? kPatience * 10 : kPatience)) {
                    ++i;
                    continue;
                }
                {
                    const std::lock_guard lock(work.mutex);
                    workers[i]->abandoned = true;
                    if (map) {
                        work.unreadable.insert(work.maps[item]);
                    } else {
                        ++out_.skipped;
                    }
                }
                ++lost;
                workers.erase(workers.begin() + static_cast<std::ptrdiff_t>(i));
                if (!work.stop) {
                    launch();
                }
            }
        }
        out_.timed_out = out_.timed_out || lost >= kMostLost;
    }

    void search_sockets() {
        const auto found = win32::read_sockets();
        constexpr std::size_t kTables = 4;
        out_.source_failed = out_.source_failed || found.tables != kTables;
        for (const auto& [pid, socket] : found.sockets) {
            if (!selected(pid) || !work_->matcher.socket(socket)) {
                continue;
            }
            auto row = socket_use(socket);
            if (pid == 0) {
                row.holder = ResourceUse::Holder::None;
            } else {
                auto process = named(pid);
                row.pid = process.pid;
                row.creation = process.creation;
                row.process = std::move(process.process);
                row.owner = std::move(process.owner);
                row.service = std::move(process.service);
            }
            add(std::move(row));
        }
    }

    ResourceUses& out_;
    const ResourceQuery& query_;
    const CounterFrame& frame_;
    const ProcessTable& processes_;
    std::stop_token stop_;
    Wanted wanted_;
    std::shared_ptr<Work> work_;
    Clock::time_point end_;
};

}  // namespace

Result<void> collect_uses(ResourceUses& out, const ResourceQuery& query, const CounterFrame& frame,
                          const ProcessTable& processes, std::stop_token stop) {
    Search(out, query, frame, processes, std::move(stop)).run();
    return {};
}

}  // namespace peelf::sampling
#endif
