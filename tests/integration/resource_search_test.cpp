#include "unit/monitoring_test_frames.hpp"

#include <peelf/application/operations/monitor/resource_search.hpp>
#include <peelf/cli/monitor_cli.hpp>
#include <peelf/lua/scripting.hpp>
#include <peelf/monitoring/process_sampler.hpp>
#include <peelf/monitoring/sources.hpp>
#include <peelf/runtime/contracts/process.hpp>
#include <peelf/runtime/processes/common/resource_match.hpp>
#include <peelf/storage/paths.hpp>
#include <peelf/tui/dashboard.hpp>

#include "test_temp_dir.hpp"

#include <gtest/gtest.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using namespace peelf;
namespace mon = viewer::monitor;
using Target = ResourceQuery::Target;
using Holder = ResourceUse::Holder;

[[nodiscard]] std::string utf8(const std::filesystem::path& path) {
    return storage::native_path_to_utf8(path).value_or("");
}

[[nodiscard]] ResourceUses search(const ResourceQuery& query) {
    auto found = create_native_process_observer()->find_uses(query, {});
    EXPECT_TRUE(found) << found.error().message;
    return found ? *std::move(found) : ResourceUses{};
}

/// Rows of this process.
[[nodiscard]] std::vector<ResourceUse> own(const ResourceUses& uses) {
    std::vector<ResourceUse> rows;
    std::ranges::copy_if(uses.rows, std::back_inserter(rows), [](const ResourceUse& use) {
        return use.holder == Holder::Known && use.pid == current_process_id();
    });
    return rows;
}

#ifdef _WIN32
using NativeSocket = SOCKET;
void close_socket(NativeSocket socket) { ::closesocket(socket); }
#else
using NativeSocket = int;
void close_socket(NativeSocket socket) { ::close(socket); }
#endif

/// A TCP connection of this process with itself.
class Connection {
public:
    Connection() {
#ifdef _WIN32
        WSADATA data{};
        EXPECT_EQ(::WSAStartup(MAKEWORD(2, 2), &data), 0);
#endif
        listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
        client_ = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto* any = reinterpret_cast<sockaddr*>(&address);
        EXPECT_EQ(::bind(listener_, any, sizeof(address)), 0);
        EXPECT_EQ(::listen(listener_, 1), 0);
        socklen_t size = sizeof(address);
        EXPECT_EQ(::getsockname(listener_, any, &size), 0);
        port = ntohs(address.sin_port);
        EXPECT_EQ(::connect(client_, any, sizeof(address)), 0);
        server_ = ::accept(listener_, nullptr, nullptr);
    }
    ~Connection() {
        for (const auto socket : {server_, client_, listener_}) { close_socket(socket); }
#ifdef _WIN32
        ::WSACleanup();
#endif
    }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&&) = delete;
    Connection& operator=(Connection&&) = delete;

    std::uint16_t port{};

private:
    NativeSocket listener_{}, client_{}, server_{};
};

/// Answers every search with the same rows.
class FixedSource final : public IFrameSource {
public:
    Result<Subscription> subscribe(SampleRequest request, std::size_t capacity) override {
        return replay_.subscribe(std::move(request), capacity);
    }
    Result<ProcessDetail> detail(DetailRequest request, std::stop_token) override {
        asked = request.target.instance.pid;
        return make_error("process.denied");
    }
    Result<ResourceUses> find_uses(ResourceQuery query, std::stop_token) override {
        last = std::move(query);
        ResourceUses out{.unreadable = 2};
        out.rows.push_back({.pid = 10, .creation = monitoring_test::process(10, 100, "busy").creation,
                            .process = "busy", .owner = "1000", .kind = UseKind::File,
                            .target = "/data/bad\x1b[2Jname", .access = "write", .handle = 7});
        out.rows.push_back({.holder = Holder::Hidden, .kind = UseKind::Socket, .type = "tcp",
                            .target = "0.0.0.0:80", .state = "LISTEN"});
        return out;
    }
    SourceStatus status() const override { return replay_.status(); }

    ResourceQuery last{};
    ProcessId asked{};

private:
    static ProcessRecording recording() {
        ProcessRecording out{1s};
        auto frame = monitoring_test::counters(monitoring_test::kSecond);
        frame.rows = {monitoring_test::process(10, 100, "busy")};
        EXPECT_TRUE(out.append({std::make_shared<SampleFrame>(monitoring_test::sample(frame))}));
        return out;
    }
    monitoring::ReplaySource replay_{recording(), "lab", monitoring::ReplaySource::Pace::Immediate};
};

struct CommandResult {
    int code{};
    std::string out{};
    std::string errors{};
};
[[nodiscard]] CommandResult command(std::vector<std::string_view> args) {
    std::ostringstream out, errors;
    const auto code = viewer::try_run_monitor_cli(args, out, errors, {});
    return {code.value_or(-1), out.str(), errors.str()};
}

}  // namespace

TEST(ResourceMatchTest, ReadsWhatAPersonTypes) {
    const auto parsed = [](std::string_view text) {
        const auto query = mon::parse_resource_target(text);
        EXPECT_TRUE(query) << text;
        return query.value_or(ResourceQuery{});
    };
    EXPECT_EQ(parsed(" :8080 ").target, Target::LocalPort);
    EXPECT_EQ(parsed(":8080").port, 8080);
    EXPECT_EQ(parsed("443").target, Target::LocalPort);
    EXPECT_EQ(parsed("remote:443").target, Target::RemotePort);
    EXPECT_TRUE(parsed("listening").listening);
    EXPECT_EQ(parsed("/no/such file").target, Target::Path);
    EXPECT_EQ(parsed(R"(C:\no\such file)").target, Target::Path);
    EXPECT_EQ(parsed("sqlite").target, Target::Text);
    EXPECT_EQ(parsed("10.0.0.1:80").target, Target::Text);
    for (const auto* bad : {"", "  ", ":", ":0", "65536", "remote:", "remote:x"}) {
        EXPECT_FALSE(mon::parse_resource_target(bad)) << bad;
    }
    EXPECT_EQ(mon::parse_use_kinds("file,socket").value_or(0),
              use_mask({UseKind::File, UseKind::Socket}));
    EXPECT_FALSE(mon::parse_use_kinds("file,"));
    EXPECT_FALSE(mon::parse_use_kinds("files"));
}

TEST(ResourceMatchTest, RefusesSearchesWithoutATargetOrWithContradictions) {
    EXPECT_FALSE(validate({}));
    EXPECT_FALSE(validate({.target = Target::Text}));
    EXPECT_FALSE(validate({.target = Target::LocalPort}));
    EXPECT_FALSE(validate({.target = Target::LocalPort, .port = 1, .kinds = use_mask({UseKind::File})}));
    EXPECT_FALSE(validate({.pid = 1, .max_rows = 0}));
    EXPECT_FALSE(validate({.pid = 1, .time_limit = 0ms}));
    EXPECT_FALSE(validate({.pid = 1, .kinds = 0}));
    EXPECT_TRUE(validate({.pid = 1}));
    EXPECT_TRUE(validate({.listening = true}));
    EXPECT_TRUE(validate({.kinds = use_mask({UseKind::Socket})}));
}

TEST(ResourceMatchTest, SaysWhenAFileHasNoName) {
    ResourceUses uses;
    uses.rows.push_back({.pid = 7, .kind = UseKind::File});
    const auto table = mon::make_use_table(uses, true);
    ASSERT_EQ(table.rows.size(), 1u);
    EXPECT_TRUE(std::ranges::contains(table.rows[0], "(no name)"));
}

TEST(ResourceMatchTest, MatchesFilesFoldersAndText) {
    const ResourceMatcher file{{.target = Target::Path, .text = "x"}, {"/data/log"}, false, false};
    EXPECT_TRUE(file.name(UseKind::File, "/data/log"));
    EXPECT_TRUE(file.name(UseKind::File, "/data/log (deleted)"));
    EXPECT_FALSE(file.name(UseKind::File, "/data/log/a"));
    EXPECT_FALSE(file.name(UseKind::File, "/data/LOG"));
    EXPECT_FALSE(file.name(UseKind::File, ""));

    const ResourceMatcher folder{{.target = Target::Path, .text = "x"}, {"/data/"}, true, false};
    EXPECT_TRUE(folder.name(UseKind::WorkingFolder, "/data"));
    EXPECT_TRUE(folder.name(UseKind::File, "/data/log/a"));
    EXPECT_FALSE(folder.name(UseKind::File, "/database"));
    const ResourceMatcher root{{.target = Target::Path, .text = "x"}, {"/"}, true, false};
    EXPECT_TRUE(root.name(UseKind::File, "/etc/passwd"));
    EXPECT_FALSE(root.name(UseKind::Pipe, "pipe:[7]"));

    const ResourceMatcher drive{{.target = Target::Path, .text = "x"}, {R"(D:\)"}, true, true};
    EXPECT_TRUE(drive.name(UseKind::File, R"(d:\a.txt)"));
    EXPECT_TRUE(drive.name(UseKind::Folder, R"(D:\)"));
    EXPECT_FALSE(drive.name(UseKind::File, R"(C:\a.txt)"));

    const ResourceMatcher text{
        {.target = Target::Text, .text = "SQL", .kinds = use_mask({UseKind::File})}, {}, false, false};
    EXPECT_TRUE(text.name(UseKind::File, "/var/mysql.db"));
    EXPECT_FALSE(text.name(UseKind::Mapped, "/var/mysql.db")) << "Only files were asked for";
    EXPECT_FALSE(text.wants_sockets());
}

TEST(ResourceMatchTest, MatchesPortsOnTheRightSide) {
    const ProcessSocketEntry client{.local_endpoint = "[::1]:50000", .remote_endpoint = "[::1]:443",
                                    .state = "ESTABLISHED"};
    const ResourceMatcher local{{.target = Target::LocalPort, .port = 443}, {}, false, false};
    const ResourceMatcher remote{{.target = Target::RemotePort, .port = 443}, {}, false, false};
    EXPECT_FALSE(local.socket(client));
    EXPECT_TRUE(remote.socket(client));
    EXPECT_FALSE(local.wants_names());
    EXPECT_FALSE(local.socket({.protocol = SocketProtocol::Unix, .local_endpoint = "/run/a:443"}));

    const ResourceMatcher listening{{.listening = true}, {}, false, false};
    EXPECT_FALSE(listening.socket(client));
    EXPECT_TRUE(listening.socket({.local_endpoint = "0.0.0.0:1", .state = "LISTEN"}));
    EXPECT_TRUE(listening.socket({.protocol = SocketProtocol::Udp4, .local_endpoint = "0.0.0.0:53",
                                  .state = "UNCONNECTED"}));
    EXPECT_FALSE(listening.socket({.protocol = SocketProtocol::Unix, .state = "UNCONNECTED"}));

    EXPECT_EQ(endpoint_port("1.2.3.4:80"), 80);
    EXPECT_EQ(endpoint_port("*:*"), std::nullopt);
    EXPECT_EQ(endpoint_port("<unnamed>"), std::nullopt);
    EXPECT_EQ(endpoint_port("a:70000"), std::nullopt);
}

TEST(ResourceMatchTest, ReadsLinuxTables) {
    const auto files = parse_linux_mapped_files(
        "1000-2000 r-xp 00000000 08:01 12                 /usr/lib/a b.so\n"
        "2000-3000 r--p 00001000 08:01 12                 /usr/lib/a b.so\n"
        "3000-4000 rw-p 00000000 00:00 0                  [heap]\n"
        "4000-5000 rw-p 00000000 00:00 0 \n"
        "5000-6000 r--s 00000000 00:01 9                  /memfd:x (deleted)\n");
    EXPECT_EQ(files, (std::vector<std::string>{"/usr/lib/a b.so", "/memfd:x (deleted)"}));

    EXPECT_TRUE(is_linux_kernel_thread("2 (kthreadd) S 0 0 0 0 -1 2129984 0 0"));
    EXPECT_TRUE(is_linux_kernel_thread("9 (a) b) S 2 0 0 0 -1 69238880 0 0"));
    EXPECT_FALSE(is_linux_kernel_thread("10 (bash) S 1 10 10 34816 10 4194304 0 0"));
    EXPECT_FALSE(is_linux_kernel_thread("10 (bash) S 1"));
    EXPECT_FALSE(is_linux_kernel_thread(""));

    constexpr std::string_view kTcp =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 77 1\n"
        "   1: 0100007F:1F90 0100007F:C350 06 00000000:00000000 03:00001000 00000000     0        0 0 3\n";
    EXPECT_EQ(parse_linux_proc_net_inet(kTcp, SocketProtocol::Tcp4).size(), 1u);
    const auto all = parse_linux_proc_net_inet(kTcp, SocketProtocol::Tcp4, true);
    ASSERT_EQ(all.size(), 2u);
    EXPECT_EQ(all[0].uid, 1000u);
    EXPECT_EQ(all[1].state, "TIME_WAIT");
    EXPECT_EQ(all[1].inode, 0u);

    const auto local = parse_linux_proc_net_unix(
        "Num       RefCount Protocol Flags    Type St Inode Path\n"
        "0000000000000000: 00000002 00000000 00010000 0001 01 88 /run/my app/x.sock\n");
    ASSERT_EQ(local.size(), 1u);
    EXPECT_EQ(local[0].local_endpoint, "/run/my app/x.sock");
}

#if defined(__linux__) || defined(_WIN32)

TEST(ResourceSearchTest, FindsAnOpenFileByPathFolderAndText) {
    const peelf_test::ScopedTempDir dir{"peelf_who"};
    const auto path = dir.path() / u8"wanted file \u00e9.txt";
    std::ofstream writer{path};
    std::ofstream{dir / "other.txt"} << "closed again";
    writer << "x" << std::flush;

    const auto by_path = search({.target = Target::Path, .text = utf8(path)});
    const auto rows = own(by_path);
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].kind, UseKind::File);
    EXPECT_EQ(rows[0].access.contains("write"), true) << rows[0].access;
    EXPECT_TRUE(rows[0].handle);
    EXPECT_TRUE(rows[0].creation);
    EXPECT_FALSE(rows[0].process.empty());
    EXPECT_FALSE(rows[0].owner.empty());
    EXPECT_FALSE(rows[0].owner.starts_with("S-1-")) << rows[0].owner;
#ifdef __linux__
    if (::getuid() == 0) {
        EXPECT_EQ(rows[0].owner, "root");
    }
#endif
    EXPECT_TRUE(rows[0].target.ends_with(utf8(path.filename()))) << rows[0].target;
    EXPECT_FALSE(by_path.path_missing);
    EXPECT_GT(by_path.processes, 0u);
    EXPECT_FALSE(by_path.timed_out);

    const auto relative = std::filesystem::relative(path);
    if (!relative.empty()) {
        EXPECT_EQ(own(search({.target = Target::Path, .text = utf8(relative)})).size(), 1u);
    }
    EXPECT_EQ(own(search({.target = Target::Path, .text = utf8(dir / "")})).size(), 1u);
    EXPECT_EQ(own(search({.target = Target::Text, .text = "WANTED FILE"})).size(), 1u);
    EXPECT_TRUE(own(search({.target = Target::Path, .text = utf8(dir / "other.txt")})).empty());
    EXPECT_TRUE(own(search({.target = Target::Path, .text = utf8(path),
                            .kinds = use_mask({UseKind::Mapped})})).empty());

    const auto missing = search({.target = Target::Path, .text = utf8(dir / "none")});
    EXPECT_TRUE(missing.path_missing);
    EXPECT_TRUE(own(missing).empty());
    writer.close();
    EXPECT_TRUE(own(search({.target = Target::Path, .text = utf8(path)})).empty());
}

TEST(ResourceSearchTest, FindsTheProgramAndItsLibraries) {
    const auto pid = current_process_id();
    const auto all = search({.pid = pid});
    const auto count = [&](UseKind kind) {
        return std::ranges::count(all.rows, kind, &ResourceUse::kind);
    };
    EXPECT_EQ(count(UseKind::Program), 1);
    EXPECT_GT(count(UseKind::Mapped), 0);
    EXPECT_TRUE(std::ranges::all_of(all.rows, [&](const auto& row) { return row.pid == pid; }));
    EXPECT_TRUE(all.complete()) << mon::gap_text(all);
    const auto program = std::ranges::find(all.rows, UseKind::Program, &ResourceUse::kind);
    ASSERT_NE(program, all.rows.end());
    const auto found = own(search({.target = Target::Path, .text = program->target}));
    EXPECT_TRUE(std::ranges::contains(found, UseKind::Program, &ResourceUse::kind));

    const auto few = search({.pid = pid, .max_rows = 1});
    EXPECT_EQ(few.rows.size(), 1u);
    EXPECT_TRUE(few.rows_capped);
    EXPECT_FALSE(few.complete());
    EXPECT_FALSE(create_native_process_observer()->find_uses({.pid = 0x7ffffff1}, {}));
}

TEST(ResourceSearchTest, FindsBothEndsOfAConnection) {
    const Connection connection;
    const auto local = own(search({.target = Target::LocalPort, .port = connection.port}));
    ASSERT_EQ(local.size(), 2u);
    EXPECT_EQ(local[0].state, "LISTEN");
    EXPECT_EQ(local[1].state, "ESTABLISHED");
    EXPECT_EQ(local[0].type, "tcp");
    EXPECT_EQ(local[0].target, std::format("127.0.0.1:{}", connection.port));

    const auto remote = own(search({.target = Target::RemotePort, .port = connection.port}));
    ASSERT_EQ(remote.size(), 1u);
    EXPECT_EQ(remote[0].remote, std::format("127.0.0.1:{}", connection.port));

    const auto listening = own(search({.pid = current_process_id(), .listening = true}));
    EXPECT_TRUE(std::ranges::contains(listening, local[0].target, &ResourceUse::target));
}

TEST(ResourceSearchTest, StopsWhenAsked) {
    std::stop_source stop;
    stop.request_stop();
    EXPECT_FALSE(create_native_process_observer()->find_uses({.listening = true}, stop.get_token()));
}

TEST(ResourceSearchTest, TheCommandAndScriptsFindThisProcess) {
    const Connection connection;
    const auto port = std::format(":{}", connection.port);
    const auto pid = std::to_string(current_process_id());
    const auto json = command({"who", port, "--format", "json"});
    EXPECT_TRUE(json.code == 0 || json.code == 3) << json.errors;
    EXPECT_TRUE(json.out.contains(std::format("\"pid\":\"{}\"", pid))) << json.out;
    EXPECT_TRUE(json.out.contains("\"state\":\"LISTEN\""));
    const auto plain = command({"who", "--port", port.substr(1), "--pid", pid});
    EXPECT_EQ(plain.code, 0) << plain.errors;
    EXPECT_FALSE(plain.out.contains("access")) << "An empty column";
    EXPECT_TRUE(plain.errors.contains("2 uses in 1 process")) << plain.errors;

    const auto source = mon::open_source(mon::LocalSource{});
    ASSERT_TRUE(source);
    ScriptContext context{.allow_mutations = false, .monitor = source->get()};
    const auto script = execute_lua_script(
        std::format("local r = monitor.who('{}', {{pid = {}, listening = true}}) "
                    "assert(#r.rows == 1 and r.rows[1].state == 'LISTEN' and r.complete) "
                    "assert(not pcall(monitor.who)) "
                    "assert(not pcall(monitor.who, 'x', {{colour = 1}}))", port, pid),
        context);
    EXPECT_TRUE(script.ok) << script.error_message;
}

#endif

#if defined(__linux__)

TEST(ResourceSearchTest, LinuxFindsLinksDeletedAndMappedFilesAndOtherProcesses) {
    const peelf_test::ScopedTempDir dir{"peelf_who"};
    const auto path = dir / "data";
    std::ofstream{path} << "content";
    std::filesystem::create_hard_link(path, dir / "second name");
    std::filesystem::create_symlink(path, dir / "symlink");
    const int file = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    ASSERT_GE(file, 0);
    void* memory = ::mmap(nullptr, 7, PROT_READ, MAP_PRIVATE, file, 0);
    ASSERT_NE(memory, MAP_FAILED);

    const pid_t child = ::fork();
    if (child == 0) {
        ::pause();
        ::_exit(0);
    }
    ASSERT_GT(child, 0);
    auto uses = search({.target = Target::Path, .text = path.string()});
    std::erase_if(uses.rows, [](const auto& use) { return use.kind != UseKind::File; });
    ASSERT_EQ(uses.rows.size(), 2u);
    EXPECT_TRUE(std::ranges::contains(uses.rows, static_cast<ProcessId>(child), &ResourceUse::pid));
    EXPECT_EQ(uses.rows[0].access, "read");
    ::kill(child, SIGKILL);
    ::waitpid(child, nullptr, 0);

    EXPECT_EQ(own(search({.target = Target::Path, .text = (dir / "symlink").string()})).size(), 2u);
    const auto linked = own(search({.target = Target::Path, .text = (dir / "second name").string()}));
    ASSERT_EQ(linked.size(), 1u) << "The same file under another name";
    EXPECT_EQ(linked[0].target, std::filesystem::canonical(path).string());

    std::filesystem::remove(path);
    const auto deleted = search({.target = Target::Path, .text = path.string()});
    EXPECT_TRUE(deleted.path_missing);
    ASSERT_EQ(own(deleted).size(), 2u) << "The open file and its mapping";
    EXPECT_TRUE(own(deleted)[0].target.ends_with(" (deleted)"));
    ::munmap(memory, 7);
    ::close(file);
}

TEST(ResourceSearchTest, LinuxFindsAnOpenFolder) {
    const peelf_test::ScopedTempDir dir{"peelf_who"};
    const auto path = std::filesystem::canonical(dir / "");
    const int folder = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    ASSERT_GE(folder, 0);
    const auto rows = own(search({.target = Target::Path, .text = path.string()}));
    ASSERT_EQ(rows.size(), 1u);
    EXPECT_EQ(rows[0].kind, UseKind::Folder);
    const auto only = own(search({.target = Target::Path, .text = path.string(),
                                  .kinds = use_mask({UseKind::Folder})}));
    EXPECT_EQ(only.size(), 1u);
    ::close(folder);
}

#endif

#ifdef _WIN32

TEST(ResourceSearchTest, WindowsNamesRegistryKeysAndDoesNotHangOnABusyFolder) {
    HKEY key = nullptr;
    ASSERT_EQ(::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft", 0, KEY_READ, &key),
              ERROR_SUCCESS);
    const auto keys = own(search({.target = Target::Text, .text = "HKLM\\SOFTWARE\\Microsoft",
                                  .pid = current_process_id(),
                                  .kinds = use_mask({UseKind::RegistryKey})}));
    EXPECT_FALSE(keys.empty());
    ::RegCloseKey(key);

    // A pending synchronous call holds the file's lock, and its name can wait for that lock.
    const peelf_test::ScopedTempDir dir{"peelf_who"};
    const HANDLE folder = ::CreateFileW((dir / "").c_str(), FILE_LIST_DIRECTORY,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    ASSERT_NE(folder, INVALID_HANDLE_VALUE);
    std::jthread waiting{[&] {
        std::vector<DWORD> buffer(256);
        DWORD size = 0;
        ::ReadDirectoryChangesW(folder, buffer.data(), 1024, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME,
                                &size, nullptr, nullptr);
    }};
    std::this_thread::sleep_for(200ms);
    const auto begin = std::chrono::steady_clock::now();
    const auto uses = search({.target = Target::Text, .text = "nothing has this name",
                              .pid = current_process_id()});
    EXPECT_LT(std::chrono::steady_clock::now() - begin, 8s);
    EXPECT_TRUE(uses.rows.empty());
    std::ofstream{dir / "wake"} << "x";
    waiting.join();
    ::CloseHandle(folder);
}

#endif

TEST(ResourceSearchTest, AHangingSearchReturnsAndKeepsItsPlace) {
    class Hanging final : public IProcessObserver {
    public:
        std::mutex mutex{};
        std::condition_variable changed{};
        bool hold{true};
        Result<CounterFrame> collect(const SampleRequest&, std::stop_token) override {
            return make_error("unused");
        }
        Result<ProcessDetail> detail(const DetailRequest&, std::stop_token) override {
            return make_error("unused");
        }
        Result<ResourceUses> find_uses(const ResourceQuery&, std::stop_token) override {
            std::unique_lock lock(mutex);
            changed.wait(lock, [&] { return !hold; });
            return ResourceUses{.processes = 3};
        }
    };
    auto observer = std::make_unique<Hanging>();
    auto* hanging = observer.get();
    ProcessSampler sampler(std::move(observer));
    std::stop_source stop;
    std::jthread cancel{[&] {
        std::this_thread::sleep_for(50ms);
        stop.request_stop();
    }};
    const auto cancelled = sampler.find_uses({.listening = true}, stop.get_token());
    ASSERT_FALSE(cancelled);
    EXPECT_EQ(cancelled.error().message, "process.cancelled");
    const auto busy = sampler.find_uses({.listening = true});
    ASSERT_FALSE(busy);
    EXPECT_EQ(busy.error().message, "process.detail_busy");
    {
        const std::lock_guard lock(hanging->mutex);
        hanging->hold = false;
    }
    hanging->changed.notify_all();
    for (int i = 0; i < 500; ++i) {
        if (const auto done = sampler.find_uses({.listening = true})) {
            EXPECT_EQ(done->processes, 3u);
            return;
        }
        std::this_thread::sleep_for(10ms);
    }
    FAIL() << "The place was never free again";
}

TEST(ResourceSearchTest, TheTerminalShowsUsersAndInspectsOne) {
    const auto source = std::make_shared<FixedSource>();
    viewer::tui::Dashboard dashboard{source, *mon::find_layout("overview"), 1s};
    const auto press = [&](viewer::tui::Key key, std::string text = {}) {
        EXPECT_TRUE(dashboard.handle({key, std::move(text)}));
    };
    const auto screen = [&] {
        std::string out;
        for (const auto& line : dashboard.render({30, 160}).lines) { out += line + '\n'; }
        return out;
    };
    const auto wait = [&](std::string_view text) {
        for (int i = 0; i < 500 && !screen().contains(text); ++i) {
            dashboard.poll();
            std::this_thread::sleep_for(5ms);
        }
        return screen();
    };
    wait("busy");
    press(viewer::tui::Key::Text, "f");
    for (const char ch : std::string_view{":80"}) { press(viewer::tui::Key::Text, std::string(1, ch)); }
    EXPECT_TRUE(screen().contains("Who uses: :80_"));
    press(viewer::tui::Key::Enter);
    const auto shown = wait("2 uses");
    EXPECT_EQ(source->last.port, 80);
    EXPECT_TRUE(shown.contains("0.0.0.0:80")) << shown;
    EXPECT_TRUE(shown.contains("2 processes could not be read")) << shown;
    EXPECT_FALSE(shown.contains('\x1b'));

    // The second row names no process, so it cannot be inspected.
    press(viewer::tui::Key::Down);
    press(viewer::tui::Key::Enter);
    EXPECT_TRUE(screen().contains("does not say which process"));
    press(viewer::tui::Key::Home);
    press(viewer::tui::Key::Enter);
    ASSERT_TRUE(dashboard.session().selected());
    EXPECT_EQ(dashboard.session().selected()->pid, 10u);
    EXPECT_TRUE(screen().contains("PID 10")) << screen();
    EXPECT_FALSE(screen().contains("Who uses"));
}

TEST(ResourceSearchTest, CommandsRefuseBadRequestsAndReportPartialResults) {
    for (const auto& args : std::vector<std::vector<std::string_view>>{
             {"who"}, {"who", ":0"}, {"who", "a", "--text", "b"}, {"who", "a", "--replay", "x"},
             {"who", "a", "--kind", "shoe"}, {"who", "--pid", "x"}, {"who", "a", "b"},
             {"who", ":80", "--kind", "file"}, {"who", "a", "--format", "xml"}, {"ps", "--listening"}}) {
        const auto result = command(args);
        EXPECT_EQ(result.code, 2) << args.back() << result.errors;
        EXPECT_TRUE(result.out.empty());
        EXPECT_FALSE(result.errors.empty());
    }
    FixedSource source;
    std::ostringstream out, errors;
    EXPECT_EQ(mon::run_find_uses(source, {.listening = true}, monitoring::OutputFormat::Text, out,
                                 errors, {}),
              mon::Outcome::Partial);
    EXPECT_TRUE(out.str().contains("unknown")) << out.str();
    EXPECT_FALSE(out.str().contains('\x1b'));
    EXPECT_TRUE(errors.str().contains("may use it too")) << errors.str();
}

TEST(ResourceSearchTest, ARecordingNeverAsksThisMachine) {
    ProcessRecording recording{1s};
    ASSERT_TRUE(recording.append(
        {std::make_shared<SampleFrame>(monitoring_test::sample(monitoring_test::counters()))}));
    monitoring::ReplaySource replay{std::move(recording), "lab"};
    IFrameSource& source = replay;
    const auto uses = source.find_uses({.listening = true});
    ASSERT_FALSE(uses);
    EXPECT_EQ(uses.error().message, "process.not_captured");
}
