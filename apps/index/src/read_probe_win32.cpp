// SPDX-License-Identifier: BSD-2-Clause
#include "database.hpp"

#define NOMINMAX
#include <windows.h>

#include <psapi.h>

#include <chrono>
#include <iostream>

namespace peelf::index {
namespace {
struct Pin {
    HANDLE file;
    explicit Pin(const fs::path& path)
        : file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT, nullptr)) {
        if (file == INVALID_HANDLE_VALUE)
            throw std::runtime_error("cannot pin offline file");
    }
    ~Pin() { CloseHandle(file); }
    Pin(const Pin&) = delete;
    Pin& operator=(const Pin&) = delete;

    void verify(sqlite3* db) const {
        HANDLE main{};
        BY_HANDLE_FILE_INFORMATION a{}, b{};
        if (sqlite3_db_readonly(db, "main") != 1 ||
            sqlite3_file_control(db, "main", SQLITE_FCNTL_WIN32_GET_HANDLE, &main) != SQLITE_OK ||
            !GetFileInformationByHandle(file, &a) || !GetFileInformationByHandle(main, &b) ||
            (a.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
            a.dwVolumeSerialNumber != b.dwVolumeSerialNumber ||
            a.nFileIndexHigh != b.nFileIndexHigh || a.nFileIndexLow != b.nFileIndexLow)
            throw std::runtime_error("unverified read-only handle");
    }
};
} // namespace
} // namespace peelf::index

int wmain(int argc, wchar_t** argv) {
    using namespace peelf::index;
    using namespace std::chrono;
    if (argc != 3 ||
        (std::wstring_view(argv[1]) != L"buffered" && std::wstring_view(argv[1]) != L"mapped")) {
        std::cerr << "usage: peelf-read-probe buffered|mapped DATABASE\n";
        return 2;
    }
    const char* stage = "open";
    try {
        const auto mode =
            std::wstring_view(argv[1]) == L"mapped" ? ValidationIo::mapped : ValidationIo::buffered;
        const fs::path path(argv[2]);
        Pin pin(path);
        microseconds integrity{}, foreign_keys{};
        {
            Database db(path, Database::Open::diagnostic);
            pin.verify(db.get());
            stage = "setup";
            db.read_committed(mode, "read_only_probe", [&] {
                db.exec("BEGIN");
                stage = "integrity";
                const auto start = steady_clock::now();
                db.integrity_check();
                const auto middle = steady_clock::now();
                stage = "foreign_keys";
                db.foreign_key_check();
                const auto end = steady_clock::now();
                integrity = duration_cast<microseconds>(middle - start);
                foreign_keys = duration_cast<microseconds>(end - middle);
                db.exec("ROLLBACK");
                stage = "cleanup";
            });
        }
        stage = "measurement";
        PROCESS_MEMORY_COUNTERS memory{};
        if (!GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory)))
            throw std::runtime_error("working set measurement failed");
        std::cout << R"({"diagnostic":"read_only","check_constraints":false,"integrity_us":)"
                  << integrity.count() << R"(,"foreign_keys_us":)" << foreign_keys.count()
                  << R"(,"peak_working_set_bytes":)" << memory.PeakWorkingSetSize << "}\n";
        return std::cout.flush() ? 0 : 1;
    } catch (const std::exception&) {
        std::cerr << "read-only diagnostic failed at " << stage << '\n';
        return 1;
    }
}
