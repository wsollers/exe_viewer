#include <peelf/runtime/processes/common/process_internals.hpp>
#include <peelf/runtime/dumps/crash_dump.hpp>
#include <peelf/runtime/gdb/gdb_remote.hpp>

#if defined(_WIN32)

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include "handle_table.hpp"

#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>
#include <vector>

namespace peelf {
namespace {

constexpr std::size_t kMaxWin32HandlesPerProcess = 4096;
using win32::ScopedHandle;

class ScopedLocalMem {
public:
    ScopedLocalMem() noexcept = default;
    explicit ScopedLocalMem(HLOCAL ptr) noexcept : ptr_(ptr) {}
    ~ScopedLocalMem() noexcept { reset(); }
    ScopedLocalMem(const ScopedLocalMem&) = delete;
    ScopedLocalMem& operator=(const ScopedLocalMem&) = delete;
    ScopedLocalMem(ScopedLocalMem&& other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}
    ScopedLocalMem& operator=(ScopedLocalMem&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.ptr_, nullptr));
        }
        return *this;
    }
    void reset(HLOCAL next = nullptr) noexcept {
        if (ptr_ != nullptr) {
            ::LocalFree(ptr_);
        }
        ptr_ = next;
    }

private:
    HLOCAL ptr_{nullptr};
};

[[nodiscard]] std::string wide_to_utf8_len(const wchar_t* text, int length) {
    return length > 0 ? win32::to_utf8(text, static_cast<std::size_t>(length)) : std::string{};
}

[[nodiscard]] std::string wide_to_utf8_z(const wchar_t* wstr) {
    if (wstr == nullptr || *wstr == L'\0') {
        return {};
    }
    return wide_to_utf8_len(wstr, static_cast<int>(::wcslen(wstr)));
}

}  // namespace

ProcessInternalsSnapshot inspect_process_internals(IProcessSession& session, InternalsSelection selection) {
    if (session.is_crash_dump()) {
        if (const auto* dump = dynamic_cast<const ICrashDumpSession*>(&session)) {
            return dump->crash_internals();
        }
        ProcessInternalsSnapshot snap{};
        snap.handles.status = SubsystemStatus::unavailable("crash_dump", "No handle stream in crash dump");
        snap.sockets.status = SubsystemStatus::unavailable("crash_dump", "Live sockets not captured in crash dump");
        snap.security.status = SubsystemStatus::unavailable("crash_dump", "Live token/seccomp not captured in crash dump");
        return snap;
    }
    if (const auto* remote = dynamic_cast<const IGdbRemoteSession*>(&session); remote != nullptr) {
        return remote->process_internals();
    }

    ProcessInternalsSnapshot snap{};
    const DWORD pid = static_cast<DWORD>(session.pid());

    ScopedHandle proc_query(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (selection != InternalsSelection::Endpoints) {
        ScopedHandle proc_dup(::OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION,
                                            FALSE,
                                            pid));
        if (proc_query.valid()) {
            DWORD hcount = 0;
            if (::GetProcessHandleCount(proc_query.h, &hcount) != FALSE) {
                snap.total_os_handle_count = static_cast<std::uint32_t>(hcount);
            }
        }

        // 1. Open Handles (NtQuerySystemInformation(SystemExtendedHandleInformation))
        const auto table = win32::SystemHandleTable::read();
        if (!table) {
            snap.handles.status = SubsystemStatus::unavailable(
                "SystemExtendedHandleInformation", "NtQuerySystemInformation failed");
        } else {
            std::vector<ProcessHandleEntry> entries;
            bool capped = false;
            for (const auto& raw : table->handles()) {
                if (raw.pid != static_cast<ULONG_PTR>(pid)) {
                    continue;
                }
                if (entries.size() >= kMaxWin32HandlesPerProcess) {
                    capped = true;
                    break;
                }
                ProcessHandleEntry entry{};
                entry.handle_or_fd = static_cast<std::uint64_t>(raw.value);
                entry.access_or_flags = std::format("0x{:08X}", static_cast<std::uint32_t>(raw.access));
                if (proc_dup.valid()) {
                    if (const auto copy = win32::duplicate(proc_dup.h, raw); copy.valid()) {
                        win32::describe_object(copy.h, entry);
                    }
                }
                if (entry.type_name.empty()) {
                    entry.type_name = "Type#" + std::to_string(raw.type_index);
                }
                entries.push_back(std::move(entry));
            }
            const std::size_t h_count = entries.size();
            snap.handles.value = std::move(entries);
            if (!proc_dup.valid() || capped) {
                snap.handles.status = SubsystemStatus::partial(
                    "SystemExtendedHandleInformation",
                    std::to_string(h_count) +
                        " handles enumerated (PROCESS_DUP_HANDLE restricted or capped)");
            } else {
                snap.handles.status = SubsystemStatus::available(
                    "SystemExtendedHandleInformation",
                    std::to_string(h_count) + " handles inspected");
            }
        }
    }
    if (selection == InternalsSelection::Objects) { return snap; }

    // 2. Network Sockets (iphlpapi.dll GetExtendedTcpTable / GetExtendedUdpTable)
    {
        auto found = win32::read_sockets();
        if (!found.available) {
            snap.sockets.status = SubsystemStatus::unavailable(
                "iphlpapi", "GetExtendedTcpTable/GetExtendedUdpTable unavailable");
        } else {
            const auto tables = found.tables;
            std::vector<ProcessSocketEntry> socks;
            for (auto& [owner, socket] : found.sockets) {
                if (owner == pid) {
                    socks.push_back(std::move(socket));
                }
            }
            const std::size_t s_count = socks.size();
            if (!tables) {
                snap.sockets.status = SubsystemStatus::unavailable("iphlpapi", "No endpoint tables readable");
            } else {
                snap.sockets.value = std::move(socks);
                snap.sockets.status = tables == 4
                    ? SubsystemStatus::available("iphlpapi", std::to_string(s_count) + " TCP/UDP endpoints")
                    : SubsystemStatus::partial("iphlpapi", std::to_string(tables) + " of 4 endpoint tables");
            }
        }
    }

    if (selection != InternalsSelection::All) { return snap; }

    // 3. Security Token, Integrity, Privileges & Mitigations
    if (!proc_query.valid()) {
        snap.security.status = SubsystemStatus::unavailable(
            "OpenProcess", "PROCESS_QUERY_LIMITED_INFORMATION denied");
    } else {
        ProcessSecurityProfile prof{};
        HANDLE raw_tok = nullptr;
        const bool has_token = (::OpenProcessToken(proc_query.h, TOKEN_QUERY, &raw_tok) != FALSE);
        ScopedHandle tok(raw_tok);

        if (tok.valid()) {
            // TokenUser
            DWORD len = 0;
            (void)::GetTokenInformation(tok.h, TokenUser, nullptr, 0, &len);
            if (len > 0) {
                std::vector<std::uint8_t> buf(len);
                if (::GetTokenInformation(tok.h, TokenUser, buf.data(), len, &len) != FALSE) {
                    const auto* tu = reinterpret_cast<const TOKEN_USER*>(buf.data());
                    LPWSTR sid_str = nullptr;
                    std::string sid_utf8;
                    if (::ConvertSidToStringSidW(tu->User.Sid, &sid_str) != FALSE && sid_str != nullptr) {
                        const ScopedLocalMem sid_guard(sid_str);
                        sid_utf8 = wide_to_utf8_z(sid_str);
                    }
                    std::array<wchar_t, 256> name_buf{};
                    std::array<wchar_t, 256> dom_buf{};
                    DWORD name_cch = static_cast<DWORD>(name_buf.size());
                    DWORD dom_cch = static_cast<DWORD>(dom_buf.size());
                    SID_NAME_USE use = SidTypeUnknown;
                    if (::LookupAccountSidW(nullptr,
                                            tu->User.Sid,
                                            name_buf.data(),
                                            &name_cch,
                                            dom_buf.data(),
                                            &dom_cch,
                                            &use) != FALSE) {
                        prof.user_summary = wide_to_utf8_z(dom_buf.data()) + "\\" +
                                            wide_to_utf8_z(name_buf.data()) + " (" + sid_utf8 + ")";
                    } else {
                        prof.user_summary = sid_utf8;
                    }
                }
            }

            // TokenIntegrityLevel
            len = 0;
            (void)::GetTokenInformation(tok.h, TokenIntegrityLevel, nullptr, 0, &len);
            if (len > 0) {
                std::vector<std::uint8_t> buf(len);
                if (::GetTokenInformation(tok.h, TokenIntegrityLevel, buf.data(), len, &len) != FALSE) {
                    const auto* til = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(buf.data());
                    const UCHAR count = *::GetSidSubAuthorityCount(til->Label.Sid);
                    if (count > 0) {
                        const DWORD rid = *::GetSidSubAuthority(til->Label.Sid, count - 1u);
                        if (rid < SECURITY_MANDATORY_LOW_RID) {
                            prof.integrity_or_lsm_label = "Untrusted";
                        } else if (rid < SECURITY_MANDATORY_MEDIUM_RID) {
                            prof.integrity_or_lsm_label = "Low";
                        } else if (rid < SECURITY_MANDATORY_HIGH_RID) {
                            prof.integrity_or_lsm_label = "Medium";
                        } else if (rid < SECURITY_MANDATORY_SYSTEM_RID) {
                            prof.integrity_or_lsm_label = "High";
                        } else {
                            prof.integrity_or_lsm_label = "System";
                        }
                    }
                }
            }

            // TokenElevation
            TOKEN_ELEVATION elev{};
            len = sizeof(elev);
            if (::GetTokenInformation(tok.h, TokenElevation, &elev, sizeof(elev), &len) != FALSE) {
                prof.is_elevated = (elev.TokenIsElevated != 0);
            }

            // TokenPrivileges
            len = 0;
            (void)::GetTokenInformation(tok.h, TokenPrivileges, nullptr, 0, &len);
            if (len > 0) {
                std::vector<std::uint8_t> buf(len);
                if (::GetTokenInformation(tok.h, TokenPrivileges, buf.data(), len, &len) != FALSE) {
                    const auto* privs = reinterpret_cast<const TOKEN_PRIVILEGES*>(buf.data());
                    for (DWORD i = 0; i < privs->PrivilegeCount; ++i) {
                        LUID luid = privs->Privileges[i].Luid;
                        const DWORD attr = privs->Privileges[i].Attributes;
                        std::array<wchar_t, 256> pbuf{};
                        DWORD pcch = static_cast<DWORD>(pbuf.size());
                        if (::LookupPrivilegeNameW(nullptr, &luid, pbuf.data(), &pcch) != FALSE) {
                            prof.capabilities.push_back(SecurityCapabilityEntry{
                                .name = wide_to_utf8_len(pbuf.data(), static_cast<int>(pcch)),
                                .id = static_cast<std::uint32_t>(luid.LowPart),
                                .effective = (attr & SE_PRIVILEGE_ENABLED) != 0,
                                .permitted = true,
                                .inheritable = (attr & SE_PRIVILEGE_ENABLED_BY_DEFAULT) != 0,
                            });
                        }
                    }
                }
            }
        }

        // Process Mitigations
        PROCESS_MITIGATION_DEP_POLICY dep{};
        if (::GetProcessMitigationPolicy(proc_query.h, ProcessDEPPolicy, &dep, sizeof(dep)) != FALSE) {
            prof.mitigations.push_back(ProcessMitigationEntry{
                .policy = "DEP",
                .state = dep.Enable ? (dep.Permanent ? "Enabled (Permanent)" : "Enabled") : "Disabled",
                .enabled = (dep.Enable != 0),
                .detail = "Data Execution Prevention",
            });
        }
        PROCESS_MITIGATION_ASLR_POLICY aslr{};
        if (::GetProcessMitigationPolicy(proc_query.h, ProcessASLRPolicy, &aslr, sizeof(aslr)) != FALSE) {
            const bool on = aslr.EnableBottomUpRandomization || aslr.EnableHighEntropy;
            prof.mitigations.push_back(ProcessMitigationEntry{
                .policy = "ASLR",
                .state = aslr.EnableHighEntropy ? "High-Entropy ASLR"
                                                : (on ? "Bottom-Up ASLR" : "Disabled"),
                .enabled = on,
                .detail = aslr.EnableForceRelocateImages ? "Force-relocate images" : "Standard relocation",
            });
        }
        PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY cfg{};
        if (::GetProcessMitigationPolicy(
                proc_query.h, ProcessControlFlowGuardPolicy, &cfg, sizeof(cfg)) != FALSE) {
            prof.mitigations.push_back(ProcessMitigationEntry{
                .policy = "CFG",
                .state = cfg.EnableControlFlowGuard ? "Enabled" : "Disabled",
                .enabled = (cfg.EnableControlFlowGuard != 0),
                .detail = cfg.StrictMode ? "Strict Control Flow Guard" : "Control Flow Guard",
            });
        }
        PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dyncode{};
        if (::GetProcessMitigationPolicy(
                proc_query.h, ProcessDynamicCodePolicy, &dyncode, sizeof(dyncode)) != FALSE) {
            prof.mitigations.push_back(ProcessMitigationEntry{
                .policy = "DynamicCode",
                .state = dyncode.ProhibitDynamicCode ? "Prohibited (ACG)" : "Allowed",
                .enabled = (dyncode.ProhibitDynamicCode != 0),
                .detail = "Arbitrary Code Guard",
            });
        }
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY ext{};
        if (::GetProcessMitigationPolicy(
                proc_query.h, ProcessExtensionPointDisablePolicy, &ext, sizeof(ext)) != FALSE) {
            prof.mitigations.push_back(ProcessMitigationEntry{
                .policy = "ExtensionPointDisable",
                .state = ext.DisableExtensionPoints ? "Disabled (Hardened)" : "Allowed",
                .enabled = (ext.DisableExtensionPoints != 0),
                .detail = "AppInit_DLLs / global hooks",
            });
        }
        PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY sig{};
        if (::GetProcessMitigationPolicy(
                proc_query.h, ProcessSignaturePolicy, &sig, sizeof(sig)) != FALSE) {
            const bool on = sig.MicrosoftSignedOnly || sig.StoreSignedOnly;
            prof.mitigations.push_back(ProcessMitigationEntry{
                .policy = "BinarySignature",
                .state = sig.MicrosoftSignedOnly ? "Microsoft Signed Only"
                                                 : (sig.StoreSignedOnly ? "Store Signed Only" : "Unrestricted"),
                .enabled = on,
                .detail = "DLL code-signing policy",
            });
        }
        PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY shc{};
        if (::GetProcessMitigationPolicy(
                proc_query.h, ProcessStrictHandleCheckPolicy, &shc, sizeof(shc)) != FALSE) {
            prof.mitigations.push_back(ProcessMitigationEntry{
                .policy = "StrictHandleCheck",
                .state = shc.RaiseExceptionOnInvalidHandleReference ? "Strict" : "Standard",
                .enabled = (shc.RaiseExceptionOnInvalidHandleReference != 0),
                .detail = "Invalid handle exception enforcement",
            });
        }
        PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY scd{};
        if (::GetProcessMitigationPolicy(
                proc_query.h, ProcessSystemCallDisablePolicy, &scd, sizeof(scd)) != FALSE) {
            prof.mitigations.push_back(ProcessMitigationEntry{
                .policy = "SystemCallDisable",
                .state = scd.DisallowWin32kSystemCalls ? "Win32k Disallowed" : "Allowed",
                .enabled = (scd.DisallowWin32kSystemCalls != 0),
                .detail = "Win32k syscall surface lock",
            });
        }

        snap.security.value = std::move(prof);
        snap.security.status = has_token
            ? SubsystemStatus::available("Token+Mitigations", "Win32 token, integrity, privileges & mitigations read")
            : SubsystemStatus::partial("Mitigations", "OpenProcessToken denied; mitigations read");
    }

    return snap;
}

}  // namespace peelf

#elif !defined(__linux__)

namespace peelf {

ProcessInternalsSnapshot inspect_process_internals(IProcessSession&, InternalsSelection) {
    ProcessInternalsSnapshot snap{};
    snap.handles.status =
        SubsystemStatus::unavailable("unsupported", "process internals unavailable on this OS");
    snap.sockets.status =
        SubsystemStatus::unavailable("unsupported", "socket inspection unavailable on this OS");
    snap.security.status =
        SubsystemStatus::unavailable("unsupported", "security profile unavailable on this OS");
    return snap;
}

}  // namespace peelf

#endif
