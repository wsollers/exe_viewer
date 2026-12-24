#ifdef _WIN32
#include "signature_win32.hpp"

#include "win32_text.hpp"

#include "../../processes/win32/handle_table.hpp"

#include <wincrypt.h>
#include <wintrust.h>

// These need the types of the two above.
#include <bcrypt.h>
#include <mscat.h>
#include <softpub.h>

#include <array>
#include <vector>

namespace peelf::autostart {
namespace {

using win32::ScopedHandle;

/// One question to the system, which keeps its evidence until it is closed.
class Verification {
  public:
    explicit Verification(WINTRUST_FILE_INFO& file) {
        data_.dwUnionChoice = WTD_CHOICE_FILE;
        data_.pFile = &file;
        run();
    }
    explicit Verification(WINTRUST_CATALOG_INFO& catalog) {
        data_.dwUnionChoice = WTD_CHOICE_CATALOG;
        data_.pCatalog = &catalog;
        run();
    }
    ~Verification() {
        data_.dwStateAction = WTD_STATEACTION_CLOSE;
        ::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action_, &data_);
    }
    Verification(const Verification&) = delete;
    Verification& operator=(const Verification&) = delete;
    Verification(Verification&&) = delete;
    Verification& operator=(Verification&&) = delete;

    [[nodiscard]] LONG status() const noexcept { return status_; }
    void describe(FileSignature& out) const;

  private:
    void run() {
        data_.cbStruct = sizeof(data_);
        data_.dwUIChoice = WTD_UI_NONE;
        data_.fdwRevocationChecks = WTD_REVOKE_NONE;
        data_.dwStateAction = WTD_STATEACTION_VERIFY;
        data_.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
        status_ = ::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action_, &data_);
    }

    GUID action_ = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA data_{};
    LONG status_{};
};

[[nodiscard]] bool has_microsoft_root(PCCERT_CHAIN_CONTEXT chain) {
    constexpr DWORD kApplicationRoot = 0x00020000;
    for (const DWORD flags : {DWORD{0}, kApplicationRoot}) {
        CERT_CHAIN_POLICY_PARA question{};
        question.cbSize = sizeof(question);
        question.dwFlags = flags;
        CERT_CHAIN_POLICY_STATUS answer{};
        answer.cbSize = sizeof(answer);
        if (::CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, chain, &question,
                                               &answer) != FALSE &&
            answer.dwError == ERROR_SUCCESS) {
            return true;
        }
    }
    return false;
}

void Verification::describe(FileSignature& out) const {
    auto* provider = ::WTHelperProvDataFromStateData(data_.hWVTStateData);
    auto* signer =
        provider == nullptr ? nullptr : ::WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
    if (signer == nullptr || signer->csCertChain == 0 || signer->pasCertChain[0].pCert == nullptr) {
        return;
    }
    std::array<wchar_t, 512> name{};
    const auto size =
        ::CertGetNameStringW(signer->pasCertChain[0].pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0,
                             nullptr, name.data(), static_cast<DWORD>(name.size()));
    if (size > 1) {
        out.publisher = utf8({name.data(), size - 1});
    }
    // Microsoft also signs what others wrote, under names of its own for that.
    const bool for_others = out.publisher.contains("Hardware Compatibility") ||
                            out.publisher.contains("Third Party") ||
                            out.publisher.contains("3rd Party");
    out.from_microsoft = signer->pChainContext != nullptr && !for_others &&
                         out.publisher.starts_with("Microsoft") &&
                         has_microsoft_root(signer->pChainContext);
}

[[nodiscard]] ProgramTrust trust_of(LONG status) {
    switch (static_cast<DWORD>(status)) {
    case static_cast<DWORD>(ERROR_SUCCESS):
        return ProgramTrust::Signed;
    case static_cast<DWORD>(TRUST_E_NOSIGNATURE):
    case static_cast<DWORD>(TRUST_E_SUBJECT_FORM_UNKNOWN):
    case static_cast<DWORD>(TRUST_E_PROVIDER_UNKNOWN):
        return ProgramTrust::Unsigned;
    case static_cast<DWORD>(CERT_E_UNTRUSTEDROOT):
    case static_cast<DWORD>(CERT_E_CHAINING):
    case static_cast<DWORD>(CERT_E_EXPIRED):
    case static_cast<DWORD>(CERT_E_REVOKED):
    case static_cast<DWORD>(TRUST_E_EXPLICIT_DISTRUST):
    case static_cast<DWORD>(TRUST_E_SUBJECT_NOT_TRUSTED):
        return ProgramTrust::Untrusted;
    default:
        return ProgramTrust::Invalid;
    }
}

/// Most files of Windows have no signature of their own. A signed catalog lists their hashes.
[[nodiscard]] bool check_catalogs(HANDLE file, const std::wstring& path, const wchar_t* algorithm,
                                  FileSignature& out) {
    HCATADMIN admin = nullptr;
    if (::CryptCATAdminAcquireContext2(&admin, nullptr, algorithm, nullptr, 0) == FALSE) {
        return false;
    }
    std::vector<BYTE> hash(64);
    auto size = static_cast<DWORD>(hash.size());
    HCATINFO catalog = nullptr;
    bool valid = false;
    ::SetFilePointer(file, 0, nullptr, FILE_BEGIN);
    if (::CryptCATAdminCalcHashFromFileHandle2(admin, file, &size, hash.data(), 0) != FALSE) {
        std::wstring tag;
        for (DWORD i = 0; i < size; ++i) {
            constexpr std::wstring_view kDigits = L"0123456789ABCDEF";
            tag += kDigits[hash[i] >> 4U];
            tag += kDigits[hash[i] & 15U];
        }
        catalog = ::CryptCATAdminEnumCatalogFromHash(admin, hash.data(), size, 0, nullptr);
        CATALOG_INFO info{};
        info.cbStruct = sizeof(info);
        if (catalog != nullptr && ::CryptCATCatalogInfoFromContext(catalog, &info, 0) != FALSE) {
            WINTRUST_CATALOG_INFO member{};
            member.cbStruct = sizeof(member);
            member.pcwszCatalogFilePath = info.wszCatalogFile;
            member.pcwszMemberFilePath = path.c_str();
            member.pcwszMemberTag = tag.c_str();
            member.hMemberFile = file;
            member.pbCalculatedFileHash = hash.data();
            member.cbCalculatedFileHash = size;
            member.hCatAdmin = admin;
            const Verification check(member);
            valid = check.status() == ERROR_SUCCESS;
            if (valid) {
                out = {.trust = ProgramTrust::Signed};
                check.describe(out);
            }
        }
    }
    if (catalog != nullptr) {
        ::CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
    }
    ::CryptCATAdminReleaseContext(admin, 0);
    return valid;
}

} // namespace

FileSignature check_signature(const std::string& path) {
    FileSignature out;
    const auto name = wide(path);
    const ScopedHandle file(::CreateFileW(name.c_str(), GENERIC_READ,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                          nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid()) {
        return out;
    }
    {
        WINTRUST_FILE_INFO info{};
        info.cbStruct = sizeof(info);
        info.pcwszFilePath = name.c_str();
        info.hFile = file.h;
        const Verification check(info);
        out.trust = trust_of(check.status());
        if (out.trust != ProgramTrust::Unsigned) {
            check.describe(out);
        }
        out.from_microsoft = out.from_microsoft && out.trust == ProgramTrust::Signed;
    }
    if (out.trust != ProgramTrust::Signed &&
        !check_catalogs(file.h, name, BCRYPT_SHA256_ALGORITHM, out)) {
        static_cast<void>(check_catalogs(file.h, name, BCRYPT_SHA1_ALGORITHM, out));
    }
    return out;
}

} // namespace peelf::autostart
#endif
