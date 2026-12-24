#pragma once
#ifdef _WIN32

#include <peelf/runtime/contracts/autostart.hpp>

#include <string>

namespace peelf::autostart {

struct FileSignature {
    ProgramTrust trust{ProgramTrust::NotChecked};
    std::string publisher{};
    bool from_microsoft{};  ///< Microsoft made it. Drivers that it only tested do not count.
};
/// Checks the signature in the file, then those in the catalogs of the system. Stays offline, so
/// a certificate that was withdrawn can still pass.
[[nodiscard]] FileSignature check_signature(const std::string& path);

}  // namespace peelf::autostart
#endif
