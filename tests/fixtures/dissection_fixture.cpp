// SPDX-License-Identifier: BSD-2-Clause
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#if defined(_MSC_VER)
#define PEELF_NOINLINE __declspec(noinline)
#else
#define PEELF_NOINLINE __attribute__((noinline))
#endif

extern "C" {

volatile std::uint64_t g_dissect_counter = 42u;

PEELF_NOINLINE int guarded_sink_runner(const char* input_msg, int max_len) {
    char cmd_buf[640];
    std::memset(cmd_buf, 0, sizeof(cmd_buf));
    if (input_msg == nullptr || max_len <= 0) {
        return -1;
    }
    if (max_len < 640) {
        const int written = std::snprintf(
            cmd_buf,
            sizeof(cmd_buf),
            "DISSECT_TAG_PREFIX:%s:%d",
            input_msg,
            max_len);
        for (int i = 0; i < written && i < 16; ++i) {
            g_dissect_counter += static_cast<unsigned char>(cmd_buf[i]);
        }
        return written;
    }
    return -2;
}

PEELF_NOINLINE int dispatch_request(const char* payload, int length) {
    if (length > 4) {
        return guarded_sink_runner(payload, length);
    }
    return 0;
}

} // extern "C"

int main(int argc, char** argv) {
    const char* msg = (argc > 1 && argv != nullptr && argv[1] != nullptr) ? argv[1] : "hello_world";
    const int rc = dispatch_request(msg, 32);
    return rc >= 0 ? 0 : 1;
}
