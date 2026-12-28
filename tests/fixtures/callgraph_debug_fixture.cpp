#include <cstdint>

#if defined(_MSC_VER)
#define PEELF_NOINLINE __declspec(noinline)
#else
#define PEELF_NOINLINE __attribute__((noinline))
#endif

namespace {

volatile std::int32_t g_sink = 0;

} // namespace

namespace peelf_fixture {

struct DecompilerPacket {
    std::int32_t count;
    double weight;
};
volatile DecompilerPacket packet{3, 2.0};

PEELF_NOINLINE std::int32_t leaf(std::int32_t value) {
    g_sink += value;
    return value + 7;
}

PEELF_NOINLINE std::int32_t first(std::int32_t value) {
    return leaf(value + 1 + packet.count);
}

PEELF_NOINLINE std::int32_t second(std::int32_t value) {
    return leaf(value + 2);
}

struct MixedArguments {
    int seed;

    PEELF_NOINLINE int measure(std::uint64_t a, double weight, std::uint8_t b, int c, int d,
                               int e) const {
        return seed + static_cast<int>(a) + static_cast<int>(weight) + b + c + d + e;
    }

    static PEELF_NOINLINE DecompilerPacket snapshot(int count) { return {count, 1.0}; }
};

} // namespace peelf_fixture

int main() {
    const std::int32_t first = peelf_fixture::first(10);
    const std::int32_t second = peelf_fixture::second(20);
    const peelf_fixture::MixedArguments values{first};
    const int mixed = values.measure(11, 2.0, 33, 44, 55, 66);
    const auto snapshot = peelf_fixture::MixedArguments::snapshot(mixed);
    return (first + second + snapshot.count + g_sink) == 0 ? 1 : 0;
}
