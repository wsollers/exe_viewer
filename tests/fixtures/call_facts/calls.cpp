// SPDX-License-Identifier: BSD-2-Clause
#ifdef _MSC_VER
#define KEEP __declspec(dllexport)
#define NOINLINE __declspec(noinline)
#define IMPORT __declspec(dllimport)
#else
#define KEEP __attribute__((visibility("default")))
#define NOINLINE __attribute__((noinline))
#define IMPORT __attribute__((noplt))
#endif

struct Operation {
    virtual unsigned tag(unsigned) = 0;
    virtual unsigned apply(unsigned) = 0;

  protected:
    ~Operation() = default;
};

struct First final : Operation {
    NOINLINE unsigned tag(unsigned x) override { return x + 29; }
    NOINLINE unsigned apply(unsigned x) override { return x * 31; }
};

struct Second final : Operation {
    NOINLINE unsigned tag(unsigned x) override { return x + 37; }
    NOINLINE unsigned apply(unsigned x) override { return x * 41; }
};

extern "C" {
using Action = unsigned (*)(unsigned);
IMPORT unsigned normal_api(unsigned);
unsigned stub_api(unsigned);
#ifdef _MSC_VER
IMPORT unsigned late_api(unsigned);
#endif

NOINLINE unsigned direct_target(unsigned x) { return x + 43; }
NOINLINE unsigned pointer_target(unsigned x) { return x + 47; }
NOINLINE unsigned table_only(unsigned x) { return x + 53; }

Action volatile pointer_slot = pointer_target;
extern KEEP Action const address_table[] = {direct_target, table_only};
static volatile unsigned observed;

// Straight-line volatile stores keep the call far into one real compiled body.
#define FOUR(a) a a a a
#define SIXTEEN(a) FOUR(FOUR(a))
#define BLOCK(a) SIXTEEN(SIXTEEN(a))
NOINLINE unsigned far_call(unsigned x) {
    FOUR(BLOCK(observed = x;))
    return direct_target(x) + 59;
}

NOINLINE unsigned tail_call(unsigned x) { return direct_target(x); }
NOINLINE unsigned imported(unsigned x) { return normal_api(x) + 61; }
NOINLINE unsigned stubbed(unsigned x) { return stub_api(x) + 67; }
#ifdef _MSC_VER
NOINLINE unsigned delayed(unsigned x) { return late_api(x) + 71; }
#endif

NOINLINE unsigned by_pointer(unsigned x) { return pointer_slot(x) + 73; }
NOINLINE unsigned by_virtual(Operation* op, unsigned x) { return op->apply(x) + 79; }
KEEP NOINLINE unsigned no_evidence(Action op, unsigned x) { return op(x) + 83; }

NOINLINE unsigned repeated(unsigned x) { return direct_target(direct_target(x)) + 89; }

// Keep the recursion as calls, not compiler-generated loops.
#ifdef _MSC_VER
#pragma optimize("", off)
#else
#pragma GCC push_options
#pragma GCC optimize("no-optimize-sibling-calls")
#endif
NOINLINE unsigned recursive(unsigned x) { return x ? recursive(x - 1) + 97 : 1; }
NOINLINE unsigned mutual_b(unsigned x);
NOINLINE unsigned mutual_a(unsigned x) { return x ? mutual_b(x - 1) + 101 : 2; }
NOINLINE unsigned mutual_b(unsigned x) { return x ? mutual_a(x - 1) + 103 : 3; }
#ifdef _MSC_VER
#pragma optimize("", on)
#else
#pragma GCC pop_options
#endif
}

int main() {
    First first;
    Second second;
    const unsigned x = observed;
    observed = far_call(x) + tail_call(x);
    observed = imported(x) + stubbed(x);
#ifdef _MSC_VER
    observed = delayed(x);
#endif
    observed = by_pointer(x);
    observed = by_virtual(&first, x) + by_virtual(&second, x);
    observed = repeated(x);
    observed = recursive(x & 7);
    observed = mutual_a(x & 7);
    return 0;
}
