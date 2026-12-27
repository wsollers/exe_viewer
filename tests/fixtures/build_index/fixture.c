// SPDX-License-Identifier: BSD-2-Clause
#include "fixture.h"

#ifdef _MSC_VER
__declspec(dllimport) void *__stdcall GetStdHandle(unsigned long);
__declspec(dllimport) int __stdcall WriteFile(void *, const void *, unsigned long, unsigned long *, void *);
#else
#include <unistd.h>
#endif

#ifndef SEED
#define SEED 3
#endif
static volatile unsigned seed = SEED;
static volatile unsigned sink;
static volatile unsigned hits, zeros, shared, lost;

INLINE unsigned inline_leaf(unsigned x) {
    return x * 67 + seed;
}

INLINE unsigned inline_parent(unsigned x) {
    return inline_leaf(x) ^ 71;
}

NOINLINE unsigned inline_owner(unsigned x) {
    return inline_parent(x) + 73;
}

NOINLINE unsigned another_owner(unsigned x) {
    return inline_leaf(x) ^ 127;
}

NOINLINE unsigned folded_a(unsigned x) { ++shared; return x + 79; }
NOINLINE unsigned folded_b(unsigned x) { ++shared; return x + 79; }
NOINLINE unsigned measured_hit(unsigned x) { ++hits; return x + 83; }
NOINLINE unsigned measured_zero(unsigned x) { ++zeros; return x + 89; }
NOINLINE unsigned uninstrumented(unsigned x) { return x + 97; }

// Simulate a full collector: report the drop, not a successful observation.
NOINLINE unsigned dropped(unsigned x) { ++lost; return x + 101; }

NOINLINE unsigned direct_call(unsigned x) { return leaf(x) + 103; }
NOINLINE unsigned direct_tail(unsigned x) { return leaf(x); }
NOINLINE unsigned indirect_call(operation op, unsigned x) { return op(x) + 107; }
NOINLINE unsigned indirect_tail(operation op, unsigned x) { return op(x); }

NOINLINE unsigned local_flow(unsigned x) {
    for (;;) {
        if (x & 1) {
            sink = x;
            x >>= 1;
        } else if (x != 0) {
            x -= 2;
            sink = x;
        } else {
            return sink;
        }
    }
}

COLD NOINLINE unsigned cold_path(unsigned x) {
    sink = alternate(x);
    return sink ^ 109;
}

NOINLINE unsigned split_code(unsigned x) {
    if (x == 0) {
        return cold_path(seed) + 113;
    }
    return x + seed;
}

int main(void) {
    unsigned x = seed;
    operation op = x & 1 ? leaf : alternate;
    sink = from_left(x) + from_right(x) + inline_owner(x) + another_owner(x);
    sink = direct_call(x) + direct_tail(x) + indirect_call(op, x) + indirect_tail(op, x);
    sink = local_flow(x) + split_code(x);
    sink = measured_hit(x);
    sink = measured_hit(x);
    sink = x ? folded_a(x) : folded_b(x);
    if (!x) {
        sink = measured_zero(x);
    }
    sink = uninstrumented(x) + dropped(x);

    // Single-digit counts in order: hit, zero, shared body, dropped events.
    char report[] = {(char)('0' + hits), (char)('0' + zeros), (char)('0' + shared), (char)('0' + lost)};
#ifdef _MSC_VER
    unsigned long written;
    return !WriteFile(GetStdHandle((unsigned long)-11), report, sizeof(report), &written, 0)
           || written != sizeof(report);
#else
    return write(STDOUT_FILENO, report, sizeof(report)) != sizeof(report);
#endif
}
