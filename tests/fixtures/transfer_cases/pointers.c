// SPDX-License-Identifier: BSD-2-Clause
#include "cases.h"
#include <setjmp.h>
#include <stdlib.h>

NOINLINE unsigned increment(unsigned x) { return x + 1; }
NOINLINE unsigned twice(unsigned x) { return x * 2; }
NOINLINE unsigned decoy(unsigned x) { return x ^ 19; }

struct Hook {
    Transform apply;
};

Transform const table[] = {increment, twice};
Transform volatile global_slot = twice;
Transform volatile address_only;
static Transform registered;

NOINLINE unsigned by_parameter(Transform op, unsigned x) {
    return op(x) + 3; // @parameter
}

NOINLINE Transform choose(unsigned x) {
    return (x & 1) ? increment : twice; // @factory
}

NOINLINE unsigned by_field(const struct Hook* hook, unsigned x) {
    return hook->apply(x) + 5; // @field
}

NOINLINE void install(Transform op) {
    registered = op; // @store
}

NOINLINE unsigned notify(unsigned x) {
    return registered(x) + 7; // @registry
}

NOINLINE unsigned direct_tail(unsigned x) {
    return increment(x); // @direct_tail
}

NOINLINE unsigned indirect_tail(unsigned x, Transform op) {
    return op(x); // @indirect_tail
}

NOINLINE unsigned recurse(unsigned n) {
    return n ? recurse(n - 1) ^ n : 1; // @recursive
}

NOINLINE unsigned flow(unsigned x) {
    unsigned value = x;
    for (unsigned i = 0; i < 3; ++i) { // @loop
        if (value & 16)                // @conditional
            goto done;                 // @goto
        switch (value & 7) {           // @switch
        case 0:
            value += 5;
            continue; // @continue
        case 1:
            value ^= 9;
            break; // @break
        case 2:
            value *= 3;
            break;
        case 3:
            value >>= 1;
            break;
        case 4:
            value -= 2;
            break;
        case 5:
            value ^= 23;
            break;
        case 6:
            value *= 11;
            break;
        default:
            value |= 4;
        }
        value += i;
    }
done:
    return value; // @return
}

NOINLINE void resume(jmp_buf env) {
    longjmp(env, 1); // @longjmp
}

NOINLINE unsigned checkpoint(unsigned x) {
    jmp_buf env;
    if (setjmp(env)) // @setjmp
        return 23;
    if (x & 1)
        resume(env);
    return 29;
}

int compare_words(const void* left, const void* right) {
    const unsigned a = *(const unsigned*)left;
    const unsigned b = *(const unsigned*)right;
    return (a > b) - (a < b);
}

unsigned c_cases(unsigned x) {
    Transform local = increment;
    const struct Hook hook = {twice};
    unsigned sum = local(x); // @local
    Transform selected = (x & 1) ? twice : increment;
    sum += selected(x);               // @branch
    sum += by_parameter(selected, x); // @pass
    Transform result = choose(x);
    sum += result(x); // @returned
    sum += by_field(&hook, x);
    sum += global_slot(x);  // @global
    sum += table[x & 1](x); // @table
    install(increment);     // @register
    sum += notify(x);
    address_only = decoy; // @address
    sum += direct_tail(x);
    sum += indirect_tail(x, twice);
    sum += recurse(x & 7);
    sum += flow(x);
    sum += checkpoint(x);
    unsigned words[] = {x, sum};
    qsort(words, 2, sizeof(words[0]), compare_words); // @opaque
    return words[0];
}
