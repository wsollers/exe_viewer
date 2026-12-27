// SPDX-License-Identifier: BSD-2-Clause
#include "fixture.h"

static NOINLINE unsigned local_case(unsigned x) { return x + 23; }
NOINLINE unsigned from_left(unsigned x) { return local_case(x) ^ 31; }
NOINLINE unsigned leaf(unsigned x) { return x * 7 + 3; }
