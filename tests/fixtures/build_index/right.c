// SPDX-License-Identifier: BSD-2-Clause
#include "fixture.h"

static NOINLINE unsigned local_case(unsigned x) { return x ^ 47; }
NOINLINE unsigned from_right(unsigned x) { return local_case(x) + 53; }
NOINLINE unsigned alternate(unsigned x) { return x * 13 + 17; }

NOINLINE unsigned discarded(unsigned x) { return x * 59 + 61; }
