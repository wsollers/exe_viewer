// SPDX-License-Identifier: BSD-2-Clause
#include "cases.h"

unsigned relay(Transform callback, unsigned x) {
    return callback(x) + 17; // @callback
}
