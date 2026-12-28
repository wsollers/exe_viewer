// SPDX-License-Identifier: BSD-2-Clause
#pragma once

#define NOINLINE __declspec(noinline)

#ifdef __cplusplus
extern "C" {
#endif

typedef unsigned (*Transform)(unsigned);
unsigned c_cases(unsigned x);

#ifdef BUILD_RELAY
__declspec(dllexport)
#else
__declspec(dllimport)
#endif
unsigned relay(Transform callback, unsigned x);

#ifdef __cplusplus
}
#endif
