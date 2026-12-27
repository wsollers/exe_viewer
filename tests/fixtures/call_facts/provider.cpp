// SPDX-License-Identifier: BSD-2-Clause
#ifdef _MSC_VER
#define EXPORT extern "C" __declspec(dllexport)
#else
#define EXPORT extern "C"
#endif

#ifdef LATE_PROVIDER
EXPORT unsigned late_api(unsigned x) { return x + 17; }
#else
EXPORT unsigned normal_api(unsigned x) { return x + 19; }
EXPORT unsigned stub_api(unsigned x) { return x + 23; }
#endif
