// SPDX-License-Identifier: BSD-2-Clause
#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#define INLINE static __forceinline
#define COLD
#else
#define NOINLINE __attribute__((noinline))
#define INLINE static inline __attribute__((always_inline))
#define COLD __attribute__((cold))
#endif

typedef unsigned (*operation)(unsigned);
unsigned from_left(unsigned x);
unsigned from_right(unsigned x);
unsigned leaf(unsigned x);
unsigned alternate(unsigned x);
