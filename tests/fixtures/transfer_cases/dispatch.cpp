// SPDX-License-Identifier: BSD-2-Clause
#include "cases.h"
#include <functional>

struct Primary {
    NOINLINE static unsigned fixed(unsigned x) { return x + 31; }
    NOINLINE unsigned mix(unsigned x) const { return x ^ 37; }
    NOINLINE virtual unsigned act(unsigned x) const { return x + 41; }

  protected:
    ~Primary() = default;
};

struct Secondary {
    virtual unsigned adjust(unsigned x) const = 0;

  protected:
    ~Secondary() = default;
};

struct Both final : Primary, Secondary {
    unsigned bias = 43;
    NOINLINE unsigned act(unsigned x) const override { return x + bias; }
    NOINLINE unsigned adjust(unsigned x) const override { return x ^ bias; }
};

struct Other final : Primary {
    NOINLINE unsigned act(unsigned x) const override { return x * 47; }
};

using Method = unsigned (Primary::*)(unsigned) const;

NOINLINE unsigned dispatch(const Primary& first, const Secondary& second, Method plain, Method virt,
                           unsigned x) {
    unsigned sum = first.mix(x);  // @member
    sum += Primary::fixed(x);     // @static
    sum += first.act(sum);        // @virtual
    sum += second.adjust(x);      // @secondary
    sum += first.Primary::act(x); // @qualified
    sum += (first.*plain)(x);     // @method
    sum += (first.*virt)(x);      // @virtual_method
    return sum;
}

struct Scale {
    NOINLINE unsigned operator()(unsigned x) const { return x * 53; }
};

NOINLINE unsigned callables(unsigned x) {
    const Scale scale;
    const auto add = [x](unsigned y) { return y + x; };
    Transform noncapturing = [](unsigned y) { return y ^ 59; };
    unsigned sum = scale(x); // @functor
    sum += add(x);           // @capture
    sum += noncapturing(x);  // @converted
    std::function<unsigned(unsigned)> erased = scale;
    if (x & 1)
        erased = add;
    sum += erased(x); // @erased
    return sum;
}

struct Guard {
    unsigned& value;
    NOINLINE explicit Guard(unsigned& v) : value(v) { value += 61; }
    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;
    NOINLINE ~Guard() { value ^= 67; }
};

NOINLINE unsigned cleanup(unsigned x) {
    unsigned value = x;
    try {
        Guard guard(value); // @construct
        if (x & 1)
            throw x; // @throw
    } // @destroy
    catch (unsigned code) { // @catch
        value += code;
    }
    return value;
}

extern "C" NOINLINE unsigned on_result(unsigned x) { return x + 71; }

const unsigned initial = Primary::fixed(1); // @startup

int main(int argc, char**) {
    const auto x = static_cast<unsigned>(argc);
    Both both;
    Other other;
    const Primary& selected = (x & 1) ? static_cast<const Primary&>(both) : other;
    unsigned sum = c_cases(x); // @c_linkage
    sum += dispatch(selected, both, &Primary::mix, &Primary::act, x);
    sum += both.act(x); // @final
    sum += initial;
    sum += callables(x); // @free
    sum += cleanup(x);
    sum += relay(on_result, x); // @module
    return static_cast<int>(sum & 255);
}
