// SPDX-License-Identifier: BSD-2-Clause
using Action = unsigned (*)(unsigned);

#pragma optimize("", off)
extern "C" {
__declspec(noinline) unsigned flow_alpha(unsigned value) { return value + 3; }

__declspec(noinline) unsigned flow_beta(unsigned value) { return value + 7; }

__declspec(noinline) unsigned flow_receive(Action action, unsigned value) {
    Action saved = action;
    return saved(value) + 1;
}

__declspec(noinline) unsigned flow_forward(Action action, unsigned value) {
    return flow_receive(action, value);
}

__declspec(noinline) unsigned flow_first() {
    Action local = flow_alpha;
    return flow_forward(local, 17);
}

__declspec(noinline) unsigned flow_second() {
    Action local = flow_beta;
    return flow_forward(local, 34);
}

__declspec(noinline) unsigned flow_unknown(Action runtime) { return flow_forward(runtime, 51); }

__declspec(noinline) unsigned flow_replace() {
    Action local = flow_alpha;
    local = flow_beta;
    return flow_forward(local, 68);
}
}
