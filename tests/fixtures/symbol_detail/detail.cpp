// SPDX-License-Identifier: BSD-2-Clause
struct MessageHeader {
    unsigned kind;
    unsigned sequence;
};

static volatile unsigned observed;

static __declspec(noinline) void store_byte(unsigned char* bytes, unsigned index) {
    bytes[index & 31u] = static_cast<unsigned char>(index);
}

// Keep an addressable array in a separate frame outside the call-chain witness.
extern "C" __declspec(noinline) unsigned record_frame(unsigned index) {
    unsigned char bytes[32];
    store_byte(bytes, index);
    return bytes[index & 31u];
}

extern "C" __declspec(noinline) unsigned read_kind(MessageHeader* header) {
    [[maybe_unused]] unsigned unused_code = header->sequence + 97;
    unsigned tag = header->kind + 23;
    observed = tag;
    if (header->sequence != 0) {
        observed = header->kind + 5;
        tag = header->sequence + 13;
        observed = tag;
    }
    return tag;
}

#pragma optimize("", off)
extern "C" __declspec(noinline) unsigned inspect_message(MessageHeader* header) {
    unsigned stamp = header->sequence + 5;
    observed = stamp;
    if (header->kind != 0) {
#pragma warning(suppress : 4456) // Deliberate lexical shadow.
        unsigned stamp = read_kind(header);
        observed = stamp;
    }
    return stamp + header->kind;
}
#pragma optimize("", on)

int main() {
    MessageHeader message{observed, observed};
    observed = inspect_message(&message);
    // Keep 65 distinct sites so the one-hop preview requires a continuation.
#define EIGHT(expr) expr expr expr expr expr expr expr expr
    EIGHT(EIGHT(observed = inspect_message(&message);))
#undef EIGHT
    return 0;
}
