// SPDX-License-Identifier: BSD-2-Clause
struct Opaque;
struct Node {
    Node* next;
    Opaque* token;
    unsigned value;
};

template <typename T, int N> struct Packet {
    T payload;
    unsigned index;
};

struct Primary {
    unsigned key = 1;
    virtual unsigned inherited(unsigned x) { return key + x; }
    virtual unsigned transform(unsigned x) { return key ^ x; }

  protected:
    ~Primary() = default;
};

struct Secondary {
    unsigned code = 2;
    virtual unsigned adjust(unsigned x) { return code + x; }

  protected:
    ~Secondary() = default;
};

struct Combined final : Primary, Secondary {
    Packet<Packet<Node*, 3>, 7> packet{};
    Node* cursor = nullptr;
    unsigned transform(unsigned x) override { return x + 13; }
    unsigned adjust(unsigned x) override { return x + code + 17; }
    virtual unsigned extra(unsigned x) { return x + 19; }
};

struct Alternative final : Primary {
    unsigned transform(unsigned x) override { return x + 23; }
};

struct Anchor {
    unsigned stamp = 29;
};

struct VirtualChild : virtual Anchor {
    unsigned data = 31;
};

extern "C" __declspec(noinline) unsigned inspect_node(Combined* object, Node* node) {
    Node* current = node->next;
    object->cursor = current;
    object->packet.payload.payload = node;
    return current->value;
}

extern "C" __declspec(noinline) unsigned known_dispatch(unsigned x) {
    Combined instance;
    Primary* receiver = &instance;
    return receiver->transform(x);
}

extern "C" __declspec(dllexport) __declspec(noinline) unsigned selected_dispatch(unsigned x) {
    Combined first;
    Alternative second;
    Primary* receiver = (x & 1) ? static_cast<Primary*>(&first) : static_cast<Primary*>(&second);
    return receiver->transform(x);
}

int main(int argc, char**) {
    Combined instance;
    Node node{nullptr, nullptr, 37};
    node.next = &node;
    VirtualChild child;
    return static_cast<int>(inspect_node(&instance, &node) + known_dispatch(child.stamp) +
                            selected_dispatch(static_cast<unsigned>(argc) + child.data));
}
