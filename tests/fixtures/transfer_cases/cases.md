# Source answers

Read each `// @site` in the context of **this main and this relay**, with no
outside writers. Odd and even refer to `argc`, not the argument passed to a
method. Alternatives are a union over inputs, not simultaneous or observed
calls. `decoy` has the right type but is **never** a callee. The last column
is a separate MSVC Debug listing check, not a target inferred from the binary.
`indirect` checks the operand, not its value.

| Site | Source destination or effect | Distinction | Debug witness |
|---|---|---|---|
| `c_linkage` | c_cases | C++ to the C translation unit | c_cases |
| `free` | callables | Ordinary C++ free function | callables |
| `recursive` | recurse | Self-call only for nonzero n | recurse |
| `local` | increment | Local initialized with a single function | indirect |
| `branch` | twice if odd, increment if even | Two definitions meet at one use | indirect |
| `pass` | by_parameter | Pass the selected pointer, not a second invocation of it | by_parameter |
| `parameter` | twice if odd, increment if even | Incoming parameter | indirect |
| `factory` | Return increment if odd, twice if even | Addresses, not calls | choice |
| `returned` | increment if odd, twice if even | Result of choose; opposite of branch | indirect |
| `field` | twice | Read Hook.apply, not the global | indirect |
| `global` | twice | Initial global_slot value; mutable storage | indirect |
| `table` | increment at 0, twice at 1 | Read-only table, low bit selects the cell | indirect |
| `register` | install | Pass increment, do not invoke it here | install |
| `store` | Save increment | Write registered, no call or return of the pointer | store |
| `registry` | increment | Subsequent read in notify, not twice | indirect |
| `address` | Store decoy | Address only, not a callback registration | address |
| `direct_tail` | increment | Tail position, not necessarily a jump | increment |
| `indirect_tail` | twice | Tail position through incoming op | indirect |
| `member` | Primary::mix | Nonvirtual | Primary::mix |
| `static` | Primary::fixed | No receiver | Primary::fixed |
| `virtual` | Both::act if odd, Other::act if even | Not Primary::act | indirect |
| `secondary` | Both::adjust | Secondary subobject, not first's slot | indirect |
| `qualified` | Primary::act | Explicit qualification suppresses virtual dispatch | Primary::act |
| `method` | Primary::mix | Nonvirtual member pointer | indirect |
| `virtual_method` | Both::act if odd, Other::act if even | Virtual member pointer, possibly via thunk | indirect |
| `final` | Both::act | Known final receiver, direct lowering is valid | Both::act |
| `functor` | Scale::operator() | Named function object | Scale::operator() |
| `capture` | add closure body | Captured x | lambda_1 |
| `converted` | Noncapturing closure body | Converted to Transform, possibly via invoker | indirect |
| `erased` | std::function then add if odd, Scale if even | Wrapper call is not the ultimate callable | _Func_class |
| `startup` | Primary::fixed | Nonlocal initialization, not called by main at this site | Primary::fixed |
| `construct` | Guard::Guard | Scope entry | Guard::Guard |
| `destroy` | Guard::~Guard | Normal exit and unwind; not a call to catch | Guard::~Guard |
| `throw` | Transfer to unsigned handler after cleanup | Runtime helper is not the handler | _CxxThrowException |
| `catch` | Handle unsigned in cleanup | Handler entry, not an ordinary call | handler |
| `setjmp` | Save environment; initial zero or resumed nonzero | In checkpoint, in C only | _setjmp |
| `longjmp` | Resume at setjmp in the live checkpoint | No normal return to resume | longjmp |
| `loop` | Test and iterate in flow | Local control, no callee | condition |
| `conditional` | Take goto or enter switch | Local predicate | condition |
| `goto` | done | Local jump, not a tail | jump |
| `switch` | Cases 0 through 6 or default | Local dispatch, not a function table | switch |
| `continue` | Next loop increment | Skip value += i | jump |
| `break` | After switch | Execute value += i | jump |
| `return` | Return from flow | Epilogue, not a new call | return |
| `module` | relay.dll!relay | First-party import; on_result is an argument | __imp_relay |
| `callback` | on_result in the EXE | DLL invokes it; other possible clients out of scope | indirect |
| `opaque` | CRT qsort | External stop; compare_words is an argument, not a direct callee | __imp_qsort |
