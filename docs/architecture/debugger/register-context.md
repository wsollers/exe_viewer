# Paused thread context

Use the existing opt-in native debugger session. Read the stop status, choose a thread
in the stopped process, then request its context. A frontend that does work in the
background should discard a result if the session, thread selection or stop revision
has changed before presentation.

```cpp
const auto before = debugger.stop_status();
if (before.state != peelf::debugger::DebugSessionState::Paused) return;
const auto context = debugger.session().thread_context(before.active_tid);
const auto after = debugger.stop_status();
if (after.state != before.state || after.stop_revision != before.stop_revision) return;
// Check context.status and iterate context.registers, including RegisterCategory::Debug.
```

The existing register tables consume these rows. There is no new register write API.
The read-only process inspector, remote stubs and dump readers retain their own
capture policies.

## Reading the rows

| Row | Meaning |
| --- | --- |
| dr0 through dr3 | Slot addresses. Consult dr7 to determine which slots are enabled. |
| dr6 | Current status after the debugger has handled the stop. Use the stop event for hit attribution. |
| dr7 | Current control bits. Treat these and dr6 as bit fields. |

The native x86 readers omit reserved dr4 and dr5. Each row carries a target-width
integer, little-endian bytes and a hexadecimal string. A missing bank leaves the
general context intact with partial availability and an error detail. A missing
general context stays unavailable. A zero register value is valid.

Linux reads the bank on the ptrace thread when it captures native x86 general
registers. It refreshes cached contexts after hardware breakpoint changes. This
does not add support for a 32-bit Linux tracee on a 64-bit tracer. Windows uses
the thread handle tracked by the debug loop and selects the native or WOW64
context API. Both providers reject register requests while running. A paused
register change can advance the revision without execution resuming.

## Symbols, stack and call navigation

An instruction pointer is a location in a stopped thread. Use that module's
load address and symbol index for a name. Preserve the address if no name is
available. SP is a stack location. A captured base register is only a candidate
frame pointer until the unwind rules or instruction analysis establish its role.

The current Callers / Callees panel is scoped to the analyzed graph. A useful
extension would center the graph on a selected instruction, stack frame or
handler and expand each direction by one additional hop on demand. Keep the
observed stack distinct from static calls. Provide separate actions to visit
the call instruction and the destination, keep unresolved edges visible, and
bound expansion for recursion and large fan-outs. An exception transfer needs
its own edge kind and supporting metadata.

## Verification

Run CTest with `-R "DebuggerCoreUnit|DebuggerLinuxLiveTest|DebuggerWin32LiveTest"`.
The native tests inspect a controlled child, arm and remove one breakpoint while
paused, verify the observed register values and revision changes, then check that
the running thread no longer exposes the paused bank. Unit cases cover target
widths, missing data, reserved registers and non-x86 contexts.
