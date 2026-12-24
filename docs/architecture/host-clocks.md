# Host clocks for platform services

WU-51B gives host services a clock per invocation. A test can advance time for
one operation while other operations continue using the machine clock.

## Choosing a time source

[The platform clock interface](../../libs/platform/include/peelf/platform/host_clock.hpp)
has two readings. Use `monotonic_now()` for elapsed time and deadlines.
Use `wall_now()` for timestamps that people or external systems will read.
`NativeHostClock` uses the standard steady and system clocks respectively.
Implementations must support concurrent readers and return without blocking or
throwing. Keep time points from different steady clocks separate even when their
C++ types match.

`MonotonicDeadline` takes a start reading and a millisecond budget. Call
`remaining(now)` with a reading from the same clock. A nonpositive budget
expires immediately. The deadline saturates at the representable duration or
time point limit. A reading before the start yields at most the original budget.
A positive fraction rounds up to one millisecond for integer wait APIs.

## Running a child with a supplied clock

Leave [SubprocessOptions](../../libs/platform/include/peelf/platform/subprocess.hpp)
unchanged for native timing. The following example borrows a clock for one
synchronous call. The owner must keep the clock alive until the call returns.
Copying options copies the reference.

```cpp
#include <peelf/platform/subprocess.hpp>

peelf::SubprocessResult run_tool(const std::filesystem::path& tool,
                                 std::span<const std::string> args,
                                 const peelf::platform::IHostClock& clock) {
    peelf::SubprocessOptions options;
    options.timeout = std::chrono::seconds{5};
    options.clock.emplace(clock);
    return peelf::run_subprocess_bounded(tool, args, options);
}
```

After executable resolution the [runner](../../libs/platform/src/subprocess.cpp)
starts one budget covering launch, pipe I/O and exit. The runner retains its
existing minimum of one millisecond and maximum of 3,650 days. When a clock is
supplied, the first of the injected and native deadlines to expire ends the wait.
The native bound keeps a stalled or regressing test clock from extending the
child's budget. Neither deadline reads wall time.

The runner passes relative durations to the OS. With a supplied clock, it limits
each blocking wait for progress to 20 ms so it can observe an advance even when
a child produces no output. The native-only path avoids this extra polling.
OS scheduling, process creation and termination cleanup can add latency.
Cancellation still uses the caller's stop token. The clock does not simulate
OS I/O, steer the scheduler or change other invocations.

## Verification

Run `ctest --test-dir <build> -R "HostClock|Subprocess|PosixChildStdio" --output-on-failure`.
The [tests](../../tests/system/subprocess_test.cpp) exercise arithmetic at clock
limits, rollback, a frozen clock, cancellation before launch, a normal exchange
and early expiration while a child is running, after pipe closure and while a
descendant holds inherited pipes.

[Re-scan changed code](../CODE_GUIDELINES.md#final-review) before committing any follow-up.
