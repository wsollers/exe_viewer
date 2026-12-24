# Offline remote session demonstration

This WU-51C exercise connects the [session proposal](README.md) to the
existing process sample and recording code. It runs two synthetic targets
without a network, native process enumeration or debugger. The executable and
scripted endpoint are built only with tests enabled.

## Run it

In a build with `PEELF_BUILD_TESTS=ON`, build and run both fixtures.

```sh
cmake --build <build> --target peelf_remote_demo peelf_remote_tests
ctest --test-dir <build> -R "RemoteDemo|RemoteSession" --output-on-failure
```

To see the JSON, run `peelf_remote_demo linux` or `peelf_remote_demo windows`
from the build's `tests/remote_demo` directory. Windows uses the `.exe`
extension. Multi-configuration builds may add a configuration directory.
Windows shared builds place executables alongside DLLs in `apps/viewer`.
The argument selects the simulated target independently of the host.

Each run shows the following sequence.

1. Subscribe to a host with four logical CPUs. The Linux fixture reports
   100 ticks per second and a PID namespace. Windows reports 10 million
   100-nanosecond units per second.
2. Select process 101 in that host and boot. Inspection returns three threads.
   The object count is denied, so the JSON value is null. A reported zero
   remains a measurement.
3. Sample 2 shows 25% of one CPU core on either target. Sample 3 is missing.
   The client reports one lost frame and restarts the rate baseline at 4.
4. The endpoint disconnects. The last sample becomes historical, the session
   stops accepting reads and the recording ends as partial.
5. Destroy the session and replay samples 1, 2 and 4. Replay reproduces the
   rate and the gap. The executable exits unsuccessfully if these checks fail.

## Ownership and limits

- [Session contracts](../../../libs/remote_contracts/include/peelf/remote_contracts/session.hpp)
  define owning, typed messages for one monitoring subscription. Negotiate
  protocol major 1 and the highest common minor up to 1. Intersect the
  requested and granted inspection access. The simulated trust and grant
  settings default to denied.
- [The client](../../../libs/remote_client/src/subscription.cpp) owns the
  endpoint and is used serially. Admit at most 250 sorted, distinct process
  rows per observation and one observation per second of target time. Keep
  only the most recent published sample and a recording capped at 2 MiB.
  The caller may hold earlier immutable frames. No names, accounts, paths,
  command lines or memory contents cross this boundary.
- The client rejects a different session, host, boot or namespace. It checks
  creation identity before sending an inspection and correlates the response
  to the requested instance and sequence. A denied inspection does not end
  monitoring. Duplicate and delayed frames from the same session cannot
  change the baseline. A connection loss, expiry or invalid delivery closes
  the endpoint. Callers check `stale()` and `interruption()` alongside `last()`.
- [SampleBuilder, ProcessRecording and ProcessReplay](../../../libs/monitoring/include/peelf/monitoring/recording.hpp)
  own rate calculation, gap handling and the portable recording format.
  `finish()` transfers the recording once. It contains host and process
  observations only. Inspection responses are transient. The
  [session tests](../../../tests/remote_demo/subscription_test.cpp) also save
  a recording, reload it after destroying the session and seek within it.

## Scope

The [fake endpoint](../../../tests/remote_demo/fake_endpoint.hpp) uses
preconstructed records and synthetic grants. This exercises the read-only
semantics of the [protocol proposal](PROTOCOL.md). It provides no network
listener, transport codec, credential verification, real authorization,
background agent, process control or automatic reconnection. Those require
separate implementation and validation before use with a live endpoint.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
