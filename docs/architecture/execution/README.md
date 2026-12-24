# WU-51A · Local execution design

The [runtime contract](RUNTIME_CONTRACT.md) defines who owns a job and when it may publish. The [worker protocol](WORKER_PROTOCOL.md) covers communication with a supervised local process. Both are proposals for review before WU-51B implementation.

## Review exercise

Run the following command from the repository root with Python 3. The checker uses the standard library and reads [scenarios.json](scenarios.json) beside [validate.py](validate.py).

```sh
python -B docs/architecture/execution/validate.py
```

Start with the first two traces. Both request A, B and A again. The second trace finishes B first and discards a failed attempt's data. Both must deliver A, an error and A in that order. Then compare cancelling one subscriber with cancelling the last subscriber.

The examples use short keys for distinct immutable inputs. Repeated keys represent authorized deduplication. Each trace covers one batch and one original generation. Each row in `events` records a coordinator decision. Request ordinals and chunk sequences start at zero. Attempts start at one.

| Event | Meaning in these examples |
|---|---|
| `start, key, attempt` | The scheduler dispatches an eligible queued item. |
| `chunk, key, attempt, sequence, text` | Accept private data from the active attempt. |
| `end, key, attempt, outcome` | Record the attempt's outcome and enter cleanup. The coordinator can also observe worker loss here. |
| `clean, key` | The owner confirms cleanup and either finishes the job or permits one eligible retry. Only the listed replay-safe reads may retry. |
| `cancel, ordinal` | Detach one subscriber. A late successful completion cannot restore that interest. |
| `invalidate` | The session changes generation. Pending deliveries cannot carry data from the old generation. |
| `deliver, ordinal` | Publish the next outcome after checking revision and interest. |

Each trace specifies either exact ordered `[status, payload]` pairs or the first expected violation. A rejected trace tests the coordinator's acceptance rules. It does not simulate a byte stream or a real worker crash.

Capacity cases are independent snapshots. Each array entry counts the slots of a running task. All cases assume one shared snapshot and no idle workers. Each queued, running or undelivered job reserves 1 MiB for metadata and 8 MiB for output. Synthetic scratch costs are 16 MiB per local slot and 48 MiB per child slot, plus 16 MiB of resident overhead per managed worker. These inputs reproduce the 470 MiB example in the runtime contract. Actual provider costs require measurement.

## Existing implementation checks

At `a785a6e`, incremental builds of `peelf_tests` and the focused CTest selection below passed on Windows MSVC Debug with GUI (17 checks) and Linux Clang 18 Debug under WSL with GUI disabled (21 checks). Linux includes four POSIX child I/O tests. These checks characterize the current controllers, subprocess handling and module boundaries. The upcoming runtime still needs real concurrency, protocol, cleanup and performance tests.

```sh
cmake --build <build> --target peelf_tests --parallel 8
ctest --test-dir <build> --output-on-failure -R "DecompileController\.|AsyncBinaryDiffer|SubprocessRunnerTest\.|PosixChildStdioTest\.|Decompiler.RealProcessTimeoutCancellationAndArgumentBoundaries|Architecture.ModuleBoundaries"
```

- [ ] Before committing, [re-scan changed code](../../CODE_GUIDELINES.md#final-review) and record the results.
