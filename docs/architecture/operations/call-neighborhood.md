# Call neighborhood

Open **Flow Graph** and expand **Call neighborhood**. Select a function,
disassembly address, stack frame or handler in the active image. The center
follows that selection. The two columns to the left show callers and their
callers. The two to the right show callees and their callees.

- Click a card to follow its address. Use **Stack PC** to return to the captured thread.
- Open **Call sites and evidence** and expand an individual row for the second
  hop. **Site** goes to the call instruction. **Target** appears for a destination
  inside a function. Pointer slots open in hex.
- Right-click a name in the evidence list to decompile, center the graph,
  show annotated disassembly or copy a symbol. Source navigation requires
  line mappings and opens the corresponding disassembly with source tags.
- Green marks membership in the captured stack. Gold marks a known handler.
  A stack link describes adjacent captured frames. An unwind metadata link
  associates a protected range with a handler or personality routine. Neither
  establishes which instruction executed or which exception was caught.

## Terminal and Lua

Build the viewer with CMake. The companion executable target is `peelf_calls`.
It is available with the GUI disabled. Example commands from a shell with the
installation on its path follow.

```sh
peelf_calls bin-matrix/elf-linux-x86_64-64-le-callgraph.elf --focus main
peelf_calls example.exe --symbols example.pdb --focus main --depth 2 --json
peelf_calls app.elf --focus 0x401166 --tui
peelf_calls app.elf --focus main --lua calls.lua
```

The default focus is the entry point. A symbol selector uses the shared resolver.
Use an address to disambiguate names. Use `--thumb` for a Thumb code scan.
The keyboard view accepts a row number to move to the neighboring function,
`s N` to disassemble a call site, `d` for the current location, `b` for back
and `q` to quit. The terminal uses the offline snapshot and static handlers.
Live stack overlays require the GUI or a caller providing captured frames.

The Lua script receives a local `graph` table in the quota-limited read-only
script engine. It has the same fields as JSON. Addresses are hexadecimal strings
to retain all 64 bits. Missing addresses are null in JSON and nil in Lua.

```lua
for _, edge in ipairs(graph.links) do
  if edge.site then
    print(edge.from, edge.site, edge.target or "unknown", edge.evidence)
  end
end
```

## Contract and limits

`viewer::call_neighborhood` queries the existing executable-region reference
scan and function index. Run it on the reference index owner thread between
background chunk deliveries. The returned nodes and links own their values.
The query follows each direction independently. It groups symbols by address,
preserves distinct instructions, and stops repeat expansion in cycles.
Names can come from debug records, exports, unwind metadata, discovered call
targets or address fallbacks. Inferred extents and linear scans can miss calls
or include unreachable code. An unresolved indirect call retains its site.
A pointer slot identifies data, without claiming the runtime destination.

The scan defaults to 4 MiB of executable bytes. Use the GUI scan continuation
or `--scan-mib 1..64` to increase coverage. The terminal accepts images up to
256 MiB. The default result contains up to 128 nodes, 512 links and 32
candidate links per direction per expansion. Depth defaults to two and the
terminal accepts one through eight. The query considers up to 256 frames and
4096 handler records. Check `incomplete_scan` and `truncated` before interpreting
missing edges. Scopes are available for PE unwind records and ELF FDEs with
personality addresses. Unscoped registrations do not create synthetic calls.

Run `ctest --test-dir BUILD -R "CallNeighborhood|ReferenceIndex|CallGraph"`.
The terminal parity test requires the viewer target and Python 3.

[Re-scan changed code](../../CODE_GUIDELINES.md#final-review) before committing any follow-up.
