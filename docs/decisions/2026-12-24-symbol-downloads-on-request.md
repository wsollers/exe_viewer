# Symbol downloads only on request, through curl

**William asked for this on 2026-12-24** for Windows and Linux files and for crash dumps. The choices below were made while building it.

**Choice.**

- Nothing is downloaded unless the user presses **Download** or passes `--download-symbols`. A request tells a server which file is being looked at. An environment variable chooses the servers but does not turn downloads on.
- A downloaded or cached file is used only if its GUID and age or its build ID matches the module.
- Downloaded symbols are never committed (William, 2026-12-24). The cache is outside the repository, and its folders contain a `.gitignore` in case someone moves it into a source tree.
- The viewer runs the system's `curl`. It brings TLS, certificates and proxy settings that the system keeps up to date.
- Downloaded files give names, types and lines. They never fill gaps in the memory of a dump, which stays an explicit action ([core dump gaps](../architecture/wu-51a-integration/README.md#decisions)).

**Rejected.** Linking libcurl and a TLS library, which the project would have to update for security fixes. Using WinHTTP and a second implementation for Linux. Downloading whenever `_NT_SYMBOL_PATH` or `DEBUGINFOD_URLS` is set, which would break the promise that analysis is offline.

**Evidence.** [WU-60 design](../ROADMAP_DESIGN.md#wu-60--symbol-server-downloads).
