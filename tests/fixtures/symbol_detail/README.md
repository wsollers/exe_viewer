# PDB variable witnesses

Use Python 3.10+ from a VS 2026 x64 Native Tools prompt with the English
compiler, linker, Windows SDK and DIA SDK. Use a fresh private destination.

```bat
python tests\fixtures\symbol_detail\build.py --out C:\scratch\detail
python tests\fixtures\symbol_detail\build.py --verify C:\scratch\detail
python tests\integration\index_symbol_detail.py peelf-index.exe C:\scratch\detail
```

`detail.cpp` has an unoptimized block shadowing a local and an optimized
parameter and local with register locations. `read_detail.cpp` is a separate
host tool. It opens only the generated PDB with DIA and checks its identity;
the generator compares the map, listing and linked call bytes. Neither tool
loads or runs the target. `work-pe` contains the exact debug companion and
private compiler products. Only these original BSD-2-Clause sources, not the
outputs or local paths, belong in the package.

The `main` → `inspect_message` → `read_kind` chain is a structural witness.
The first link has 65 distinct sites to exercise both preview continuations.
It is not debug evidence that the same pointer was passed at both sites.
The omitted `unused_code` has no independently verified location.
