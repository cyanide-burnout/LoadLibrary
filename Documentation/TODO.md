# Technical debt and possible work

Everything below is known and deliberate. See `Design.md` for how things work
now and for where the line with Wine is.

## LoadLibrary

### Beyond the line (decided: Wine, see "Where the line is" in Design.md)

Exceptions, the dynamic CRT, real locales, `KUSER_SHARED_DATA` and images that
are not large address aware are what Wine is for. They stay here as a record
of what a DLL may need and what it would take, not as work to do.

- **Not large address aware** images are refused. It would take `MAP_32BIT`
  for the image and for every allocation a provider hands to it, malloc
  included.
- **Locale and environment.** Code pages are Windows-1252, 437 and UTF-8,
  character types and case are Latin-1, `GetEnvironmentStrings` is empty.
- **SEH and C++ exceptions** inside the DLL abort in `RtlUnwindEx` /
  `RaiseException`. It would take an unwinder over `.pdata`/`.xdata`. This is
  the largest item here, do it only for a DLL that really throws.
- **`KUSER_SHARED_DATA` at `0x7ffe0000`.** Not mapped. Some code reads time
  or CPU features from it. It would take a page mapped there with the time
  fields kept updated, only if a DLL reads it (grep the disassembly for
  `0x7ffe0`).

### Diagnostics

- **perf.** It reads the memfd by name after the process is gone. Fix:
  `/tmp/perf-PID.map` lines for the symbols, behind an explicit switch.
- **Names of leaves.** Leaf functions without `.pdata` that are not exported
  have no symbol: their extent is unknown without disassembly.
- **libunwind and `ms_abi` functions of the host.** libunwind (1.8) stops at
  CFI with DWARF registers above 16, which GCC makes for `ms_abi` functions
  (xmm6–xmm15). A fix belongs to libunwind: skip such columns instead of
  failing.
