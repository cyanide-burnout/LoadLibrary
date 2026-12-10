# Technical debt and possible work

Everything below is known and deliberate. See `Design.md` for how things work
now and for where the line with Wine is.

## LoadLibrary

### Beyond the line (decided: Wine, see "Where the line is" in Design.md)

The dynamic CRT, real locales, `KUSER_SHARED_DATA` and images that are not
large address aware are what Wine is for. They stay here as a record
of what a DLL may need and what it would take, not as work to do.

- **Not large address aware** images are refused. It would take `MAP_32BIT`
  for the image and for every allocation a provider hands to it, malloc
  included.
- **Locale and environment.** Code pages are Windows-1252, 437 and UTF-8,
  character types and case are Latin-1, `GetEnvironmentStrings` is empty.
- **`KUSER_SHARED_DATA` at `0x7ffe0000`.** Not mapped. Some code reads time
  or CPU features from it. It would take a page mapped there with the time
  fields kept updated, only if a DLL reads it (grep the disassembly for
  `0x7ffe0`).

### Files (Kernel32.c)

Files are there as far as stdio and the low I/O of a static CRT go (see the
list in Design.md). Possible work, only for a DLL that imports it:

- directories (`CreateDirectoryW`, `RemoveDirectoryW`), attributes and times
  (`GetFileAttributesExW`, `GetFileInformationByHandle`, `GetFileSizeEx`), the
  wide searches `_findfirst()` of the UCRT calls (`FindFirstFileExW`,
  `FindNextFileW`), `GetFullPathNameW`, temporary files (`GetTempPathW`);
- `FILE_FLAG_DELETE_ON_CLOSE` (refused now: removing the name after the open
  races with a rename of the file; it would take the name kept with the handle
  and a check of the inode at the last close), `MOVEFILE_COPY_ALLOWED` across
  file systems, sharing modes, overlapped I/O;
- drives and UNC names: a name is relative to the current directory or
  absolute in Linux.

### Exceptions (Exception.c)

- **`__CxxFrameHandler4` of MSVC.** `_GCC_specific_handler` of MinGW and
  `__CxxFrameHandler3` of a static MSVC CRT run on it as under Wine
  (`make wine-oracle`, modes `mingw` and `msvc`, the second built by clang-cl
  against xwin). `__CxxFrameHandler4` uses the same functions, but has not run
  on it: its tables come from MSVC alone (`/MT /EHsc`, the default since
  Visual Studio 2019), clang-cl emits those of FH3. A DLL built by MSVC on
  Windows closes it, in the same mode.
- **Faults that stay signals** with `RegisterLibrarySignalHandler()`: an
  overflow of the stack (`STATUS_STACK_OVERFLOW` would take an alternate
  stack of signals per thread and the guard page of Windows), breakpoints
  (`int3`, SIGTRAP, `STATUS_BREAKPOINT`); a privileged instruction is an
  access violation at ~0 (`STATUS_PRIVILEGED_INSTRUCTION` in Windows), a
  SIGBUS of a file mapped past its end an access violation
  (`STATUS_IN_PAGE_ERROR`); an overflow of `idiv` (`INT_MIN / -1`) is a
  division by zero, as under Wine 10.0 (whether Windows raises
  `STATUS_INTEGER_OVERFLOW` there is not checked). Only for a DLL that relies
  on them.
- **Dynamic function tables and vectored handlers.** `RtlAddFunctionTable`,
  `RtlInstallFunctionTableCallback` and `AddVectoredExceptionHandler` are not
  there, only for a DLL that generates code or installs such handlers.
- **`longjmp()` of the host out of a handler** leaves it in the list of
  running handlers of the thread until an unwind restores a context above it.
  A filter or a callback of the host should return, not jump: a guard
  (`TryLibraryCall`) is the way to leave a DLL on an exception.
- **Nested exceptions across stacks.** The walk accepts the stack the TEB
  describes only, so an exception raised in a call of `MakeLibraryCall` made
  by a handler of an exception on the stack of the thread, and not handled
  inside that call, aborts as unhandled (a guard inside the handler takes
  it). Going on as a nested one would take the bounds of the stack kept in
  each running dispatch.
- **A filter of the host for guards.** A guard takes every exception that
  gets to it. A filter called in phase 1, while the frames are alive, would
  let the host pass some exceptions on and read the object of a C++
  exception beyond the type and what() the guard copies; only if a module
  needs it.
- **Other C++ exceptions at a guard.** A rethrow of MSVC (`throw;`) raises a
  record without the object, which vcruntime keeps per thread: the guard
  neither describes nor destroys it, and it leaks as under `__except` of
  Windows. An exception of g++ (`0x20474343`) would take its `std::type_info`,
  a check of `std::exception` among its bases and `__cxa_free_exception`
  after the destructor; it leaks and stays undescribed now.

### Diagnostics

- **perf.** It reads the memfd by name after the process is gone. Fix:
  `/tmp/perf-PID.map` lines for the symbols, behind an explicit switch.
- **Names of leaves.** Leaf functions without `.pdata` that are not exported
  have no symbol: their extent is unknown without disassembly.
- **libunwind and `ms_abi` functions of the host.** libunwind (1.8) stops at
  CFI with DWARF registers above 16, which GCC makes for `ms_abi` functions
  (xmm6–xmm15). A fix belongs to libunwind: skip such columns instead of
  failing.
