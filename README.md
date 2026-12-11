# LoadLibrary

A minimal loader of Windows x64 DLLs (PE32+) into a Linux x86-64 process.

It runs the exports of a DLL directly, in the caller's thread: no Wine, no
separate process, no IPC. It is meant for computational DLLs with a statically
linked CRT (codecs, signal processing, crypto cores) that have to be called
from a Linux program at full speed.

The loader is two C files and a header (`LoadLibrary.c` and `Kernel32.c`),
with no dependencies beyond glibc. Two optional files on top of it,
`FrameBridge.c` and `SymbolBridge.c`, make DLL frames visible to backtraces,
`dladdr` and gdb; they need nothing more (libgcc and libunwind are used when
the process has them). A third one, `Exception.c`, handles exceptions raised
and caught inside DLLs.

## The goal

A DLL loaded here should be as native to the process as a shared object
built by GCC. What Windows describes about a DLL in its own terms is
translated into the terms of the toolchain the process already has, so the
tools of the host need to know nothing about PE:

- a call into a DLL is a call through a pointer (`ms_abi`), in the caller's
  thread;
- `.pdata` becomes DWARF CFI: libgcc, libunwind and gdb unwind through DLL
  frames (`FrameBridge.c`);
- exports and functions become symbols of ld.so: `dladdr`, `dlsym` and gdb
  name them (`SymbolBridge.c`);
- Win32 functions a DLL calls are functions of the host behind providers;
- an exception a DLL does not handle comes out where the host can take it:
  at a guard (`TryLibraryCall`), or as a report and an abort (`Exception.c`);
- a fault of the processor inside a DLL is an exception of Windows there, and
  one nothing handles a signal for the handlers of the host, from the
  instruction in the DLL (`RegisterLibrarySignalHandler`).

Windows is emulated only where Linux has nothing to translate to, and only
for the frames of DLLs: the TEB on `gs:`, the dispatch of SEH. Wine does the
opposite: it makes the process a Windows one, with its own loader, unwinder,
exception dispatch and debugger.

## Why

- **Wine** runs a DLL in its own process: the caller needs a second process, a
  pipe or shared memory to talk to it, and Wine packages on every host.
- **[taviso/loadlibrary](https://github.com/taviso/loadlibrary)** loads 32-bit
  PE and, since November 2026, x64 too, but it is built around one specific DLL:
  it emulates a large part of Win32 for it and brings hooking (subhook, Zydis on
  x64) along.

This loader takes the opposite, minimal approach: it does what a DLL needs to
be mapped and bound, gives every thread a TEB, and adds Win32 functions only
when a DLL actually calls them, one at a time, through providers. An import
nobody implements is bound to a thunk that reports its name and aborts, so an
unexpected call is never silent.

## What it does

- relocations, imports by name and by ordinal, delayed imports, exports,
  forwards (`OTHER.Function`, `OTHER.#n`), images without relocations at their
  `ImageBase`;
- dependencies loaded from the directory of the importing DLL, shared by
  identity, cycles collected on `FreeLibrary`;
- per-section protections, `PatchLibrary` for a byte pattern found exactly once;
- a TEB and a PEB per thread on `gs:` (stack bounds, last error, TLS slots),
  so `__chkstk` and friends work as on Windows;
- a stack per thread for Windows code (`MakeLibraryCall`, typed proxies of
  `LIBRARY_CALL` and `LIBRARY_PROCEDURE`): the TEB describes
  it during the call, its guard page stops an overflow, unwinders go from DLL
  frames back to the stack of the thread; windows for it chosen by the module
  (`SetLibraryStack`) and the /GS cookie of an image (`GetLibrarySecurityCookie`);
- static TLS (`__declspec(thread)`), TLS callbacks, `DllMain` with process and
  thread attach/detach (`AttachLibrary`), the startup of a static MSVC CRT;
- providers: tables of Win32 functions per DLL name, registered by a
  constructor or passed per load, overlaying real DLLs or replacing them;
  `Loader/Kernel32.c` implements the part of KERNEL32 a static CRT and plain
  computational code need (errors, time, critical sections, heap, TLS and FLS,
  code pages, files on descriptors of the host for stdio of the CRT, searches,
  a few stubs);
- error codes for failures, a list of unresolved imports, names for addresses
  inside DLLs (`A.dll+0x1003 (Twice+0x3)`) that are safe in a fault handler;
- messages to stderr, or through one process-wide function with the signature
  of `syslog(3)` set by `SetLibraryReport()`;
- structured exceptions of Windows x64 inside DLLs with `Exception.c`, an
  optional provider: `RaiseException`, `RtlUnwindEx`, `RtlVirtualUnwind` and
  the rest over `.pdata`, `__try`/`__except`/`__finally`, the consolidated
  unwinds C++ catch blocks are built on, nested and collided exceptions; a
  guard of the host (`TryLibraryCall`) takes what the DLL does not, after its
  frames are unwound (with the type, what() and bytes of a C++ exception of
  MSVC copied before, and its object destroyed as by `catch (...)`); outside
  of guards such an exception goes to
  `SetUnhandledExceptionFilter`, then is reported and aborts. Faults of the
  processor inside DLLs (an access violation, a division by zero, an illegal
  instruction) are raised as Windows raises them once the host calls
  `RegisterLibrarySignalHandler()`, other faults and signals go to the
  handlers the host had. Checked on
  generated DLLs, on `__try` code of clang, on C++ exceptions of MinGW g++
  (libgcc and libstdc++ as they are) and of the static CRT of MSVC
  (`__CxxFrameHandler3` in a DLL built by clang-cl, which also runs stdio and
  files of its UCRT there), also against Wine;
  `__CxxFrameHandler4`, whose tables only MSVC emits, has not run on it yet;
- observers of loads and unloads, and two of them on top: `FrameBridge.c`
  translates the `.pdata` of DLLs into DWARF CFI for libgcc and libunwind, so
  backtraces of fault handlers pass through DLL frames, epilogues included;
  `SymbolBridge.c` puts each image inside an ELF object of ld.so, so `dladdr`,
  `dlsym`, `dl_iterate_phdr` and gdb see its functions (with FrameBridge the
  object carries the CFI too, and gdb unwinds through DLL frames).

## Where the line is

Everything past that is Windows itself, which is what Wine is for: the
dynamic CRT (`vcruntime140`, `msvcp140`, `ucrtbase`), files past what stdio of
a static CRT does with them (directories, attributes, sharing modes,
overlapped I/O), consoles, the registry, real locales, 32-bit images and images
that are not large address aware. A DLL that needs those belongs in Wine; the
tools below tell on which side a DLL is.

## Quick start

```bash
make check
```

builds the loader, the tools and the example, generates small test DLLs with a
Python script (no Windows toolchain is needed) and runs the tests on them.
`make wine-oracle` compares the exceptions with Wine (it needs mingw-w64 and
Wine, clang for a DLL with `__try`, g++ of mingw-w64 for a DLL with C++
exceptions, clang-cl and lld for the same DLL with the static CRT of MSVC when
`XWIN=` names the output of `xwin splat`, which downloads the CRT and SDK of
Microsoft under its license). Modes whose toolchain is missing are skipped and
named in the verdict; `REQUIRE="mingw msvc"` makes such a skip a failure.

Using it in a program:

```c
#include <syslog.h>
#include "LoadLibrary.h"

typedef int (LIBRARY_ABI *Function)(int value1, int value2);

SetLibraryReport(syslog);       // optional: stderr by default, NULL turns messages off

struct Module* image = LoadLibrary("Library.dll", NULL);
if (image == NULL)
  fprintf(stderr, "%s\n", GetLibraryErrorText(GetLibraryLastError()));

PrepareLibraryThread();         // in every thread that calls into a DLL
AttachLibrary(image);           // only if the DLL needs DllMain and its CRT startup

Function function = (Function)GetProcAddress(image, "Add");
int result = function(2, 3);

FreeLibrary(image);
```

Compile `Loader/LoadLibrary.c` and `Loader/Kernel32.c` into the program and
link the objects directly: `Kernel32.c` registers itself in a constructor and
nothing refers to it, so a static archive would lose it. Functions given to a
DLL and pointers to its exports use `LIBRARY_ABI` (`__attribute__((ms_abi))`).
The full example is `Examples/Call.c`.

## Tools

- `Tools/loadlibrary-check [--attach] library.dll` loads the DLL with the real
  loader and tells why it fails, what stays unresolved (grouped by the side of
  the line), with `--attach` whether `DllMain` passes, and which parts of the
  loader the DLL needs (`Kernel32.c`, `AttachLibrary`, the TEB, the stack,
  `Exception.c`, the handler of faults, the bridges).
- `Loader/FrameBridge.c` and `Loader/SymbolBridge.c` are optional: link their
  objects like `Kernel32.o`, and the usual `backtrace()`, `_Unwind_Backtrace`,
  libunwind and `dladdr` of a fault handler go through DLL frames and name
  them. `Loader/Exception.c` is linked the same way.
- `Tools/LibraryCheck.py library.dll [export ...]` walks the call graph from
  the exports you need (with `objdump`) and lists the imports and TEB fields
  they reach, so error paths can be told from normal work, and the parts of
  the loader each export needs.

## Documentation

- [Documentation/Design.md](Documentation/Design.md): how it works, memory
  layout, TEB, TLS, `AttachLibrary`, exceptions, providers, assessing a new
  DLL.
- [Documentation/TODO.md](Documentation/TODO.md): known gaps and how to close
  them.

## License

MIT, see [LICENSE](LICENSE).
