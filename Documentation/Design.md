# LoadLibrary: design

A minimal loader of Windows x64 DLLs (PE32+) into a Linux x86-64 process.
It runs a DLL's computational exports directly, in the caller's thread, with
no Wine, no separate process and no IPC.

Files:

| File | What |
|---|---|
| `Loader/LoadLibrary.h` | API: `LoadLibrary`, `GetProcAddress` (also by `LIBRARY_ORDINAL`), `FreeLibrary`, `PatchLibrary`, `PrepareLibraryThread`, `PrepareLibraryStack`, `MakeLibraryCall`, `LIBRARY_CALL`, `LIBRARY_PROCEDURE`, `SetLibraryStack`, `GetLibrarySecurityCookie`, `TryLibraryCall`, `RegisterLibrarySignalHandler`, `AttachLibrary`, `GetLibraryLastError`, `GetLibraryUnresolvedImports`, `GetLibraryAddressName`, `SetLibraryReport`, providers (`LIBRARY_PROVIDER`, `LIBRARY_IMPORT`, `RegisterLibraryProvider`, `FindLibraryImport`), observers (`LIBRARY_OBSERVER`, `RegisterLibraryObserver`) |
| `Loader/LoadLibrary.c` | Loader: mapping, relocations, imports, exports, protections, TEB, TLS, registries of providers and modules |
| `Loader/Kernel32.c` | KERNEL32.dll functions on top of Linux, the provider registers itself (no header: nothing refers to it) |
| `Loader/FrameBridge.c` | Optional observer: unwind information of DLLs (`.pdata`) translated into DWARF CFI for libgcc and libunwind, so traces pass through DLL frames |
| `Loader/SymbolBridge.c` | Optional observer: each image inside an ELF object of ld.so, so `dladdr`, `dlsym` and `dl_iterate_phdr` know it |
| `Loader/Exception.c` | Optional provider: structured exceptions of Windows x64 raised and handled inside DLLs (`RaiseException`, `RtlUnwindEx`, `RtlVirtualUnwind`, `__C_specific_handler`...), guards of the host (`TryLibraryCall`) for what DLLs do not handle, faults of the processor in DLLs as exceptions (`RegisterLibrarySignalHandler`) |
| `Tests/Kernel32Test.c` | Calls the provider's functions through ms_abi pointers |
| `Tests/ExceptionTest.c` | Exceptions raised and handled inside a generated DLL: filters, termination handlers, consolidation, nested and collided ones, guards of the host, `RtlVirtualUnwind` |
| `Tests/WineOracle.c`, `Tests/WineOracle.py` | The same scenarios, `RtlVirtualUnwind` at every instruction of the generated DLLs, a DLL of clang with `__try`/`__except`/`__finally` and a DLL with C++ exceptions built by MinGW g++ and by clang-cl with the static CRT of MSVC (which also runs stdio and files of its CRT), run here and under Wine and compared (`make wine-oracle`; `WineGuard.S`, `WineRunner.c`, `WineSEH.c`, `WineCxx.cpp` are the Windows side) |
| `Tests/FrameBridgeTest.c` | Traces from a callback and from a signal handler through DLL frames, with libgcc, libunwind and a baseline without the bridge |
| `Tests/SymbolBridgeTest.c` | `dladdr`, `dlsym`, `dl_iterate_phdr` on wrapped images, a trace named by `dladdr` alone |
| `Tests/LoadLibraryTest.py`, `Tests/LoadLibraryTest.c` | Generator of small test DLLs (no Windows toolchain needed) and the test of the loader on them |
| `Tools/LibraryCheck.c`, `Tools/LibraryCheck.py` | `loadlibrary-check` (does the DLL load, what is unresolved, does `DllMain` pass, which parts of the loader it needs) and the static check of what the needed exports reach and need |
| `Examples/Call.c` | The smallest use: load a DLL, call an export |
| `Documentation/TODO.md` | Known gaps and how to close them |

## The goal: a DLL native to the process

The loader does not make the process a Windows one. It makes a DLL a part of
a Linux process built by GCC, as native as a shared object: what Windows
describes about a DLL in its own terms is translated into the terms of the
toolchain the process already has, and the tools of the host need to know
nothing about PE.

| Windows describes | Here it becomes | By |
|---|---|---|
| Exports and their calling convention | Pointers to functions called with `ms_abi` | the loader, `LIBRARY_ABI` |
| `.pdata` and `UNWIND_INFO` | DWARF CFI for libgcc, libunwind and gdb | `FrameBridge.c` |
| Exports and functions of `.pdata` | Symbols of an ELF object of ld.so for `dladdr`, `dlsym` and gdb | `SymbolBridge.c` |
| Imports of Win32 | Functions of the host behind providers | `Kernel32.c`, providers |
| An exception the DLL does not handle | The record at a guard of the host, or a report and an abort | `Exception.c`, `TryLibraryCall` |
| A fault of the processor in a DLL | An exception of Windows there; a signal for the handlers of the host when nothing handles it | `Exception.c`, `RegisterLibrarySignalHandler` |

Windows is emulated only where Linux has nothing to translate to, and only
for the frames of DLLs: the TEB and the PEB on `gs:`, the dispatch of SEH
over the frames of DLLs with their own language handlers. Even there the edge
is translated: what leaves the frames of DLLs leaves as something the host
knows (a return from a guard, a report and an abort), and the unwinders of the
host walk the same frames the dispatch of SEH does.

That is the difference from Wine, which makes the process a Windows one, with
its own loader, unwinder, exception dispatch and debugger, and from
taviso/loadlibrary, which emulates Win32 around one DLL (below). A change is
measured by whether it makes a DLL more native to the process, not by how much
of Windows it adds.

## Why not Wine, and why not taviso/loadlibrary

Wine runs a DLL in its own process, so the caller needs a separate process,
a pipe or shared memory to talk to it, and Wine packages on every host.

[taviso/loadlibrary](https://github.com/taviso/loadlibrary) was made for one
DLL, mpengine: it loads 32-bit PE and, since November 2026, x64 too, and takes
the opposite approach: it *emulates* Windows with about 50 files of Win32
implementations (heap, files, threads, SEH, TLS, registry...) and brings
hooking (subhook, Zydis on x64) along. Its x64 unwinder (`RtlVirtualUnwind`)
serves SEH inside the DLL; the unwinders of the host are not told about the
frames of the DLL.

This loader takes the minimal approach. It proves that the exports a caller needs do
not need an environment, and closes every remaining gap explicitly: a patch, a
refusal, or a thunk that aborts with the name of the import. Environment is
added only when a DLL actually needs it, one function at a time, through
providers. The loader itself knows nothing about any emulated DLL.

## Where the line is, and when to use Wine

The loader covers what is cheap to do right: computational DLLs with a
statically linked CRT, their relocations, imports, dependencies, static TLS,
`DllMain` and the startup of the CRT. Everything past that is Windows itself,
which is what Wine exists for:

- the dynamic CRT: `vcruntime140.dll`, `msvcp140.dll` and `ucrtbase.dll`, which
  import hundreds of functions of NTDLL and KERNEL32;
- files past what stdio of a static CRT does with them (directories,
  attributes, sharing modes, overlapped I/O), consoles, the registry, real
  locales, `KUSER_SHARED_DATA`, 32-bit pointers of images that are not large
  address aware.

Implementing that piece by piece would grow into a second Wine. So there are
two steps: a DLL inside the line runs in the process through this loader; a
DLL outside it runs in a separate process under Wine, behind a pipe or shared
memory.

To see on which side a DLL is, run the tools of Assessing a new DLL below:

- imports of `vcruntime*`, `msvcp*`, `ucrtbase` or `api-ms-win-crt-*`: the
  dynamic CRT, Wine;
- `RaiseException`, `RtlUnwindEx` or `__C_specific_handler` reachable from the
  exports in normal work (not only from `__report_gsfailure`): exceptions,
  link `Exception.c`; a `__try` that has to catch a fault of the processor:
  link it and call `RegisterLibrarySignalHandler()`;
- imports of `msvcrt.dll` from a DLL of MinGW: its static libgcc and
  libstdc++ call a few functions of memory and strings in normal work (stdio
  only to report `std::terminate`), a provider of the host covers them, as
  the one in `Tests/WineOracle.c`;
- stdio and the files of a static CRT (`fopen`, `fread`, `fwrite`, `fseek`,
  `rename`, `remove`, `printf` to the standard streams): this loader, see the
  files of `Kernel32.c` below; other file functions (directories, attributes,
  wide searches), the registry or the console reachable from the exports:
  Wine, unless a few of them are worth a provider;
- only computation, the heap, synchronization, time and the startup of a
  static CRT: this loader.

## How it works

1. **Identity.** A file that is already loaded (the same device and inode) is
   shared: its counter grows, and the providers of this call are not applied
   (a warning if they differ). A different file with the name of a loaded
   module is loaded, with a warning: imports by that name keep resolving to
   the first one, as in Windows.
2. **Validation.** `MZ`, `PE\0\0`, machine `0x8664`, optional header magic
   `0x20b` (PE32+), `IMAGE_FILE_LARGE_ADDRESS_AWARE` (see Memory layout).
3. **Mapping.** An anonymous RW mapping of `SizeOfImage`, anywhere, or exactly
   at `ImageBase` (`MAP_FIXED_NOREPLACE`) for an image with stripped
   relocations; a taken `ImageBase` is a failure. Headers and every section are
   copied to their RVAs, and the BSS tail stays zero. Every RVA read from the
   image is bounds-checked (`GetAddress`, `GetString`).
4. **Relocations.** `IMAGE_REL_BASED_DIR64` gets the delta added. `ABSOLUTE`
   is skipped. Any other type is refused. An empty `.reloc` is fine: such a
   DLL has no absolute pointers.
5. **Registration.** The module is put into the registry of modules before
   its imports are bound, so a dependency that imports back from it (a cycle)
   finds it.
6. **Imports.** Regular and delayed imports are bound the same way, at load
   time. For delayed ones the IAT gets final addresses and the module handle
   slot is filled, so `__delayLoadHelper2` of the DLL is never called (the old
   VA format of delayed imports is refused). Every import `MODULE!Function`,
   by name or by ordinal, is resolved in this order:
   1. providers given to `LoadLibrary` by the caller (inherited by the
      dependencies it loads);
   2. registered providers of `MODULE`;
   3. exports of the real PE module `MODULE`. It is shared if it is already
      loaded, or loaded from the directory of the importing image (the name as
      is, then in lower case). Providers **overlay** the real DLL: they
      replace some of its functions, and the rest comes from the file. A DLL
      that exists only as an emulation (`KERNEL32.dll`) is simply not on
      disk, so its missing functions go to step 4;
   4. a 48-byte thunk `mov rcx, <name>; mov rdx, <module>; mov r8, <image>;
      jmp [rip]; <HandleUnresolvedImport>`. Calling it reports
      `PE image A.dll called unsupported import B.dll!Nope, aborting`
      (`B.dll!#99` for an ordinal) through the report function, and
      aborts.

   An entry with `function == NULL` in step 1 or 2 forbids the import (step
   4), even if the real DLL has the function. Providers know names only, so
   an import by ordinal goes straight to step 3. A missing dependency without
   a provider is reported as a warning, and only its functions abort, when
   called.

   An unexpected call is therefore never silent and never undefined.
   Messages of the loader and of both bridges go to one process-wide
   function set by `SetLibraryReport()`, which has the signature of
   `syslog(3)`: `syslog` itself can be passed, or any function like it. By
   default they go to stderr, NULL turns them off. The parts of
   the loader see the current function as `LibraryReport`, declared under
   `LIBRARY_PRIVATE` only.
7. **Protections.** Headers get R, and each section gets its own R/W/X from
   its characteristics. This happens inside `LoadLibrary`, because
   dependencies have no caller that could do it. An image with SectionAlignment
   below the page size has sections sharing pages, so it is one RWX region.
8. **Patches.** `PatchLibrary(pattern, replacement)` replaces a byte pattern
   in executable sections only if it occurs **exactly once**. It lifts the
   protection of the page for the write and then restores it. On any other
   count it returns that count, and the caller refuses the DLL as an unknown
   build.
9. **Exports.** `GetProcAddress` looks up by name, or by ordinal with
   `LIBRARY_ORDINAL(n)` (as `MAKEINTRESOURCE` in Windows). A forwarded export
   `OTHER.Function` or `OTHER.#n` is resolved like an import of `OTHER.dll`
   with the providers of the forwarding module's first load. The forwarding
   module owns the reference. A loop of forwards ends with NULL.
10. **Unloading.** `FreeLibrary` decreases the counter and collects the
   registry. The counter of a module is the sum of outside references
   (`LoadLibrary` calls) and references from dependency lists of other
   modules. A module is alive when it has outside references or an alive
   module depends on it; the rest goes away at once, cycles included (for
   example D ↔ E made by a loop of forwards).

`LoadLibrary` never runs code of the DLL: no `DllMain`, no CRT startup, no
TLS callbacks. A DLL that needs them is initialized explicitly with
`AttachLibrary` (below).

### Memory layout

A DLL does not need the address space of a Windows process. Only an image
without relocations has to sit at its `ImageBase`, and that is the usual case
for `.exe` files (linked with `/FIXED`, `.reloc` stripped). A DLL is built to
be loaded anywhere: it has `.reloc`, and normally `DYNAMIC_BASE` (ASLR). The
loader takes any address from `mmap` and adds the delta to every absolute
pointer listed in `.reloc`. x64 code itself is RIP-relative, so only pointers
in data (vtables, dispatch tables, strings in tables) are fixed up. The only
requirement is that the whole image is one contiguous mapping, which it is.

What can still tie a DLL to Windows addresses:

- **Stripped relocations** (a DLL linked `/FIXED`): it is mapped at its
  `ImageBase` with `MAP_FIXED_NOREPLACE`. `0x180000000` is usually free in a
  Linux process; when it is taken, the load fails with a report.
- **Not large address aware:** the code may keep pointers in 32 bits. Linux
  mappings and malloc are above 4 GB, so such an image is refused. Supporting
  it would need `MAP_32BIT` for the image and every allocation it gets.
- **`KUSER_SHARED_DATA` at `0x7ffe0000`:** some code reads time or CPU
  features from it without calling the system (taviso/loadlibrary maps it).
  To check, grep the disassembly for `0x7ffe0`.
- **TEB through `gs:`** (below).

### Calling convention

Windows x64 code uses the Microsoft ABI. GCC and Clang support it with
`__attribute__((ms_abi))`, provided as `LIBRARY_ABI`. Use it on both sides:

- typedefs of exports you call: `typedef void (LIBRARY_ABI *Function)(void*);`
- implementations you give to the DLL: `static void* LIBRARY_ABI HeapAlloc(...)`

The compiler then handles shadow space, argument registers and the callee-saved
xmm6–xmm15 itself. No assembler glue is needed.

### TEB and segment registers

Windows code reaches the TEB through `gs:`. A Linux thread has no TEB (the GS
base is 0), so any such access is SIGSEGV. The typical case is MSVC
`__chkstk`, which reads `StackLimit` from `gs:[0x10]` in functions with more
than a page of locals:

```
65 4c 8b 1c 25 10 00 00 00    mov r11, gs:[0x10]
```

`PrepareLibraryThread()` gives the calling thread a TEB and points GS at it
with `arch_prctl(ARCH_SET_GS)`. glibc on x86-64 does not use GS. The TEB has
the real stack of the thread from `pthread_getattr_np` (StackBase at 0x08,
StackLimit at 0x10), Self (0x30), ClientId (0x40, 0x48), the array of static
TLS blocks (`ThreadLocalStoragePointer`, 0x58), the PEB (0x60),
`LastErrorValue` (0x68, kept there by `GetLastError`/`SetLastError` of
`Kernel32.c`) and the slots of `TlsAlloc` (0x1480). The PEB has
`BeingDebugged` = 0, `ProcessHeap` (0x30, set by `Kernel32.c`), the number of
processors and the version of Windows 10 (10.0.19045). The rest is zero. With it `__chkstk` probes the stack page
by page as in Windows, and a frame larger than the stack stops at the guard
page instead of writing past it. The TEB is freed with the thread.

The loader cannot hook threads it does not know, so a module calls
`PrepareLibraryThread()` in every thread before calling into a DLL. It costs
one check of a thread-local variable after the first call, so a module can
call it in each of its entry points.

`PatchLibrary` stays for code that a TEB cannot satisfy.

### Stacks for Windows code

`MakeLibraryCall(function, ...)` calls `function(va_list)` of System V on a
stack of the loader for the calling thread, and the function calls the DLL
through pointers declared with `LIBRARY_ABI`, so the compiler still handles
the ABI. For the usual case the proxy is generated:
`LIBRARY_CALL(Encoder, int, void*, const int16_t*)` declares `EncoderFunction`,
`MakeEncoderCall(function, ...)` that returns the result and
`TryEncoderCall(&exception, &result, function, ...)` that returns 0 or -1 for
an exception at the guard (`TryLibraryCall`, or a plain call without
`Exception.c`); `LIBRARY_PROCEDURE` does the same for a function of `void`.
Up to 8 arguments, each passed to the proxy by a pointer to it, so `va_arg()`
promotes nothing and the proxy fetches them in order; anything else (more
arguments, variadic functions) is written by hand. `PrepareLibraryStack()` prepares the thread and maps its stack once
(1 MB by default, a guard page below, freed with the TEB). During the call:

- the TEB describes that stack (StackBase, StackLimit), so `__chkstk` probes
  it and an overflow stops at its guard page;
- `SwitchLibraryStack` keeps the frame of the caller at the top of the stack
  and its CFI (`DW_CFA_def_cfa_expression`) reads it there, so libgcc,
  libunwind and gdb go from the frames of the DLL (FrameBridge) back to the
  stack of the thread;
- the stack lies below the stack of the thread: gdb stops a backtrace at a
  caller whose frame is below the frame it called, and `longjmp()` of
  `_FORTIFY_SOURCE` refuses to jump down to a lower stack;
- a nested call (a callback of the DLL calls into it again) stays on the same
  stack below the outer frames.

A call left without return (`longjmp()`, an exception, `pthread_exit()`) does
not restore the TEB. The next call made on the stack of the thread at or above
the frame of the left one gives the TEB the stack of the thread back and takes
the stack for Windows code again, as does the exit of the thread before
`DLL_THREAD_DETACH`. A live call always has that frame among its callers: a
signal handler that comes during a call runs below it or on the alternate
stack, which `sigaltstack()` tells. A call left from deeper than the next one
stays until a call comes at or above its frame, one left from another stack
(the alternate stack of signals, a context of `swapcontext()`) until the
thread exits; calls in between run directly, as nested ones. The call is
marked before the TEB changes and unmarked after it is restored, so a signal
handler that sees no call sees the TEB of the thread.

Code that reads its frames before it writes them then sees only its own
earlier frames, whatever the thread did before the call. MSVC code keeps
cookie ^ rsp in its frames (/GS), so a DLL that reads such a stale slot sees a
value that depends on the address of its stack. `SetLibraryStack(size, window,
function, context)` places the stacks in windows of a power of two that
`function` accepts, a module can keep the bits of rsp that such a value takes
in the range it needs. `GetLibrarySecurityCookie()` gives the address of the
cookie: SecurityCookie of the load configuration, or the default value of MSVC
next to its complement in a writable section (images without a load
configuration).

### Static TLS

A TLS directory (`__declspec(thread)`, C++ `thread_local`) gets one of 128
indexes, written to `AddressOfIndex` of the image. Every prepared thread has
its own block of each such module: a copy of the template with the zero fill
after it, in the array at `gs:[0x58]`. A thread prepared before the module
was loaded gets the block on its next `PrepareLibraryThread()`: every change
of the environment bumps a generation, and a thread whose generation differs
brings itself up to date (one comparison otherwise). Blocks of a freed module
are released by each thread on its next synchronization or at its exit.

### Initialization: AttachLibrary

`AttachLibrary(image)` runs the initialization of the image in the calling
thread, as Windows does on a load: dependencies first, then the TLS callbacks
and `DllMain` with `DLL_PROCESS_ATTACH` (TLS callbacks before `DllMain` on
attach, after it on detach). Afterwards:

- a thread gets `DLL_THREAD_ATTACH` on its next `PrepareLibraryThread()` and
  `DLL_THREAD_DETACH` at its exit; `DisableThreadLibraryCalls()` silences
  `DllMain` for threads, TLS callbacks still run;
- `FreeLibrary` sends `DLL_PROCESS_DETACH` when the module goes away, in the
  reverse order of attachment;
- `DllMain` returning FALSE is reported, the image stays loaded and not
  attached.

The startup code of a statically linked MSVC CRT works on the functions of
`Kernel32.c` below: checked on a real DLL, its `DllMain` returns TRUE, and the
exports compute the same results after it as before it, also in a new thread;
and on a DLL built by clang-cl against the CRT of a current MSVC (vcruntime and
the UCRT, `WineCxx.cpp`), whose static constructor and C++ exceptions run as
under Wine, in threads too.

## What DLLs it can load

**Works:** x64 DLLs whose exports only compute: codecs, signal processing,
crypto cores, where the caller allocates the context and the export works on it.

**Does not work yet, and how to fix:**

| Need of the DLL | Symptom | Fix |
|---|---|---|
| Calls a Win32 import (heap, files, time...) | abort with the import name | Add the function to a table (below) |
| Needs `DllMain` / CRT init (C++ static constructors, tables built at startup, CRT heap) | Wrong results or a crash in CRT code | `AttachLibrary`, and the imports its startup asks for |
| `gs:` access in a thread without `PrepareLibraryThread()` | SIGSEGV on an address < 0x2000 | Call it in that thread |
| Fields of the TEB or PEB beyond the ones above | Wrong values (zero) | Fill them in `PrepareLibraryThread` |
| Locale beyond Latin-1, the environment of the process | Characters above 0xff have no type, `GetEnvironmentStrings` is empty | Extend `Kernel32.c` |
| SEH or C++ exceptions thrown inside the DLL | abort in `RtlUnwindEx` / `RaiseException` | Link `Exception.c` (see Exceptions) |
| `__try` around a fault of the processor (access violation, division by zero) | The signal (SIGSEGV, SIGFPE) kills the process | `RegisterLibrarySignalHandler()` of `Exception.c` (see Exceptions) |
| 32-bit DLL | Refused at load | Not possible in a 64-bit process |

Backtraces of crashes stop at DLL frames: the DLL has `.pdata` but no DWARF.
`FrameBridge.c` and `SymbolBridge.c` close that (below). `GetLibraryAddressName(address, buffer,
length)` names such an address as `A.dll+0x1003 (Twice+0x3)` (the nearest
export), or `A.dll import thunk`. It does not allocate and only tries the
lock, so a fault handler may call it.

## Observers: FrameBridge and SymbolBridge

The loader knows nothing about debuggers and unwinders, as it knows nothing
about emulated DLLs. Observers (`LIBRARY_OBSERVER`, or
`RegisterLibraryObserver`) are a chain in the order of registration, process
wide like the loader itself, as `la_objopen` and `la_objclose` of rtld-audit:

- `LIBRARY_EVENT_MAPPING` before an image is mapped: the PE file is in
  `image->file`, and an observer may provide the memory of the image (the
  first one does, the rest see `image->base` set); images with stripped
  relocations are not offered, they need their `ImageBase`;
- `LIBRARY_EVENT_LOADED` when a module is ready (relocated, bound, protected,
  before `LoadLibrary` returns it, for every dependency too);
- `LIBRARY_EVENT_UNLOADING` before it goes away (`FreeLibrary` and the
  collector, cycles included);
- `LIBRARY_EVENT_UNMAPPING` to the observer that provided the memory, to take
  it back (also after a load that failed).

A failed load is not published. Registration replays the loaded modules,
unregistration their unloading. Observers run with the lock of the loader
held and must not load or free libraries.

Two observers come with the loader. Each registers itself and nothing refers
to it, as `Kernel32.c`: link the object and it works. They are independent,
either or both can be linked, and a fault handler of the host needs nothing
of the loader's API: its usual `_Unwind_Backtrace`, libunwind and `dladdr`
see DLL frames.

### FrameBridge: unwinding through DLL frames

`FrameBridge.c` makes DLL frames unwindable. For every image it:

1. reads `.pdata` and the `UNWIND_INFO` of each function (chained ones
   included) and translates the unwind codes into DWARF CFI: pushes, fixed
   allocations, the frame register (`UWOP_SET_FPREG`, so a dynamic allocation
   below it unwinds too), saves by `MOV` relative to the frame base of Windows;
2. finds epilogues by code, as the unwinder of Windows does: they are
   canonical (`add rsp, N`, `lea rsp, [frame + D]` or `mov rsp, r11` of MSVC,
   the pops of the prolog in reverse, `ret` or a jump out of the function, a
   tail call through a register included), and the pattern is checked against
   the prolog, so each one gets rows of its own;
3. gives rows of their own to constants the Intel compiler loads through the
   stack (`push imm8`, `pop reg`) in bodies without a frame register:
   `UNWIND_INFO` does not describe them, and the unwinder of Windows misses the
   frame at the `pop`;
4. covers gaps of executable sections between functions as leaves (the return
   address at `[rsp]`), which is what Windows assumes for code without
   `.pdata`;
5. registers the `.eh_frame` it made in libgcc (`__register_frame`, then one
   lookup so libgcc sorts it now and not in a fault handler that may have
   interrupted `malloc`) and in libunwind (`_U_dyn_register` with a search
   table next to the image), and removes both before the image is unmapped.
   An image that ld.so already knows the CFI of (inside an object of
   SymbolBridge with `PT_GNU_EH_FRAME`) is left to ld.so.

The translation reads the PE through a function (an RVA to a pointer), so it
works on a mapped image and on the file alike: `MakeLibraryFrames` gives it to
SymbolBridge, with pointers relative to themselves.

Both unwinders are weak references: what the process does not have is
skipped, and libunwind support is compiled in when its headers are there.

Not described: nonvolatile XMM registers (the System V caller does not keep
them, and libunwind refuses DWARF registers above 16) and
`UWOP_PUSH_MACHFRAME` (interrupt frames; its function gets no FDE, with a
warning).

libunwind (1.8) refuses the CFI GCC makes for an `ms_abi` function of the
host, which saves xmm6–xmm15 (DWARF registers 17–32): its traces stop at such
a function, for example a provider of `Kernel32.c` or a callback given to a
DLL. libgcc passes through them.

### SymbolBridge: DLLs as objects of ld.so

`SymbolBridge.c` makes images known to ld.so, so `dladdr`, `dlsym`,
`dl_iterate_phdr`, gdb and perf see them. At `LIBRARY_EVENT_MAPPING` it builds
a small ELF object in a memfd and opens it with `dlopen`:

- the first `PT_LOAD` is the image itself: `SizeOfImage` of zeroes, readable
  and writable; the loader puts the PE there and protects its sections as
  usual;
- the second `PT_LOAD` holds `.dynamic`, `.hash`, `.dynsym` and `.dynstr`:
  the exports, and the functions of `.pdata` without a name as `dll+0x1040`,
  with their sizes (`dladdr` of glibc matches a symbol of size 0 at its exact
  address only); a chained fragment carries the name of its function, and
  parts of one function that follow one another (MSVC splits functions into
  several entries of `.pdata`, not always chained: such a part repeats the
  operations of the prolog at offset 0, while a function starts with no
  frame) are one symbol;
- with FrameBridge linked, the same part also has the `.eh_frame` of the
  image (translated from the file) and `.eh_frame_hdr` with
  `PT_GNU_EH_FRAME`: libgcc, libunwind and gdb find the CFI through ld.so, as
  for any shared object, and FrameBridge has nothing to register;
- `PT_GNU_STACK` keeps the stacks of the process not executable;
- section headers at the end of the file, for gdb and other readers of the
  file (ld.so needs none).

ld.so runs nothing of it: no `DT_NEEDED`, no initializers. At
`LIBRARY_EVENT_UNMAPPING` the object is closed. It is opened as
`/proc/<pid>/fd/N` of its memfd, which stays open while the image lives: that
is `dli_fname` of `dladdr` and `l_name` for gdb, which opens that path in its
own process (so not `/proc/self`; images are not meant for forked children).
The memfd is named after the DLL, so `readlink` of that path and
`/proc/<pid>/maps` show `/memfd:name.dll (deleted)`, and `DT_SONAME` is the
name too. The handle of `dlopen` is the `link_map` of the object in glibc, so
`dladdr1(RTLD_DL_LINKMAP)` gives a handle for `dlsym`.

gdb sees such an object as a shared library: `info sharedlibrary` lists it,
`bt` names DLL frames and unwinds through them.

Limits: leaf functions without `.pdata` have no name unless exported (the
module and its base are still known); images with stripped relocations are
mapped by the loader at their `ImageBase` and stay unknown to ld.so.
`dlopen` runs with the lock of the loader held: a shared object that
registers providers or observers in its constructors must not be opened while
another thread loads DLLs, since that takes the two locks in the opposite
order.

### Checked on a real MSVC DLL

A profiling timer interrupts encoding and decoding, the handler unwinds and
names frames by `dladdr` only. Without the bridges no sample inside the DLL
unwinds to the host; with them all samples do (thousands for each unwinder,
FrameBridge alone or with the CFI inside the objects of SymbolBridge), and
97 % of the DLL frames get a name (the rest are leaves).

## Exceptions: Exception.c

`Exception.c` is an optional provider of `KERNEL32.dll` and `ntdll.dll`,
linked like `Kernel32.o`: structured exceptions of Windows x64 (SEH) raised
and handled inside DLLs. It gives `RaiseException`, `RtlRaiseException`,
`RtlUnwindEx`, `RtlUnwind`, `RtlCaptureContext`, `RtlRestoreContext`,
`RtlVirtualUnwind`, `RtlLookupFunctionEntry`, `RtlPcToFileHeader` and
`__C_specific_handler`. The language handlers are those of the DLL:
`__C_specific_handler` serves `__try`, `__except` and `__finally` of C, and
`__CxxFrameHandler3`/`4` of a static MSVC CRT build C++ `throw` and `catch`
on the functions above, as `_GCC_specific_handler` of MinGW does.

How it works, as in Windows:

- `RaiseException`, `RtlRaiseException` and `RtlUnwindEx` are entries in
  assembly that capture the CONTEXT of their caller, as it is after the
  return, and give it to the dispatcher. So the `ExceptionAddress` of
  `RaiseException` and the context its filters get are those of the caller;
  in Windows it raises from a frame of its own, and both point inside
  `KERNELBASE!RaiseException`;
- phase 1 walks the frames from the raise up, as `RtlDispatchException`. A
  frame of a PE image is unwound by its `.pdata` and `UNWIND_INFO` with the
  rules of `RtlVirtualUnwind`: epilogues are recognized by code, chained
  information is followed, a gap without `.pdata` is a leaf. Its language
  handler is called when the address is past the prolog and not in an
  epilogue. `ExceptionContinueExecution` restores the context (for a
  noncontinuable exception it raises `STATUS_NONCONTINUABLE_EXCEPTION`), any
  disposition but the four of Windows raises `STATUS_INVALID_DISPOSITION`;
- phase 2, `RtlUnwindEx`, calls the handlers of the frames from its caller up
  to the target frame with `EXCEPTION_UNWINDING` (`EXCEPTION_TARGET_UNWIND`
  on the target), then the target continues at the given address with the
  value in RAX;
- `STATUS_UNWIND_CONSOLIDATE` (a catch block of C++): the callback in the
  record runs below the frames of the unwind and returns the address to
  continue at, so a rethrow from the catch block searches from it to the
  frame of its function, not through the frames already unwound;
  `STATUS_LONGJUMP` (`longjmp()` of MSVC) takes the registers from the jump
  buffer.

Frames of the host:

- the walk ends at the first frame of the host. A guard of the host takes the
  exception there (below). Without one, an exception that gets there
  unhandled goes to `UnhandledExceptionFilter` of the registered
  `KERNEL32.dll` (in `Kernel32.c` the filter of `SetUnhandledExceptionFilter`
  decides), then it is reported, `PE image: exception 0xe0000004 at
  Y.dll+0x113a (ThrowerCall+0x6) is not handled, aborting`, and aborts. An
  unwind that would cross a frame of the host aborts too, unless it goes to a
  guard. The host knows nothing of SEH otherwise: a DLL cannot catch what the
  host raises;
- handlers are called through a stub whose return address tells the walk
  which dispatch or unwind called the handler, as the frames of
  `RtlpExecuteHandlerForException` and `RtlpExecuteHandlerForUnwind` do in
  Windows. An exception raised inside a handler is nested
  (`EXCEPTION_NESTED_CALL`, the search goes on from where the first one was
  raised), an unwind that reaches a handler of another unwind collides with
  it (`EXCEPTION_COLLIDED_UNWIND`, it goes on from the frame whose handler was
  running);
- a handler of the host (`__C_specific_handler` here, or a callback given to
  the DLL) calls filters, termination handlers and `RtlUnwindEx` from frames
  of the host. Running handlers are a list per thread, and from a frame of the
  host the walk goes on at the innermost handler running above it;
- every stack pointer of the walk has to lie in the stack the TEB describes
  (`StackLimit`, `StackBase`): the one of the thread, or the one of
  `MakeLibraryCall` during a call. Out of it the exception is unhandled with
  `EXCEPTION_STACK_INVALID`, and an unwind aborts.

A guard of the host, `TryLibraryCall(&exception, function, ...)`, is the
`__except` of the host. It runs `function` as `MakeLibraryCall` does (one
function of `va_list` fits both) and returns its result, with
`exception.code` 0. An exception raised under it that frames of DLLs do not
handle stops at the first frame of the host below the guard, as at a frame
whose filter returns `EXCEPTION_EXECUTE_HANDLER`:

- `exception` gets the record before the unwind: the code, the
  noncontinuable flag, the address, the parameters;
- phase 2 unwinds the frames of DLLs up to the guard, their `__finally`
  blocks and C++ destructors run; an exception raised by one of them that
  gets to the guard collides with the unwind and replaces the record;
- the guard lands where it was entered, as `longjmp()`: frames of the host
  between it and the DLL are gone without cleanup, so the function given to
  it should only call the DLL. The TEB gets the stack of the guard back (a
  call of `MakeLibraryCall` left by the unwind is over with the next one),
  MXCSR and the x87 control word are those of the entry, and `TryLibraryCall`
  returns 0.

A guard takes every exception that gets to it, there is no filter of the
host. Guards are a list per thread next to running handlers, and the walk
takes the innermost of both above a frame of the host: a guard inside a filter
of a DLL takes what its call raises, guards nest. Pointers among the
parameters (the object of a C++ exception, `0xe06d7363`) point into frames
that are gone by the return. So when a guard takes a C++ exception of MSVC,
before the unwind, it copies the type thrown (`std::runtime_error`, from the
`_ThrowInfo` of the record; a name that is not of a class or a structure
outside templates stays decorated, `.H` is `int`), for a type derived from
`std::exception` what() (its `_What` in the STL of MSVC, read without calling
the DLL), and the first 256 bytes of the object into `type`, `message`, `size`
and `object` of `struct LibraryException`. Once the frames are unwound it runs
the destructor of the object from below them, where the object still is, as
`catch (...)` does at its end (`__except` of Windows leaves it, and what it
frees, as the copy of what(), would leak with every exception). The
destructor runs under a guard of its own: an exception it raises would
otherwise land at the guard of the first one, which is landing; it ends
there, is reported, and the first one goes on. That guard keeps the object of
the exception it takes: a destructor that throws its own type would otherwise
destroy objects with no end. A rethrow
(`throw;`) carries no object, exceptions of g++ are neither described nor
destroyed: the fields stay empty. `TryLibraryCall` is a weak reference in
`LoadLibrary.h`, NULL when `Exception.c` is not linked.

An exit unwind (`RtlUnwindEx` without a target frame) ends at the first guard
too, where the walk of Windows code ends, and the guard keeps the record it
took (or gets the one of the unwind); without a guard it aborts at the first
frame of the host. That is how an exception of g++ (MinGW) gets to a guard
through destructors: libgcc runs a cleanup by landing in its frame, then
`_Unwind_Resume` goes on with an exit unwind, because the target it resumes
to is the one its own phase 1 found, and there was none. Windows has no place
for such an unwind to land; under Wine the guard gets an access violation
after the first destructor, or the process crashes. Here the guard gets the
exception of g++ (`0x20474343`, the object in the first parameter) after all
destructors ran.

Faults of the processor become exceptions once the host calls
`RegisterLibrarySignalHandler()` (a weak reference in `LoadLibrary.h`, as
`TryLibraryCall`). It installs one handler of SIGSEGV, SIGBUS, SIGILL and
SIGFPE for the process by `sigaction`, keeps the actions it replaces, and
learns of the images by an observer (a table of their ranges, a sequence per
slot, that the handler reads without the lock). A fault of the processor
(`si_code` above 0, not a signal sent by `kill()`) whose instruction lies
inside an image, on the stack the TEB describes with 32 KB below it, is
raised as Windows raises it:

- the record, as Wine maps the vector of the processor and the code of Linux:
  an access violation (`0xc0000005`) with the access (0 read, 1 write, 8
  execute, from the error code of the page fault) and the address, ~0 as the
  address of a protection fault; an integer division by zero (`0xc0000094`);
  an illegal instruction (`0xc000001d`); a misaligned access (`0x80000002`);
  an integer overflow (`0xc0000095`) for `int 4`, a trap, at the instruction
  after it; an illegal instruction for `#VE` of TDX and for `#VC` of SEV the
  kernel of the guest does not handle (`BUS_OBJERR`); an exception of floating
  point that the code unmasked (`0xc000008e` and the others by `si_code`; of
  SSE with MXCSR in the second parameter);
- the CONTEXT: the registers of the `ucontext`, the FXSAVE image of the x87
  and SSE state included. A filter sees the registers of the fault and may
  change them; `EXCEPTION_CONTINUE_EXECUTION` resumes by `rt_sigreturn` on
  the frame of the signal with them in it, so the kernel also restores the
  extended state of XSAVE (upper halves of YMM, AVX-512) that host code in
  the dispatch does not preserve, as Windows and Wine keep it;
- the dispatch does not run in the handler of the signal, and the handler
  touches no TLS (in a module loaded by `dlopen()` the first access to
  dynamic TLS may allocate): it returns into a trampoline below the frame of
  the signal, which stays the state of the fault. The registers changed to
  get there wait in `__reserved1` of the frame, which the kernel neither
  writes nor reads; a frame on the alternate stack is copied below the fault
  first, where no later signal overwrites it; the TEB comes by
  `arch_prctl(ARCH_GET_GS)`. The trampoline clears the x87 unit and MXCSR for
  the dispatch and raises. Filters, handlers and guards then run as for an
  exception raised by code, on the same stack, free of the limits of a
  handler of a signal.

Everything else goes to the action that was there before: a fault of the
host, a signal sent, a machine check of memory (`BUS_MCEERR_AR`, and
`BUS_MCEERR_AO`, which comes at no access of the thread), a signal of the
kernel no fault raised (`SI_KERNEL` of SIGBUS without the vector of a fault
of a segment or of the stack, of SIGSEGV without that of a protection fault
or a `#VE` of TDX: a frame of a signal it could not build, a broken area of
rseq), `BUS_ADRALN` without the vector of an alignment check (the detection
of a bus lock sends it by `#DB`, after its instruction), a fault in a thread
with a shadow stack of CET, a fault close to the end of the stack. It is
delivered as the kernel would: the handler gets the siginfo and the ucontext
with the mask the code it interrupts had, its `sa_mask` and the signal
(without `SA_NODEFER`) blocked; the handler of the loader has that mask and
`SA_ONSTACK`, `SA_RESTART`, `SA_NODEFER` of the action, so the kernel sets
it (inside `sigsuspend()` too), after the dispatch the loader sets it from
the mask of the fault. On the alternate stack for `SA_ONSTACK`; the
alternate stack disarmed for `SS_AUTODISARM` until the frame comes back, on
any stack; with `errno` of the code it interrupts, which keeps what the
handler leaves; once for `SA_RESETHAND` (then the default action is the one
before, the handler of the loader stays). A signal sent to be ignored is
dropped, the call it interrupts restarted when it can be (the handler of the
loader has `SA_RESTART` for an ignored action). Under the default action,
which the kernel also sets for a signal of its own to be ignored
(`BUS_MCEERR_AO` aside, which it sends as any other), a fault comes again;
any other signal (`BUS_MCEERR_AR` too: another thread may have mapped the
page meanwhile; the trap of `int 4`, which leaves RIP past it) is sent again
with its siginfo and opened in the mask, since it came while the thread had
it open (inside `sigsuspend()` too, whose mask comes back after). A fault in
a DLL that nothing handles (no `__except`, no guard, the filter of
`SetUnhandledExceptionFilter` does not continue it) is reported and
delivered so from its frame after the dispatch: a crash reporter of the host
gets it in the frame of the DLL as if the loader were not there, and when
its handler returns, `rt_sigreturn` restores the frame with what the handler
changed, the handlers and guards below where it goes on dropped. The host
calls the function once, after it has installed its own handlers of these
signals; one installed later sees faults of DLLs first and has to chain to
the one before it.

Limits:

- without `RegisterLibrarySignalHandler()` faults of the processor stay
  signals. With it an overflow of the stack and a fault within 32 KB of its
  end do too (the kernel delivers no signal on a stack that overflowed;
  `STATUS_STACK_OVERFLOW` would take an alternate stack per thread), as do
  `__fastfail` (`int 0x29`, which no handler sees in Windows either),
  breakpoints (`int3`, SIGTRAP), faults in a thread without a TEB and in the
  257th image loaded at once; a privileged instruction is an access violation
  at ~0 (not `STATUS_PRIVILEGED_INSTRUCTION`), a SIGBUS of a file mapped past
  its end an access violation (not `STATUS_IN_PAGE_ERROR`). A signal of the
  kernel no fault raised is told by the vector of the last fault of the thread
  (`REG_TRAPNO`): after a protection fault, a `#VE` or an `int 4` of the same
  thread a SIGSEGV of it passes for that. A signal of the kernel that does not
  come again (`BUS_MCEERR_AR`, an `int 4` nothing handles, the other
  `SI_KERNEL`) is sent again from the handler of the loader for the default
  action: a core dump has the registers there (those of the instruction are in
  the frame of the signal), and the init of a PID namespace, which ignores a
  signal sent for the default action, goes on. A signal the process sends
  itself with a code of the kernel (si_code above 0, which it alone may send)
  passes for one of the kernel: for a fault in a DLL, for a signal not to be
  ignored. A fault for the default action that does not come again (another
  thread mapped the page meanwhile) leaves the default action in place of the
  handler of the loader. A fault in a DLL while the thread blocks its signal
  ends the process (the kernel sets the default action for it) without an
  exception, as without the loader. A stack fault (`#SS`, a non-canonical
  address based on RSP or RBP) is an access violation at ~0, where Wine raises
  `EXCEPTION_STACK_OVERFLOW`;
- a signal sent to an ignored action comes to the handler of the loader, which
  drops it: a call it interrupts that cannot be restarted (`sleep()`,
  `poll()`, `epoll_wait()`, `sigsuspend()`, `pause()`) returns `EINTR`, where
  the kernel drops the signal unseen. A handler of the host is called as a
  function, not through the `SA_RESTORER` of its action. After the dispatch it
  runs with the PKRU and the floating point state the dispatch left, not the
  fresh state the kernel gives a handler, and signals open in the thread may
  come between the fault and the handler;
- a shadow stack of CET is not followed: unwinds, continues (by
  `RtlRestoreContext` and by `rt_sigreturn` on the frame of a fault) and
  `longjmp()` of Windows code move RSP without it and fail in a thread that
  has one. Faults of a thread with one stay signals,
  `RegisterLibrarySignalHandler()` returns -1 when the thread of its first
  call has one;
- no dynamic function tables (`RtlAddFunctionTable`): code generated at run
  time has no `.pdata`. No vectored handlers (`AddVectoredExceptionHandler`);
- a handler or filter left by a `longjmp()` of the host stays in the list of
  running handlers until an unwind restores a context above it (the filter of
  `SetUnhandledExceptionFilter` until an exception is raised above it). A
  guard is the way to leave a DLL on an exception;
- the walk stays on the stack the TEB describes. A handler of the host that
  calls the DLL through `MakeLibraryCall` while it handles an exception
  raised on the stack of the thread gets an exception of that call, which
  the frames of the call do not handle, reported as unhandled with
  `EXCEPTION_STACK_INVALID` (in Windows it would go on as a nested one),
  unless it calls through a guard;
- checked on generated DLLs, on `__try` code of clang, on C++ of MinGW g++
  (`_GCC_specific_handler` of libgcc, `__gxx_personality_seh0` of
  libstdc++) and on C++ of the static CRT of MSVC (`__CxxFrameHandler3` of
  vcruntime in a DLL built by clang-cl), also against Wine (see
  Verification). `__CxxFrameHandler4` has not run on it: only MSVC itself
  emits its tables, clang-cl emits those of `__CxxFrameHandler3`.

## Assessing a new DLL

Two tools in `Tools/` answer whether a DLL fits, and why not. `make` builds them.

**`loadlibrary-check [--attach] library.dll`** loads the DLL with the real
loader and the registered providers, so its verdict about loading is what a
module gets:

- a failure with its reason (the code of `GetLibraryLastError()`: not PE32+
  x86-64, not large address aware, broken image, ImageBase taken...);
- `DllMain`, static TLS, dependencies;
- unresolved imports grouped: dynamic CRT and Windows subsystems (beyond the
  line, Wine), exceptions (`Exception.c`, which the tool does not link), files
  past stdio and consoles (beyond the line unless only error paths need
  them), and the rest (candidates for a provider);
- with `--attach`, `DllMain` runs in a child process (`AttachLibrary`): it
  passes, returns FALSE, or aborts on an unresolved import named in the
  output. The exit status is 1 when the DLL does not load or `DllMain`
  does not pass, so scripts can use it;
- the parts of the loader that the DLL and its dependencies need, in the order
  a host takes them up, each with what calls for it (left out beyond the line,
  where the verdict says Wine):
  - `Kernel32.c`: needed when imports are bound to it;
  - `AttachLibrary()`: advised with `DllMain` or TLS callbacks, which set up
    the CRT; only exports that keep off the state of the CRT go without it;
  - `PrepareLibraryThread()`: needed with static TLS or reads of the TEB
    through `gs:` at fixed offsets (`__chkstk` reads `StackLimit`), found by a
    scan of the bytes of code that finds the same instructions as `objdump` on
    images of MSVC, MinGW and clang; `Kernel32.c` keeps errors and TLS slots
    per thread without it;
  - the stack (`PrepareLibraryStack()`): optional, a known size and no stale
    data of the host on it;
  - `Exception.c`: needed when an import raises (`RaiseException`,
    `RtlRaiseException`: C++ `throw` of MSVC and of libgcc, explicit raises).
    Its other imports (`RtlUnwindEx` of handlers, `RtlCaptureContext` and
    `RtlVirtualUnwind` of the reports of the CRT) do not call for it alone:
    without a raise only a fault makes an exception, and faults stay signals
    without the handler;
  - `RegisterLibrarySignalHandler()`: optional, with the count of functions
    with `__except`. Images of MSVC do not name `__C_specific_handler`, so its
    scope tables are told by their shape (records whose ranges and handlers
    lie in code); a static CRT has a few of its own;
  - `FrameBridge.c` and `SymbolBridge.c`: optional, with the count of
    functions with unwind data;
  - a provider of its own: when imports that nothing binds remain.

**`LibraryCheck.py library.dll [export ...]`** tells what the exports you
need actually reach. It parses the PE, disassembles it with `objdump` (binutils
or LLVM) and walks the call graph from the exports over direct calls:

- imports reached through the IAT: implemented by `Kernel32.c` or
  `Exception.c`, exported by a DLL next to this one, beyond the line, or
  missing;
- accesses to the TEB through `gs:` at fixed offsets: filled by
  `PrepareLibraryThread` or not;
- for each reached import, the function that calls it, so an error path
  (`__report_gsfailure`, a fatal message of the runtime) can be told from
  normal work;
- the parts of the loader each export needs, and all of them together:
  `Kernel32.c` for the imports it implements, `PrepareLibraryThread()` for
  reads of the TEB, `Exception.c` for a raise. Two conditions follow:
  `RegisterLibrarySignalHandler()` (with `Exception.c`) if faults have to
  reach `__except` of a reached function (named when it is an export: the
  scope tables are not reached by calls, the dispatcher runs them), and
  `Exception.c` if its functions reached that raise nothing must not abort.

Indirect calls through registers and tables of pointers are not followed, so
the result is a lower bound. Check by hand that function pointers in `.data`
are static (initialized in the file and fixed by relocations), not written by
the startup code.

A module can make the same decision at run time: `LoadLibrary` returns NULL
with `GetLibraryLastError()`, `GetLibraryUnresolvedImports()` lists what went
to the aborting thunks, and a module may fall back to Wine for what is beyond
the line.

## Providers: extending the imports

Imports are resolved on two levels: the DLL name selects providers, and the
function name selects an entry of a provider's table. A provider is plain
data:

```c
struct LibraryImport   { const char* name; void* function; };
struct LibraryProvider { const char* module; const struct LibraryImport* imports; struct LibraryProvider* next; };
```

**Registered providers** emulate a DLL for every image. A new one is a new
file, and nothing else is edited:

```c
static void* LIBRARY_ABI HeapAlloc(void* heap, uint32_t flags, size_t size) { ... }

static const struct LibraryImport Kernel32Imports[] =
{
  LIBRARY_IMPORT(HeapAlloc),        // { "HeapAlloc", (void*)HeapAlloc }
  { "HeapSize", NULL },             // forbidden explicitly
  { NULL, NULL }
};

LIBRARY_PROVIDER(Kernel32Provider, "KERNEL32.dll", Kernel32Imports)
```

`LIBRARY_PROVIDER` makes a constructor that calls `RegisterLibraryProvider`
when the object (or a separate `.so` with providers) is loaded, and a
destructor that unregisters it. Providers can also be registered and
unregistered at run time with `RegisterLibraryProvider` and
`UnregisterLibraryProvider`. Several providers may serve one DLL, and the one
registered last is checked first. A provider needs no header and exports
neither its table nor its functions: it is found through the registry
(`FindLibraryImport` in a test).

**Caller's providers** are passed to `LoadLibrary` as an array terminated by
`imports == NULL`. They apply to one load and to the dependencies it loads,
are checked before registered ones, and may use `module == NULL` to match
any DLL:

```c
static const struct LibraryImport Imports[] = { { "HeapAlloc", (void*)MyAlloc }, { NULL, NULL } };
static const struct LibraryImport Forbidden[] = { { "CreateFileA", NULL }, { NULL, NULL } };

static const struct LibraryProvider Providers[] =
{
  { "KERNEL32.dll", Imports,   NULL },  // overrides the registered provider
  { NULL,           Forbidden, NULL },  // forbidden in any DLL
  { NULL,           NULL,      NULL }
};

image = LoadLibrary(path, Providers);
```

Module names are compared case-insensitively.

**Real DLLs** need no provider. If `A.dll` imports from `B.dll`, the loader
takes `B.dll` from the directory of `A.dll` (or the one already loaded) and
binds A's imports to B's real exports. B's own imports may come from
providers, so a chain "A uses B, B uses emulated KERNEL32" works. A module is
shared by file name: a later `LoadLibrary("B.dll")` returns the same image
with its counter increased, and a module loaded first is used by the ones
loaded after it.

A provider for a real DLL's name is an **overlay**. It replaces the functions
it lists for every importer, and the other functions still come from the
file. `{ "Function", NULL }` takes a function away even though the file has
it.

Rules for implementations:

- Always `LIBRARY_ABI`. Win32 types: `BOOL` = `int32_t`, `DWORD` = `uint32_t`,
  `SIZE_T` = `size_t`, `HANDLE` = `void*`, `LONG` = `int32_t` (32-bit on
  Windows, unlike Linux `long`).
- Keep Windows semantics, not just the signature: critical sections are
  recursive, `HeapSize` returns the requested size (a 16-byte header keeps
  it), `HeapReAlloc` with `HEAP_ZERO_MEMORY` zeroes exactly the new tail,
  `Sleep(0)` yields. If the semantics cannot be kept exactly, do not add the
  function, and let the call abort.
- Implementations run in the caller's thread, inside the host process: no blocking
  without a reason, no global state without locking.
- Add a check for each new function to the test of its provider (`Kernel32Test.c`).

Implemented now in `Kernel32.c`:

- errors and identifiers: `GetLastError`, `SetLastError` (in the TEB),
  `GetCurrentThreadId`, `GetCurrentProcessId`, `GetCurrentProcess`,
  `IsDebuggerPresent`;
- time: `GetTickCount`, `QueryPerformanceCounter`, `QueryPerformanceFrequency`,
  `GetSystemTimeAsFileTime`, `Sleep`;
- synchronization: `InitializeCriticalSection`,
  `InitializeCriticalSectionAndSpinCount`, `EnterCriticalSection`,
  `LeaveCriticalSection`, `DeleteCriticalSection` (`pthread_mutex_t` fits into
  the 40-byte `CRITICAL_SECTION`);
- heap: `GetProcessHeap`, `HeapCreate`, `HeapDestroy`, `HeapSetInformation`,
  `HeapAlloc`, `HeapFree`, `HeapReAlloc`, `HeapSize` (one heap on malloc);
- thread storage: `TlsAlloc`, `TlsGetValue`, `TlsSetValue`, `TlsFree` (slots
  of the TEB), `FlsAlloc`, `FlsGetValue`, `FlsSetValue`, `FlsFree` (callbacks
  at the exit of a prepared thread and in `FlsFree`). As in Windows, `TlsFree`
  and `FlsFree` clear the index in every thread with a TEB that has set a value,
  and `FlsFree` hands the value of each to the callback; reading takes no lock;
- modules: `GetModuleHandleA`, `GetModuleHandleW`, `GetModuleHandleExW` (by
  name or by an address inside an image), `GetProcAddress` (emulated
  KERNEL32.dll and loaded images), `GetModuleFileNameA`,
  `DisableThreadLibraryCalls`, `LoadLibraryExW` (KERNEL32 alone: the CRT of a
  current MSVC looks so for functions of newer Windows in `api-ms-win-core-*`
  and `kernel32`, and falls back to what it imports) and `FreeLibrary`, which
  unloads nothing: images keep no count of references for Windows code, the
  host loads and frees them;
- startup of the CRT: `GetCommandLineA`, `GetCommandLineW`, `GetStartupInfoA`,
  `GetStartupInfoW`, `InitializeSListHead` and `InterlockedFlushSList` (the
  list of `type_info` names of vcstartup, nothing pushes to it here),
  `GetEnvironmentStrings`, `GetEnvironmentStringsW`, `FreeEnvironmentStringsA`,
  `FreeEnvironmentStringsW`, `EncodePointer`, `DecodePointer`,
  `SetUnhandledExceptionFilter`, `UnhandledExceptionFilter`, `ExitProcess`
  and `TerminateProcess` (both report and abort);
- files, what stdio and the low I/O of a static CRT call: `GetStdHandle`,
  `SetStdHandle`, `GetFileType`, `SetHandleCount`, `CreateFileW`, `ReadFile`,
  `WriteFile`, `SetFilePointerEx`, `SetEndOfFile`, `FlushFileBuffers`,
  `CloseHandle`, `DeleteFileW`, `MoveFileExW`. A handle is a file descriptor
  plus 0x100 (the standard ones are 0x100 to 0x102 until `SetStdHandle`), the
  descriptor as a shared object of the process sees it: one the host closes
  and opens again is the new file. A name is UTF-16 converted to UTF-8 with
  `\` as `/`, relative to the current directory of the process (no drives);
  names of devices are for opening alone (`NUL` opens `/dev/null`, a delete or
  a move refuses it). A handle without access to the data is `O_PATH`.
  `WriteFile` writes all of the data; bytes written are a success with their
  count, so are none to a full pipe of `O_NONBLOCK`, as with `PIPE_NOWAIT`.
  Errors of Linux map to those of Windows (`ERROR_FILE_EXISTS` of
  `CREATE_NEW`, `ERROR_ALREADY_EXISTS` of `CREATE_ALWAYS`, `OPEN_ALWAYS` and of
  `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`, so `rename()` of the CRT
  does not replace a file, as in Windows; that move is `renameat2()` with
  `RENAME_NOREPLACE`, or a link and an unlink where the file system lacks it).
  Not here: sharing modes, overlapped I/O and `FILE_FLAG_DELETE_ON_CLOSE`
  (refused: a name removed after the open could be another file by then),
  inheritance (descriptors are `O_CLOEXEC`), a move across file systems
  (`MOVEFILE_COPY_ALLOWED` gives `ERROR_NOT_SAME_DEVICE`). For older CRTs:
  `CreateFileA` (the name in the ANSI page) and `SetFilePointer` (the
  position in two halves; without the high one a position past 4 GB gives its
  low half, as in Wine);
- searches: `FindFirstFileExA`, `FindNextFileA`, `FindClose` (names in the
  ANSI page, one character a byte, `*` and `?` without case of Latin-1, a
  trailing `.*` also matches no extension, the time of the last write stands
  for the time of creation; a handle is looked for in the list of open
  searches, so a closed or a foreign one is `ERROR_INVALID_HANDLE`, and the
  lock of the list serializes the reads of directories);
- no console: `GetConsoleMode`, `GetConsoleCP`, `WriteConsoleW` and
  `ReadConsoleW` fail as for a handle that is no console, so the CRT writes
  and reads the standard streams with `WriteFile` and `ReadFile`;
- `IsProcessorFeaturePresent`: what x86-64 has and what CPUID reports, but no
  `__fastfail` (`int 0x29` is a SIGSEGV here): without it the CRT ends a
  failure through `TerminateProcess`, which reports and aborts;
- code pages and locale (Windows-1252, 437, UTF-8, Latin-1 types and case):
  `GetACP`, `GetOEMCP`, `GetThreadLocale`, `IsValidCodePage`, `GetCPInfo`,
  `WideCharToMultiByte`, `MultiByteToWideChar`, `GetStringTypeW`,
  `GetStringTypeA`, `LCMapStringW`, `LCMapStringA`, `GetLocaleInfoA`.

## Concurrency

One recursive mutex guards the registries of providers, modules and observers. `LoadLibrary`, `FreeLibrary`,
`GetProcAddress` (forwards may load modules) and the registration functions
take it, and loading a dependency re-enters it. Calls into DLL code do not
take it: they are as thread-safe as the DLL is.

## Allocators

When the host process is built with another allocator (jemalloc, tcmalloc)
and loads the module with `RTLD_DEEPBIND`, the module's own calls to
`malloc`/`free` bind to glibc. But functions inside libc that allocate
(`strdup`, `asprintf`, `realpath(path, NULL)`, `getline`...) call `malloc`
through PLT, which resolves in the global scope to the allocator of the
process. A string from `strdup` freed by the module's `free` goes to the wrong
allocator, and glibc aborts with `free(): invalid pointer`.

Rules: in modules use `CopyLibraryString` instead of `strdup`, and never free
memory that libc allocated internally. A test program of a module should link
the same allocator as the host process, otherwise it cannot see this.

## Verification

A new DLL or a change to the loader is verified against Wine: a small winelib
program loads the same DLL with `LoadLibraryA`/`GetProcAddress`, gets the same
input, and its output is compared with `cmp`. The results must be bit-exact, which
holds when the code, the DLL and the CPU are the same. Concurrency is checked
by running N threads over the same input and comparing their outputs.

The loader itself is tested on generated DLLs (`LoadLibraryTest.py`):

- `A.dll` → `B.dll` dependency, a forward `B.Mul` → `C.Mul`;
- `KERNEL32` through the registered provider, a DIR64 relocation;
- B shared with A and its counter;
- an unresolved import aborts with its name;
- caller's providers override the registered one and are inherited by B;
- an explicitly forbidden import;
- a provider registered at run time overlays B (Add from it, Mul from the
  file), with B loaded before or by A, and is then unregistered;
- a provider forbids a function the real B has;
- repeated lookups of a forward keep one reference, and a loop of forwards
  (D ↔ E) ends with NULL;
- imports by ordinal (existing and missing, with `B.dll!#99` in the report),
  `GetProcAddress` by ordinal, a forward by ordinal `C.#1`;
- a delayed import bound at load, with the module handle slot filled;
- two images with stripped relocations and the same `ImageBase`: the first
  lands there, the second fails while the first is loaded and lands after it
  is freed;
- SectionAlignment 0x200: one RWX region, `PatchLibrary` still works;
- identity by file: a copy of B in another directory is another module (with
  a warning), the same file is shared; providers of a second load are
  reported and not applied;
- `GetLibraryAddressName` for an export, a thunk and a foreign address;
- the cycle D ↔ E goes away with the last outside reference;
- TEB: `gs:` without it is SIGSEGV; with it Self, StackLimit and the thread
  id are right, each thread has its own TEB; the `__chkstk` of MSVC byte for
  byte probes a 20 KB frame, and a 4 MB frame in a thread with a 256 KB stack
  stops at the guard page with SIGSEGV;
- `LastErrorValue`, a slot of `TlsAlloc` and the PEB read by code directly;
- static TLS: the template in a new block, a block of its own per thread, a
  thread prepared before the load gets its block, no code runs without
  `AttachLibrary`;
- `AttachLibrary` of W attaches U first (TLS callback, then `DllMain`), once;
  threads get `DLL_THREAD_ATTACH`/`DETACH`, `DisableThreadLibraryCalls`
  silences `DllMain` but not TLS callbacks; `FreeLibrary` detaches W, then U
  (`DllMain` before its TLS callback); `DllMain` returning FALSE leaves the
  image not attached;
- observers: a module and its dependencies are published once, when ready,
  and withdrawn before unmapping; registration and unregistration replay;
  a failed load is not published; memory from an observer is used and given
  back on free and after a load that failed, images with stripped relocations
  are not offered;
- non-PE and missing files.

`ExceptionTest.c` runs `Y.dll` of the generator, with `.pdata`, unwind codes
(pushes, saves of RDI and XMM6 by `MOV`, epilogues), scope tables of
`__C_specific_handler` and a language handler of its own, called back in the
test:

- an exception caught by `__except` of an outer function, the `__finally` of
  the middle one run in the unwind, the nonvolatile registers of the catching
  frame (RBX, RSI, RDI, R12, XMM6) restored through the frames between;
- continued by a filter (`EXCEPTION_CONTINUE_EXECUTION`) with the registers
  of the raise; noncontinuable and continued, which raises
  `STATUS_NONCONTINUABLE_EXCEPTION` with it as the inner record; caught by a
  filter of the middle function;
- a consolidated unwind, as `__CxxFrameHandler` does for a catch block, and a
  rethrow from the catch block;
- a nested exception raised by a language handler (`EXCEPTION_NESTED_CALL`
  up to its frame) and a collided unwind (a `__finally` that raises during an
  unwind, caught further up, the `__finally` run once);
- `RtlVirtualUnwind` on a stack made up for a body, an epilogue from its
  start and from the middle of its pops, a prolog, with the handler and its
  data or none; `RtlLookupFunctionEntry` for a function, a leaf and the host;
- guards of the host: an exception nothing in the DLL handles, the
  `__finally` run and the TEB given back; one handled inside, with the result
  of the function; a rethrow from a catch block, a nested one, a collided
  one; a guard inside a filter of the DLL, nearer than the dispatch that
  called the filter; an exception the host raises, with its flags and
  parameters;
- faults of the processor in leaves without `.pdata` (with
  `RegisterLibrarySignalHandler`, after handlers of the test: of SIGSEGV with
  `SA_ONSTACK` and a mask, of SIGBUS with `SA_RESETHAND`, SIGILL ignored): a
  read of NULL, a write, an execution of the headers, a division by zero,
  `ud2`, `int 4`, each with its code, access, address and the context of the
  fault for the filter; one continued by a filter that points RCX elsewhere,
  also with 32 bytes in YMM1, stored after the fault to another place, whose
  upper half the filter clears; one taken by a guard; a fault of the host, a
  signal sent and `__fastfail` in the DLL going to the handler of the test on
  its alternate stack with its mask, a signal inside `sigsuspend()` with the
  mask of `sigsuspend()`; a fault nothing handles that this handler repairs
  through the ucontext, on its alternate stack disarmed for `SS_AUTODISARM`
  and armed again after; an ignored signal staying ignored and a `read()` it
  interrupts restarted, the handler of SIGBUS running once and `errno` as it
  leaves it; - `RtlCaptureContext` and `RtlRestoreContext`, plain and with
  `STATUS_LONGJUMP`; - an exception nothing handles aborts, also when the
  filter of `SetUnhandledExceptionFilter` continues the search, and goes on
  when it continues execution; a filter left by `longjmp()` gets the next one;
  a fault nothing handles is reported and gets to the handler of the test from
  the instruction in the DLL, which ends the process by SIGSEGV when it lets
  it; `ud2` nothing handles ends it by SIGILL, which the host ignores, a
  SIGBUS after the one of `SA_RESETHAND` by the default action, and so do a
  machine check of memory (`BUS_MCEERR_AO`) and a SIGBUS of `SI_KERNEL` after
  a fault of a page that come while a thread spins in the DLL under
  `__except`, and a SIGFPE for the default action that comes inside
  `sigsuspend()` (in child processes); started anew in a mode, with actions of
  their own before the handler of the loader, `int 4` nothing handles ends a
  child by SIGSEGV under the default action, and a fault nothing handles comes
  to a handler without `SA_ONSTACK` with the alternate stack of
  `SS_AUTODISARM` disarmed, both after the filter of
  `SetUnhandledExceptionFilter` saw them.

All of it on the stack of the thread, on a stack of the loader, and in two
threads at once (thousands of checks). The test fails when the nested flag,
the restore of XMM registers, the pruning of the running handlers, the order
of guards and handlers, the TEB given back, the unwind to a guard or the end
of a filter left by `longjmp()` is taken out of `Exception.c`, and hangs
without the collision; it fails too when a fault continued loses the upper
halves of YMM, `SA_RESETHAND` or an ignored signal takes the handler of the
loader away, the handler of the host gets the mask `sigsuspend()` restores
or an armed alternate stack, a machine check or a signal of the kernel no
fault raised becomes an exception of the DLL, a signal for the default
action stays pending behind the mask `sigsuspend()` restores, an unhandled
`int 4` is taken for a fault that comes again, a handler without
`SA_ONSTACK` gets an armed alternate stack, a fault of a child in a mode
skips the dispatch, a signal to an ignored action interrupts a `read()`, or
the change of `errno` by a handler is lost.

`WineOracle.c` checks the same against Wine (`make wine-oracle`, with
mingw-w64 and Wine, clang for the last part). Built for Linux and as
`TEST.dll` for Wine, it writes a protocol of the scenarios of
`ExceptionTest.c` (faults of the processor in `Y.dll` included: the record,
the address and the registers its filter sees, `int 4`, a read continued,
YMM1 kept across one, a fault at a guard), of `RtlLookupFunctionEntry` and
`RtlVirtualUnwind` at every instruction of `X.dll` and `Y.dll` (the handler
and its data, the frame, every nonvolatile register, the context pointers),
of `RtlCaptureContext` and `RtlRestoreContext`, of the filter of
`SetUnhandledExceptionFilter`, of a DLL built by clang with
`__try`/`__except`/`__finally` and no CRT, and of a DLL built by MinGW g++
with its static libgcc and libstdc++ (C++ `throw` through destructors,
`catch` that does not match, rethrow, a new exception thrown from a `catch`
block, an exception thrown and caught in a destructor during an unwind,
`std::out_of_range` of libstdc++, the static constructor of its CRT, the
same in two threads and on a stack of the loader, and exceptions that leave
it to a guard with and without destructors on the way), and of the same
source built by clang-cl with the static CRT of MSVC (`/MT /EHsc`, with
`XWIN` naming the CRT and SDK of Microsoft that `xwin splat` unpacks:
`__CxxFrameHandler3` of vcruntime, `std::out_of_range` of its STL, the
startup of vcruntime and the UCRT; then `printf()` to the standard output, a
file written in text mode and read back in binary and in text mode, sought,
told, appended, renamed onto an existing name, renamed and removed through
the UCRT, and searches of `FindFirstFileExA`, a file of `CreateFileA` moved
over by `SetFilePointer` and `GetModuleHandleExW` by an address called
directly, the files on a stack of the loader too; and faults of the
processor under `__try` of the CRT: a read of NULL, a write, an integer and
an SSE division by zero, `ud2`, a read continued by its filter, a
`__finally` in the unwind, a fault that leaves the DLL to a guard, on a
stack of the loader too); `WineOracle.py` compares the two line by line: the
order of filters, handlers and termination handlers, the flags, the fields
of the dispatcher context in both phases, the frames, results and registers.
The DLLs of clang, MinGW g++ and clang-cl are optional: a mode runs only
when `make` built its DLL, the verdict names the skipped ones, and `REQUIRE`
lists the modes that must run (`make wine-oracle REQUIRE="mingw msvc"`); a
DLL that lacks an export it is built with ends its mode with status 3 on
both sides. With Wine 10.0 they are the same but for two differences of
Wine, which the script counts as known: its `__C_specific_handler` unwinds
to an `__except` block with 0 in RAX, where the code of compilers expects
the exception code (clang reads `GetExceptionCode()` there from RAX;
`RtlUnwindEx` gets it as the value to return), so the code is 0 in such a
block under Wine; and the `STATUS_NONCONTINUABLE_EXCEPTION` of a
noncontinuable exception continued by a filter has no inner record there,
where Windows links the first one as its `ExceptionRecord`. An exception of
g++ that leaves the DLL through destructors is compared here only (see
Exceptions: it ends at the guard here, Wine does not land it); the same
exception of MSVC is found by the phase 1 of its handler, unwound to the
guard and compared. An exception nothing handles aborts here and ends in the
debugger of Wine; the protocol up to it is compared.

`FrameBridgeTest.c` traces from a callback called by a DLL and from a signal
handler (`ud2` in a leaf without `.pdata`) through a frame with a frame
pointer and a dynamic allocation, and through chained unwind information, up
to `main`, and runs two functions under the trap flag to trace at every
instruction: constants loaded through the stack, the epilogue of MSVC, a tail
call through a register. All of it with libgcc, with libunwind, and as a
baseline without the bridge, where the same traces must stop at the DLL. `SymbolBridgeTest.c` checks
`dladdr` (an export, a chained fragment, a leaf), `dlsym` through the handle,
`dl_iterate_phdr`, DLLs with dependencies and small section alignment working
inside the objects, an image with stripped relocations mapped by the loader,
the object gone after `FreeLibrary`, and a trace of libgcc named by `dladdr`
alone; with both bridges libgcc finds the FDE inside the object, and built
without FrameBridge the trace stops at the DLL with names still there.
