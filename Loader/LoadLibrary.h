#ifndef LOADLIBRARY_H
#define LOADLIBRARY_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <syslog.h>

#ifdef __cplusplus
extern "C"
{
#endif

// Minimal loader of PE32+ (x86-64) DLLs into a Linux process, see Documentation/Design.md
// LoadLibrary() never runs code of a DLL, AttachLibrary() does. The loader knows nothing about emulated DLLs:
// they are providers that register themselves (Kernel32.c, LIBRARY_PROVIDER). Nor about debuggers and unwinders:
// they are observers of loads and unloads (FrameBridge.c, SymbolBridge.c, LIBRARY_OBSERVER).
//
// An import MODULE!FUNCTION (by name or by ordinal) is resolved in this order:
//   1. providers given to LoadLibrary() by the caller (inherited by dependencies)
//   2. registered providers of MODULE
//   3. exports of the PE module MODULE: already loaded, or loaded from the directory of the importing image
//      (providers overlay the real DLL: they replace some of its functions, the rest comes from the file)
//   4. a thunk that reports MODULE!FUNCTION and aborts the process
// An entry with function == NULL in 1 or 2 forbids the import explicitly (step 4)
// Providers are looked up by name only, an import by ordinal goes to step 3

#define LIBRARY_ABI  __attribute__((ms_abi))

// Ordinal in place of a name, as MAKEINTRESOURCE does: GetProcAddress(image, LIBRARY_ORDINAL(1))

#define LIBRARY_ORDINAL(number)  ((const char*)(uintptr_t)(uint16_t)(number))

// Reports of the loader and of FrameBridge/SymbolBridge go to one process-wide function. Same signature as
// syslog(3), which can be passed as is; priorities are LOG_*. By default they go to stderr, NULL turns them off.
// Meant to be set before loading, a report already in progress may still reach the previous function

typedef void (*LibraryReportFunction)(int priority, const char* format, ...);

void SetLibraryReport(LibraryReportFunction function);

#ifdef LIBRARY_PRIVATE
// The current function, never NULL: parts of the loader call it directly (C only, a call is an atomic load)
#include <stdatomic.h>
extern _Atomic(LibraryReportFunction) LibraryReport;
#endif

// Copy of a string by malloc() called directly from the module, use it instead of strdup()
// A module dlopen()ed with RTLD_DEEPBIND binds its own malloc()/free() to libc, while strdup() and other functions
// of libc call malloc() through PLT, which resolves to the allocator of the process (jemalloc, for example).
// A string from strdup() released by free() of the module goes to the wrong allocator

char* CopyLibraryString(const char* string);

struct LibraryImport
{
  const char* name;  // Name of function, NULL terminates a table
  void* function;    // Implementation declared with LIBRARY_ABI, NULL forbids the import
};

// Entry of a table for a function with the same name as in Windows: LIBRARY_IMPORT(HeapAlloc)

#define LIBRARY_IMPORT(name)  { #name, (void*)name }

struct LibraryProvider
{
  const char* module;                   // Name of DLL (case-insensitive, "KERNEL32.dll"), NULL matches any (caller's providers only)
  const struct LibraryImport* imports;  // Table of functions, NULL terminates an array of caller's providers
  struct LibraryProvider* next;         // Used by the registry
};

// Registry of providers, safe to call from constructors of shared objects

void RegisterLibraryProvider(struct LibraryProvider* provider);
void UnregisterLibraryProvider(struct LibraryProvider* provider);

// Declares a provider that registers itself when the object is loaded and unregisters when it is unloaded

#define LIBRARY_PROVIDER(identifier, module, imports)                                                              \
  static struct LibraryProvider identifier = { module, imports, NULL };                                            \
  static void __attribute__((constructor)) Register##identifier()   { RegisterLibraryProvider(&identifier);   }    \
  static void __attribute__((destructor))  Unregister##identifier() { UnregisterLibraryProvider(&identifier); }

// Lookup in registered providers (step 2), NULL when not found

const struct LibraryImport* FindLibraryImport(const char* module, const char* name);

struct Module
{
  uint8_t* base;                            // Mapped image
  size_t size;                              // SizeOfImage
  uint8_t* thunks;                          // Executable pages of thunks for unresolved imports
  size_t length;                            // Length of thunks mapping
  char* name;                               // File name, imports refer to modules by it
  char* directory;                          // Directory of the file, dependencies are searched there
  uint64_t device;                          // Identity of the file: the same file is one module
  uint64_t inode;                           //
  int flat;                                 // SectionAlignment below the page size: the image is one RWX region
  int count;                                // References: LoadLibrary() calls and dependent modules
  const struct LibraryProvider* providers;  // Caller's providers of the first load, also used for forwards
  struct Module** dependencies;             // Modules this one imports from
  size_t number;                            // Count of dependencies
  struct Module* next;                      // Registry of modules
  int internal;                             // References from dependencies of other modules (collector)
  int alive;                                // Reachable from references outside the registry (collector)
  uint64_t serial;                          // Unique number of the load (owner of a TLS index)
  void* entry;                              // AddressOfEntryPoint (DllMain), NULL when there is none
  int attached;                             // DllMain was called with DLL_PROCESS_ATTACH (AttachLibrary)
  int threads;                              // DLL_THREAD_ATTACH/DETACH are wanted (DisableThreadLibraryCalls)
  uint64_t stamp;                           // Serial of the attachment, threads notified before it get THREAD_ATTACH
  int slot;                                 // Static TLS index, -1 when the image has no TLS
  uint8_t* data;                            // TLS template
  size_t initial;                           // Length of the template (initialized data)
  size_t zero;                              // SizeOfZeroFill
  uint64_t* callbacks;                      // TLS callbacks, NULL terminated, NULL when none
  size_t unresolved;                        // Imports bound to thunks (step 4)
  int published;                            // Observers got LIBRARY_EVENT_LOADED
  struct
  {
    const uint8_t* data;                    // The PE file as read, during LIBRARY_EVENT_MAPPING only
    size_t length;                          //
  } file;
  struct LibraryObserver* mapper;           // Observer that provided the memory of the image, NULL for mmap()
};

// Observers of modules, a chain in the order of registration, as la_objopen()/la_objclose() of rtld-audit:
//   LIBRARY_EVENT_MAPPING    before the image is mapped (not for images with stripped relocations, they need their
//                            ImageBase): image->file and image->size are known, an observer may provide zeroed memory
//                            of image->size bytes, page aligned and writable, in image->base; the first one does, the
//                            rest see image->base set; otherwise the loader maps it
//   LIBRARY_EVENT_LOADED     the module is ready (relocated, bound, protected, before LoadLibrary() returns it, for
//                            every dependency too)
//   LIBRARY_EVENT_UNLOADING  before the module goes away (FreeLibrary() and the collector, cycles included)
//   LIBRARY_EVENT_UNMAPPING  to the observer that provided the memory only, when it is to be released (after
//                            LIBRARY_EVENT_UNLOADING, or after a failed load)
// A failed load is not published (no LOADED and UNLOADING). Observers are called with the lock of the loader held and
// must not call LoadLibrary() or FreeLibrary(). Registration replays LIBRARY_EVENT_LOADED for modules already loaded,
// unregistration LIBRARY_EVENT_UNLOADING; an observer that provided memory is unregistered after its images are freed

#define LIBRARY_EVENT_MAPPING    0
#define LIBRARY_EVENT_LOADED     1
#define LIBRARY_EVENT_UNLOADING  2
#define LIBRARY_EVENT_UNMAPPING  3

typedef void (*LibraryObserverFunction)(int event, struct Module* image);

struct LibraryObserver
{
  struct LibraryObserver* next;         // Next in the chain
  LibraryObserverFunction function;
};

void RegisterLibraryObserver(struct LibraryObserver* observer);
void UnregisterLibraryObserver(struct LibraryObserver* observer);

// Declares an observer that registers itself when the object is loaded and unregisters when it is unloaded

#define LIBRARY_OBSERVER(identifier, function)                                                                     \
  static struct LibraryObserver identifier = { NULL, function };                                                   \
  static void __attribute__((constructor)) Register##identifier()   { RegisterLibraryObserver(&identifier);   }    \
  static void __attribute__((destructor))  Unregister##identifier() { UnregisterLibraryObserver(&identifier); }

// For observers: DWARF CFI (.eh_frame) of the unwind information of an image, the PE read through resolve() (an RVA
// of the image to a pointer, NULL when it is out of the file or the image), pointers to code relative to themselves
// for frames placed at the RVA origin (DW_EH_PE_pcrel | DW_EH_PE_sdata4). table gets pairs (RVA of a function,
// offset of its FDE), sorted, count is their number. Returns malloc()ed frames of *length bytes, NULL on failure.
// Implemented by FrameBridge.c: the reference is weak, NULL when it is not linked

typedef const uint8_t* (*LibraryResolveFunction)(void* context, uint32_t address, uint32_t length);

uint8_t* MakeLibraryFrames(struct Module* image, LibraryResolveFunction resolve, void* context, uint32_t origin, size_t* length, uint32_t** table, size_t* count) __attribute__((weak));

// providers may be NULL, otherwise an array terminated by an entry with imports == NULL. It has to stay valid while
// the module is loaded (forwards are resolved later). A file that is already loaded is shared: its counter is
// increased, and providers of the call are not applied (reported when they differ)
// The image is returned with final protections of sections

struct Module* LoadLibrary(const char* path, const struct LibraryProvider* providers);
void FreeLibrary(struct Module* image);

// name may be LIBRARY_ORDINAL(n). Forwarded exports ("OTHER.Function", "OTHER.#n") are resolved in the same
// order as imports

void* GetProcAddress(struct Module* image, const char* name);

// Thread Environment Block for the calling thread: Windows code reaches it through gs:. Call it in every thread
// before it calls into a DLL (cheap after the first call). The TEB has the real stack of the thread
// (StackBase, StackLimit), so __chkstk of MSVC probes the stack and catches an overflow at the guard page,
// Self, ClientId, the static TLS of loaded modules and a pointer to the PEB. glibc on x86-64 does not use GS.
// It also brings the thread up to date: TLS blocks of new modules, DLL_THREAD_ATTACH of new attachments.
// Returns 0 on success

int PrepareLibraryThread();

// Stack of the calling thread for Windows code. MakeLibraryCall() runs a function on it, the TEB describes it
// during the call (StackBase, StackLimit), so __chkstk probes it and an overflow stops at its guard page; unwinders
// (libgcc, libunwind, gdb) go from its frames back to the stack of the thread. Code that reads its frames before it
// writes them sees there only its own earlier frames, whatever the thread did before the call.
//
// SetLibraryStack() sets the size of the stacks and their placement, before the first PrepareLibraryStack() (a thread
// that already has its stack keeps it). A stack lies at the top of a window of window bytes aligned to it (a power of
// two, at least the size and a guard page). Windows are tried downwards from the stack of the thread, gdb stops a
// backtrace at a caller whose frame is below the frame it called; function accepts a window (nonzero) or rejects it,
// NULL accepts any. By default 1 MB in windows of 2 MB. Returns 0 on success

typedef int (*LibraryStackPlacement)(uintptr_t window, void* context);

int SetLibraryStack(size_t size, size_t window, LibraryStackPlacement function, void* context);

// Prepares the thread (PrepareLibraryThread) and maps its stack (cheap after the first call), the stack is freed with
// the TEB. Returns 0 on success

int PrepareLibraryStack();

// Calls function with the arguments that follow it on the stack of the calling thread for Windows code and returns
// its result. The function reads them by va_arg() and calls the DLL through pointers declared with LIBRARY_ABI.
// A call made inside it (a callback of the DLL calls the DLL again) stays on the same stack below its frames.
// A thread without a stack (no PrepareLibraryStack()) runs the function on the stack of the thread.
// A call left by longjmp(), an exception or pthread_exit() is over once the next call is made on the stack of the
// thread at or above its frame, or the thread exits: the TEB gets the stack of the thread back then. One left from
// another stack (the alternate stack of signals, a context of swapcontext()) stays, later calls run directly

typedef uintptr_t (*LibraryCallFunction)(va_list arguments);

uintptr_t MakeLibraryCall(LibraryCallFunction function, ...);

// Exceptions of Windows code that nothing in it handles, caught by the host. Implemented by Exception.c: the reference
// is weak, NULL when it is not linked. TryLibraryCall() runs function as MakeLibraryCall() does and returns its
// result, exception->code is 0 then. An exception raised under it that frames of DLLs do not handle ends at it, as at
// __except: frames of DLLs are unwound (their __finally blocks and destructors run), exception gets its record and the
// call returns 0. Frames of the host between the guard and the DLL are left as by longjmp(), and the TEB gets the stack
// of the guard back. Pointers in information may point into frames that are gone (the object of a C++ exception), so
// the guard copies what the host may want of a C++ exception of MSVC (0xe06d7363) before the unwind: the type thrown,
// what() of std::exception and the bytes of the object; once the frames are unwound it runs the destructor of the
// object, as catch (...) does at its end. An exception outside of guards goes to the filter of
// SetUnhandledExceptionFilter(), then aborts the process

struct LibraryException
{
  uint32_t code;              // ExceptionCode, 0 when the function returned
  uint32_t flags;             // ExceptionFlags: EXCEPTION_NONCONTINUABLE (1)
  void* address;              // ExceptionAddress
  uint32_t count;             // NumberParameters
  uint64_t information[15];   // ExceptionInformation
  char type[128];             // C++ of MSVC: the type thrown, std::out_of_range, decorated when not a class (.H is int)
  char message[256];          // C++ of MSVC: what() of a type derived from std::exception
  uint32_t size;              // C++ of MSVC: the size of the object, its first bytes in object as they were before
  uint8_t object[256];        // its destructor ran (pointers in them may point to what it freed)
};

uintptr_t TryLibraryCall(struct LibraryException* exception, LibraryCallFunction function, ...) __attribute__((weak));

// Typed calls of a function of a DLL for the usual case, up to 8 arguments: each one goes to the proxy by a pointer to
// it, so va_arg() promotes nothing (float, char, short and structures pass as they are). LIBRARY_CALL(Encoder, int,
// void*, const int16_t*) declares EncoderFunction, the pointer to a function of LIBRARY_ABI, and
//   int MakeEncoderCall(EncoderFunction function, void* argument1, const int16_t* argument2)
//   int TryEncoderCall(struct LibraryException* exception, int* result, EncoderFunction function, void* argument1,
//                      const int16_t* argument2)
// MakeEncoderCall() runs it by MakeLibraryCall() and returns its result. TryEncoderCall() runs it by TryLibraryCall():
// 0 when it returned (the result in *result), -1 when an exception ended at the guard (*exception has it, *result is
// left as it was); without Exception.c it calls as MakeEncoderCall() does. LIBRARY_PROCEDURE() is the same for a
// function of void, without the result. Anything else (more arguments, variadic functions) is written by hand

#define LIBRARY_COUNT(...)           LIBRARY_SELECT(_, ##__VA_ARGS__, 8, 7, 6, 5, 4, 3, 2, 1, 0)
#define LIBRARY_SELECT(_0, _1, _2, _3, _4, _5, _6, _7, _8, count, ...)  count
#define LIBRARY_CONCAT(name, count)  name##count
#define LIBRARY_EXPAND(name, count)  LIBRARY_CONCAT(name, count)

// macro(index, type) for each type in turn; LIBRARY_LIST drops the leading comma of the items

#define LIBRARY_MAP(macro, ...)    LIBRARY_EXPAND(LIBRARY_MAP_, LIBRARY_COUNT(__VA_ARGS__))(macro, ##__VA_ARGS__)
#define LIBRARY_LIST(macro, ...)   LIBRARY_DROP(_ LIBRARY_MAP(macro, ##__VA_ARGS__))
#define LIBRARY_DROP(...)          LIBRARY_SKIP(__VA_ARGS__)
#define LIBRARY_SKIP(first, ...)   __VA_ARGS__

#define LIBRARY_MAP_0(macro)
#define LIBRARY_MAP_1(macro, a)                       macro(1, a)
#define LIBRARY_MAP_2(macro, a, b)                    LIBRARY_MAP_1(macro, a) macro(2, b)
#define LIBRARY_MAP_3(macro, a, b, c)                 LIBRARY_MAP_2(macro, a, b) macro(3, c)
#define LIBRARY_MAP_4(macro, a, b, c, d)              LIBRARY_MAP_3(macro, a, b, c) macro(4, d)
#define LIBRARY_MAP_5(macro, a, b, c, d, e)           LIBRARY_MAP_4(macro, a, b, c, d) macro(5, e)
#define LIBRARY_MAP_6(macro, a, b, c, d, e, f)        LIBRARY_MAP_5(macro, a, b, c, d, e) macro(6, f)
#define LIBRARY_MAP_7(macro, a, b, c, d, e, f, g)     LIBRARY_MAP_6(macro, a, b, c, d, e, f) macro(7, g)
#define LIBRARY_MAP_8(macro, a, b, c, d, e, f, g, h)  LIBRARY_MAP_7(macro, a, b, c, d, e, f, g) macro(8, h)

// Functions the macros generate: a unit uses some of them

#define LIBRARY_PROXY  static inline __attribute__((unused))

// Pieces for an argument; the proxy fetches arguments one by one in statements, as the order of evaluation of arguments
// of a call is unspecified

#define LIBRARY_TYPE(index, type)       , __typeof__(type)
#define LIBRARY_PARAMETER(index, type)  , __typeof__(type) argument##index
#define LIBRARY_POINTER(index, type)    , &argument##index
#define LIBRARY_FETCH(index, type)      __typeof__(type)* argument##index = va_arg(arguments, __typeof__(type)*);
#define LIBRARY_VALUE(index, type)      , *argument##index

#define LIBRARY_CALL(identifier, returned, ...)                                                                        \
  typedef __typeof__(returned) (LIBRARY_ABI* identifier##Function)(LIBRARY_LIST(LIBRARY_TYPE, ##__VA_ARGS__));         \
  LIBRARY_PROXY uintptr_t Invoke##identifier##Call(va_list arguments)                                                  \
  {                                                                                                                    \
    identifier##Function function = va_arg(arguments, identifier##Function);                                           \
    __typeof__(returned)* value   = va_arg(arguments, __typeof__(returned)*);                                          \
    LIBRARY_MAP(LIBRARY_FETCH, ##__VA_ARGS__)                                                                          \
    *value = function(LIBRARY_LIST(LIBRARY_VALUE, ##__VA_ARGS__));                                                     \
    return 0;                                                                                                          \
  }                                                                                                                    \
  LIBRARY_PROXY __typeof__(returned) Make##identifier##Call(identifier##Function function                              \
    LIBRARY_MAP(LIBRARY_PARAMETER, ##__VA_ARGS__))                                                                     \
  {                                                                                                                    \
    __typeof__(returned) value;                                                                                        \
    MakeLibraryCall(Invoke##identifier##Call, function, &value LIBRARY_MAP(LIBRARY_POINTER, ##__VA_ARGS__));           \
    return value;                                                                                                      \
  }                                                                                                                    \
  LIBRARY_PROXY int Try##identifier##Call(struct LibraryException* exception, __typeof__(returned)* value,             \
    identifier##Function function LIBRARY_MAP(LIBRARY_PARAMETER, ##__VA_ARGS__))                                       \
  {                                                                                                                    \
    exception->code = 0;                                                                                               \
    if (TryLibraryCall == NULL)                                                                                        \
      MakeLibraryCall(Invoke##identifier##Call, function, value LIBRARY_MAP(LIBRARY_POINTER, ##__VA_ARGS__));          \
    else                                                                                                               \
      TryLibraryCall(exception, Invoke##identifier##Call, function, value                                              \
        LIBRARY_MAP(LIBRARY_POINTER, ##__VA_ARGS__));                                                                  \
    return (exception->code != 0) ? -1 : 0;                                                                            \
  }

#define LIBRARY_PROCEDURE(identifier, ...)                                                                             \
  typedef void (LIBRARY_ABI* identifier##Function)(LIBRARY_LIST(LIBRARY_TYPE, ##__VA_ARGS__));                         \
  LIBRARY_PROXY uintptr_t Invoke##identifier##Call(va_list arguments)                                                  \
  {                                                                                                                    \
    identifier##Function function = va_arg(arguments, identifier##Function);                                           \
    LIBRARY_MAP(LIBRARY_FETCH, ##__VA_ARGS__)                                                                          \
    function(LIBRARY_LIST(LIBRARY_VALUE, ##__VA_ARGS__));                                                              \
    return 0;                                                                                                          \
  }                                                                                                                    \
  LIBRARY_PROXY void Make##identifier##Call(identifier##Function function                                              \
    LIBRARY_MAP(LIBRARY_PARAMETER, ##__VA_ARGS__))                                                                     \
  {                                                                                                                    \
    MakeLibraryCall(Invoke##identifier##Call, function LIBRARY_MAP(LIBRARY_POINTER, ##__VA_ARGS__));                   \
  }                                                                                                                    \
  LIBRARY_PROXY int Try##identifier##Call(struct LibraryException* exception,                                          \
    identifier##Function function LIBRARY_MAP(LIBRARY_PARAMETER, ##__VA_ARGS__))                                       \
  {                                                                                                                    \
    exception->code = 0;                                                                                               \
    if (TryLibraryCall == NULL)                                                                                        \
      MakeLibraryCall(Invoke##identifier##Call, function LIBRARY_MAP(LIBRARY_POINTER, ##__VA_ARGS__));                 \
    else                                                                                                               \
      TryLibraryCall(exception, Invoke##identifier##Call, function LIBRARY_MAP(LIBRARY_POINTER, ##__VA_ARGS__));       \
    return (exception->code != 0) ? -1 : 0;                                                                            \
  }

// Faults of the processor in Windows code as exceptions of Windows, as there: an access violation (0xc0000005 with the
// access, 0 read, 1 write, 8 execute, and the address), a division by zero (0xc0000094), an illegal instruction
// (0xc000001d), an exception of floating point that the code unmasked. Implemented by Exception.c: the reference is
// weak, NULL when it is not linked. RegisterLibrarySignalHandler() installs a handler of SIGSEGV, SIGBUS, SIGILL and
// SIGFPE for the process and keeps the actions it replaces: faults outside of PE images and signals sent by kill() go
// to them as the kernel would deliver them (the mask, SA_ONSTACK, SA_NODEFER, SA_RESETHAND of each), as does a fault
// nothing in Windows code or a guard handles (reported, then delivered from the frame of the fault; when the handler
// returns, the frame with its changes is restored). A fault continued keeps the extended state of XSAVE it had (upper
// halves of YMM). Call it after the host has installed its handlers of these signals (a crash reporter), once; a
// handler installed later sees faults of DLLs first. An overflow of the stack and a fault within 32 KB of its end stay
// signals, as do __fastfail, breakpoints (SIGTRAP) and machine checks of memory. The handler stays for the life of the
// process. Returns 0 on success, -1 when a handler cannot be installed or the thread of the first call has a shadow
// stack of CET (the dispatch does not follow it: faults of any thread with one stay signals)

int RegisterLibrarySignalHandler() __attribute__((weak));

// Address of the /GS cookie of MSVC in the image: from its load configuration, or the default value next to its
// complement in the image, where the CRT keeps them (images without a load configuration). NULL when there is none

uint64_t* GetLibrarySecurityCookie(struct Module* image);

// Runs the initialization of the image in the calling thread: dependencies first, then TLS callbacks and DllMain
// with DLL_PROCESS_ATTACH. LoadLibrary() never runs code of a DLL, a DLL that needs its CRT initialized is
// attached explicitly. Prepared threads get DLL_THREAD_ATTACH (unless DisableThreadLibraryCalls) and
// DLL_THREAD_DETACH at their exit, FreeLibrary() sends DLL_PROCESS_DETACH. Returns 0 on success, -1 when DllMain
// returns FALSE (the image stays loaded and not attached)

int AttachLibrary(struct Module* image);

// For providers: a function called at the exit of every prepared thread, after DLL_THREAD_DETACH and before its
// TLS blocks and TEB are freed (DLL code still sees its TEB). Up to 8 functions, returns 0 on success

typedef void (*LibraryThreadExit)();

int RegisterLibraryThreadExit(LibraryThreadExit function);

// For providers: DisableThreadLibraryCalls(), GetModuleHandle(), GetModuleFileName(), GetProcAddress() of Windows

int SetLibraryThreadCalls(const void* base, int enabled);
struct Module* GetLibraryByAddress(const void* address);
struct Module* GetLibraryByName(const char* name);

// For providers: blocks reached by Windows code without calling the system, NULL TEB when the thread is not prepared

#define LIBRARY_TEB_STACK_BASE      0x0008
#define LIBRARY_TEB_STACK_LIMIT     0x0010
#define LIBRARY_TEB_LAST_ERROR      0x0068
#define LIBRARY_TEB_TLS_SLOTS       0x1480
#define LIBRARY_TEB_TLS_SLOT_COUNT  64
#define LIBRARY_PEB_PROCESS_HEAP    0x0030

uint8_t* GetLibraryTEB();
uint8_t* GetLibraryPEB();

// Replace exactly one occurrence of the pattern inside executable sections, returns count of found occurrences
// Protection of the page is lifted for the write and restored

int PatchLibrary(struct Module* image, const uint8_t* pattern, const uint8_t* replacement, size_t length);

// Why the last LoadLibrary() or AttachLibrary() of the calling thread failed, and a text for it
// A module may use it to decide what to do, for example to fall back to Wine for LIBRARY_ERROR_ADDRESS_AWARE

#define LIBRARY_ERROR_NONE           0
#define LIBRARY_ERROR_OPEN           1   // The file cannot be opened or read
#define LIBRARY_ERROR_FORMAT         2   // Not a PE32+ x86-64 image
#define LIBRARY_ERROR_ADDRESS_AWARE  3   // Not large address aware
#define LIBRARY_ERROR_BROKEN         4   // Broken headers, sections, relocations, imports or TLS
#define LIBRARY_ERROR_UNSUPPORTED    5   // A feature the loader does not support
#define LIBRARY_ERROR_IMAGE_BASE     6   // Stripped relocations and the ImageBase is taken
#define LIBRARY_ERROR_TLS_INDEXES    7   // No free TLS index
#define LIBRARY_ERROR_ENTRY          8   // DllMain returned FALSE (AttachLibrary)
#define LIBRARY_ERROR_SYSTEM         9   // The system refused memory or a thread

int GetLibraryLastError();
const char* GetLibraryErrorText(int error);

// Imports of the image bound to the aborting thunk: missing in providers and dependencies, or forbidden
// name may be an ordinal (below 0x10000). Returns their count, callback may be NULL

typedef void (*LibraryImportCallback)(const char* module, const char* name, void* context);

size_t GetLibraryUnresolvedImports(struct Module* image, LibraryImportCallback callback, void* context);

// Name of an address for fault reports: "A.dll+0x1003 (Twice+0x3)", "A.dll+0x2000", "A.dll import thunk"
// Returns 0 when the address belongs to a loaded image or to its thunks, -1 otherwise

int GetLibraryAddressName(const void* address, char* buffer, size_t length);

#ifdef __cplusplus
}
#endif

#endif
