#define _GNU_SOURCE
#define LIBRARY_PRIVATE

#include "LoadLibrary.h"

#include <time.h>
#include <sched.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <malloc.h>
#include <pthread.h>
#include <fcntl.h>
#include <limits.h>
#include <cpuid.h>
#include <dirent.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/syscall.h>

// KERNEL32.dll functions implemented for LoadLibrary on top of Linux, see LoadLibrary.md
// Every function is called from Windows code, so it has to be LIBRARY_ABI (ms_abi)
// Win32 types: BOOL = int32_t, DWORD = uint32_t, SIZE_T = size_t, HANDLE = void*

#define HEAP_ZERO_MEMORY             0x00000008
#define HEAP_REALLOC_IN_PLACE_ONLY   0x00000010

#define PROCESS_HEAP                 ((void*)0x48454150)  // 'HEAP', any non-NULL value

// Errors: in the TEB (LastErrorValue) as in Windows, code may read it there directly; a thread without a TEB keeps
// it in a thread-local variable

static __thread uint32_t LastError = 0;

static uint32_t LIBRARY_ABI GetLastError()
{
  uint8_t* block = GetLibraryTEB();
  return block ? *(uint32_t*)(block + LIBRARY_TEB_LAST_ERROR) : LastError;
}

static void LIBRARY_ABI SetLastError(uint32_t value)
{
  uint8_t* block = GetLibraryTEB();

  if (block != NULL)
    *(uint32_t*)(block + LIBRARY_TEB_LAST_ERROR) = value;
  else
    LastError = value;
}

#define ERROR_FILE_NOT_FOUND         2
#define ERROR_PATH_NOT_FOUND         3
#define ERROR_TOO_MANY_OPEN_FILES    4
#define ERROR_ACCESS_DENIED          5
#define ERROR_INVALID_HANDLE         6
#define ERROR_NOT_ENOUGH_MEMORY      8
#define ERROR_NOT_SAME_DEVICE        17
#define ERROR_NO_MORE_FILES          18
#define ERROR_WRITE_PROTECT          19
#define ERROR_GEN_FAILURE            31
#define ERROR_SHARING_VIOLATION      32
#define ERROR_FILE_EXISTS            80
#define ERROR_INVALID_PARAMETER      87
#define ERROR_BROKEN_PIPE            109
#define ERROR_DISK_FULL              112
#define ERROR_INSUFFICIENT_BUFFER    122
#define ERROR_MOD_NOT_FOUND          126
#define ERROR_PROC_NOT_FOUND         127
#define ERROR_NEGATIVE_SEEK          131
#define ERROR_SEEK_ON_DEVICE         132
#define ERROR_DIR_NOT_EMPTY          145
#define ERROR_ALREADY_EXISTS         183
#define ERROR_FILENAME_EXCED_RANGE   206

// Identifiers

static uint32_t LIBRARY_ABI GetCurrentThreadId()
{
  return (uint32_t)syscall(SYS_gettid);
}

static uint32_t LIBRARY_ABI GetCurrentProcessId()
{
  return (uint32_t)getpid();
}

// Time

static uint32_t LIBRARY_ABI GetTickCount()
{
  struct timespec time;
  clock_gettime(CLOCK_MONOTONIC, &time);
  return (uint32_t)(time.tv_sec * 1000ULL + time.tv_nsec / 1000000);
}

static int32_t LIBRARY_ABI QueryPerformanceCounter(int64_t* value)
{
  struct timespec time;
  clock_gettime(CLOCK_MONOTONIC, &time);
  *value = time.tv_sec * 1000000000LL + time.tv_nsec;
  return 1;
}

static int32_t LIBRARY_ABI QueryPerformanceFrequency(int64_t* value)
{
  *value = 1000000000LL;
  return 1;
}

static void LIBRARY_ABI Sleep(uint32_t milliseconds)
{
  struct timespec time;

  if (milliseconds == 0)
  {
    // Sleep(0) gives up the rest of the time slice
    sched_yield();
    return;
  }

  time.tv_sec  = milliseconds / 1000;
  time.tv_nsec = (milliseconds % 1000) * 1000000L;

  while ((nanosleep(&time, &time) < 0) &&
         (errno == EINTR));
}

// Critical sections: CRITICAL_SECTION of x64 is 40 bytes, exactly the size of pthread_mutex_t of glibc x86-64
// Windows critical sections are recursive

_Static_assert(sizeof(pthread_mutex_t) <= 40, "pthread_mutex_t does not fit into CRITICAL_SECTION");

static void LIBRARY_ABI InitializeCriticalSection(void* section)
{
  pthread_mutexattr_t attributes;

  pthread_mutexattr_init(&attributes);
  pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_RECURSIVE);
  pthread_mutex_init((pthread_mutex_t*)section, &attributes);
  pthread_mutexattr_destroy(&attributes);
}

static int32_t LIBRARY_ABI InitializeCriticalSectionAndSpinCount(void* section, uint32_t count)
{
  InitializeCriticalSection(section);
  return 1;
}

static void LIBRARY_ABI EnterCriticalSection(void* section)
{
  pthread_mutex_lock((pthread_mutex_t*)section);
}

static void LIBRARY_ABI LeaveCriticalSection(void* section)
{
  pthread_mutex_unlock((pthread_mutex_t*)section);
}

static void LIBRARY_ABI DeleteCriticalSection(void* section)
{
  pthread_mutex_destroy((pthread_mutex_t*)section);
}

// Heap: one process heap on top of malloc. Every block starts with a header of 16 bytes that keeps the requested
// size: HeapSize returns it as Windows does, HEAP_ZERO_MEMORY of HeapReAlloc zeroes exactly the new tail, and the
// alignment of 16 that Windows gives on x64 is kept

#define HEAP_HEADER  16

static void* LIBRARY_ABI GetProcessHeap()
{
  return PROCESS_HEAP;
}

static void* LIBRARY_ABI HeapAlloc(void* heap, uint32_t flags, size_t size)
{
  uint8_t* block;

  if (size > SIZE_MAX - HEAP_HEADER)
    return NULL;

  block = (uint8_t*)((flags & HEAP_ZERO_MEMORY) ? calloc(1, size + HEAP_HEADER) : malloc(size + HEAP_HEADER));

  if (block == NULL)
    return NULL;

  *(size_t*)block = size;
  return block + HEAP_HEADER;
}

static int32_t LIBRARY_ABI HeapFree(void* heap, uint32_t flags, void* pointer)
{
  if (pointer != NULL)
    free((uint8_t*)pointer - HEAP_HEADER);

  return 1;
}

static void* LIBRARY_ABI HeapReAlloc(void* heap, uint32_t flags, void* pointer, size_t size)
{
  uint8_t* block;
  size_t length;

  if ((pointer == NULL) ||
      (size > SIZE_MAX - HEAP_HEADER))
    return NULL;

  block  = (uint8_t*)pointer - HEAP_HEADER;
  length = *(size_t*)block;

  if (flags & HEAP_REALLOC_IN_PLACE_ONLY)
  {
    if (size + HEAP_HEADER > malloc_usable_size(block))
      return NULL;
  }
  else if ((block = (uint8_t*)realloc(block, size + HEAP_HEADER)) == NULL)
  {
    return NULL;
  }

  if ((flags & HEAP_ZERO_MEMORY) &&
      (size  > length))
    memset(block + HEAP_HEADER + length, 0, size - length);

  *(size_t*)block = size;
  return block + HEAP_HEADER;
}

static void* LIBRARY_ABI HeapCreate(uint32_t options, size_t initial, size_t maximum)
{
  // All heaps are the one of the process, HeapDestroy() leaves their blocks as they are
  return PROCESS_HEAP;
}

static int32_t LIBRARY_ABI HeapDestroy(void* heap)
{
  return 1;
}

static int32_t LIBRARY_ABI HeapSetInformation(void* heap, uint32_t type, void* information, size_t length)
{
  return 1;
}

static size_t LIBRARY_ABI HeapSize(void* heap, uint32_t flags, const void* pointer)
{
  if (pointer == NULL)
    return (size_t)-1;

  return *(const size_t*)((const uint8_t*)pointer - HEAP_HEADER);
}

// Dynamic TLS (TlsAlloc): slots of the TEB, as in Windows, code may read them there directly; a thread without a TEB
// keeps them in a thread-local array. FLS (FlsAlloc) lives in a thread-local array, its callbacks run at the exit of
// a prepared thread for values that are still set.
//
// TlsFree() and FlsFree() clear the index in every thread, as Windows does, and FlsFree() hands the value of every
// thread to the callback: a DLL that takes the index next finds it empty everywhere, not the pointers of a freed DLL
// (the CRT of a DLL freed while threads that called it are alive). The threads with a TEB are listed for that from
// their first TlsSetValue() or FlsSetValue() to their exit. Reading stays as it is, without a lock

#define TLS_OUT_OF_INDEXES           0xffffffff
#define FLS_SLOT_COUNT               128

typedef void (LIBRARY_ABI *FlsCallback)(void* value);

struct SlotThread
{
  struct SlotThread* next;
  void** tls;                  // Slots of its TEB
  void** fls;                  // Its FlsValues
};

static pthread_mutex_t SlotLock = PTHREAD_MUTEX_INITIALIZER;
static struct SlotThread* SlotThreads;
static uint8_t TlsTaken[LIBRARY_TEB_TLS_SLOT_COUNT];
static uint8_t FlsTaken[FLS_SLOT_COUNT];
static void* FlsCallbacks[FLS_SLOT_COUNT];
static __thread void* TlsValues[LIBRARY_TEB_TLS_SLOT_COUNT];
static __thread void* FlsValues[FLS_SLOT_COUNT];
static __thread struct SlotThread ThisThread;
static __thread int ThisThreadListed;

static void ListThisThread()
{
  uint8_t* block;

  if ((block = GetLibraryTEB()) == NULL)
  {
    // A thread without a TEB runs no DLL code of its own, its values stay its own
    return;
  }

  ThisThread.tls = (void**)(block + LIBRARY_TEB_TLS_SLOTS);
  ThisThread.fls = FlsValues;

  pthread_mutex_lock(&SlotLock);
  ThisThread.next  = SlotThreads;
  SlotThreads      = &ThisThread;
  ThisThreadListed = 1;
  pthread_mutex_unlock(&SlotLock);
}

// A value is taken out of the FLS of a thread together with its callback under the lock, so it goes to the callback
// once, whether its thread exits first or FlsFree() takes it; the callback runs outside the lock
static void ReleaseFlsValue(void** values, uint32_t index)
{
  void* value;
  FlsCallback callback;

  pthread_mutex_lock(&SlotLock);
  value         = values[index];
  callback      = (FlsCallback)FlsCallbacks[index];
  values[index] = NULL;
  pthread_mutex_unlock(&SlotLock);

  if ((value    != NULL) &&
      (callback != NULL))
    callback(value);
}

// At the exit of a prepared thread: its values go to their callbacks, then it leaves the list while its TEB is there
static void ReleaseThisThread()
{
  struct SlotThread** link;

  for (uint32_t index = 0; index < FLS_SLOT_COUNT; index ++)
    if (FlsValues[index] != NULL)
      ReleaseFlsValue(FlsValues, index);

  if (ThisThreadListed)
  {
    pthread_mutex_lock(&SlotLock);
    for (link = &SlotThreads; (*link != NULL) && (*link != &ThisThread); link = &(*link)->next);
    if (*link != NULL)
      *link = ThisThread.next;
    ThisThreadListed = 0;
    pthread_mutex_unlock(&SlotLock);
  }
}

static uint32_t AllocateSlot(uint8_t* taken, uint32_t count, void** callbacks, void* callback)
{
  uint32_t index;

  pthread_mutex_lock(&SlotLock);
  for (index = 0; (index < count) && (taken[index] != 0); index ++);
  if (index < count)
  {
    taken[index] = 1;
    if (callbacks != NULL)
      callbacks[index] = callback;
  }
  pthread_mutex_unlock(&SlotLock);

  return (index < count) ? index : TLS_OUT_OF_INDEXES;
}

static void** GetTlsSlot(uint32_t index)
{
  uint8_t* block = GetLibraryTEB();
  return block ? (void**)(block + LIBRARY_TEB_TLS_SLOTS) + index : TlsValues + index;
}

static uint32_t LIBRARY_ABI TlsAlloc()
{
  return AllocateSlot(TlsTaken, LIBRARY_TEB_TLS_SLOT_COUNT, NULL, NULL);
}

static void* LIBRARY_ABI TlsGetValue(uint32_t index)
{
  if (index >= LIBRARY_TEB_TLS_SLOT_COUNT)
    return NULL;

  // Windows clears the last error on success
  SetLastError(0);
  return *GetTlsSlot(index);
}

static int32_t LIBRARY_ABI TlsSetValue(uint32_t index, void* value)
{
  if (index >= LIBRARY_TEB_TLS_SLOT_COUNT)
    return 0;

  if (!ThisThreadListed)
    ListThisThread();

  *GetTlsSlot(index) = value;
  return 1;
}

static int32_t LIBRARY_ABI TlsFree(uint32_t index)
{
  struct SlotThread* thread;

  if (index >= LIBRARY_TEB_TLS_SLOT_COUNT)
    return 0;

  pthread_mutex_lock(&SlotLock);
  for (thread = SlotThreads; thread != NULL; thread = thread->next)
    thread->tls[index] = NULL;
  *GetTlsSlot(index) = NULL;
  TlsTaken[index]    = 0;
  pthread_mutex_unlock(&SlotLock);
  return 1;
}

static uint32_t LIBRARY_ABI FlsAlloc(void* callback)
{
  return AllocateSlot(FlsTaken, FLS_SLOT_COUNT, FlsCallbacks, callback);
}

static void* LIBRARY_ABI FlsGetValue(uint32_t index)
{
  return (index < FLS_SLOT_COUNT) ? FlsValues[index] : NULL;
}

static int32_t LIBRARY_ABI FlsSetValue(uint32_t index, void* value)
{
  if (index >= FLS_SLOT_COUNT)
    return 0;

  if (!ThisThreadListed)
    ListThisThread();

  FlsValues[index] = value;
  return 1;
}

static int32_t LIBRARY_ABI FlsFree(uint32_t index)
{
  void* value;
  FlsCallback callback;
  struct SlotThread* thread;

  if (index >= FLS_SLOT_COUNT)
    return 0;

  // The value of the calling thread, listed or not, then the values of the other threads one by one, each taken
  // under the lock and handed to the callback from here, as FlsFree() of Windows does

  ReleaseFlsValue(FlsValues, index);

  do
  {
    pthread_mutex_lock(&SlotLock);
    for (thread = SlotThreads; (thread != NULL) && (thread->fls[index] == NULL); thread = thread->next);
    value    = (thread != NULL) ? thread->fls[index] : NULL;
    callback = (FlsCallback)FlsCallbacks[index];
    if (thread != NULL)
      thread->fls[index] = NULL;
    pthread_mutex_unlock(&SlotLock);

    if ((value    != NULL) &&
        (callback != NULL))
      callback(value);
  }
  while (value != NULL);

  pthread_mutex_lock(&SlotLock);
  FlsCallbacks[index] = NULL;
  FlsTaken[index]     = 0;
  pthread_mutex_unlock(&SlotLock);
  return 1;
}

// Modules: KERNEL32.dll is a handle of its own, other handles are bases of images loaded by LoadLibrary

static const char Kernel32Module[] = "KERNEL32.dll";
static const char ProcessModule[]  = "process";

static int IsKernel32(const char* name)
{
  return (strcasecmp(name, "KERNEL32.dll") == 0) || (strcasecmp(name, "KERNEL32") == 0);
}

static const void* FindModuleHandle(const char* name)
{
  struct Module* image;

  if (name == NULL)
    return ProcessModule;

  if (IsKernel32(name))
    return Kernel32Module;

  if ((image = GetLibraryByName(name)) != NULL)
    return image->base;

  SetLastError(ERROR_MOD_NOT_FOUND);
  return NULL;
}

static const void* LIBRARY_ABI GetModuleHandleA(const char* name)
{
  return FindModuleHandle(name);
}

// Names of modules are ASCII

static void ConvertModuleName(const uint16_t* name, char* buffer, size_t size)
{
  size_t index;

  for (index = 0; (name[index] != 0) && (index < (size - 1)); index ++)
    buffer[index] = (name[index] < 0x80) ? (char)name[index] : '?';
  buffer[index] = '\0';
}

static const void* LIBRARY_ABI GetModuleHandleW(const uint16_t* name)
{
  char buffer[256];

  if (name == NULL)
    return FindModuleHandle(NULL);

  ConvertModuleName(name, buffer, sizeof(buffer));
  return FindModuleHandle(buffer);
}

// A static CRT of MSVC looks so for functions of newer Windows, in api-ms-win-core-* and in kernel32 through
// GetProcAddress(), and falls back to what it imports when a module or a function is not found. KERNEL32 is the
// provider, other modules are not loaded here

static const void* LIBRARY_ABI LoadLibraryExW(const uint16_t* name, void* file, uint32_t flags)
{
  char buffer[256];

  if (name == NULL)
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return NULL;
  }

  ConvertModuleName(name, buffer, sizeof(buffer));

  if (IsKernel32(buffer))
    return Kernel32Module;

  SetLastError(ERROR_MOD_NOT_FOUND);
  return NULL;
}

// GetModuleHandleExW() as GetModuleHandleW() or by an address inside an image. Images keep no count of references
// for Windows code (the host loads and frees them), so PIN and UNCHANGED_REFCOUNT change nothing, and FreeLibrary()
// of Windows, which balances a reference GetModuleHandleExW() would take, unloads nothing

#define GET_MODULE_HANDLE_EX_FLAG_PIN                 0x00000001
#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT  0x00000002
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS        0x00000004

static int32_t LIBRARY_ABI GetModuleHandleExW(uint32_t flags, const uint16_t* name, const void** module)
{
  struct Module* image;

  if ((module == NULL) ||
      ((flags & ~(uint32_t)7) != 0) ||
      ((flags & (GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)) ==
       (GET_MODULE_HANDLE_EX_FLAG_PIN | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)))
  {
    if (module != NULL)
      *module = NULL;

    SetLastError(ERROR_INVALID_PARAMETER);
    return 0;
  }

  if ((flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) == 0)
  {
    *module = GetModuleHandleW(name);
    return *module != NULL;
  }

  if ((image = GetLibraryByAddress(name)) == NULL)
  {
    *module = NULL;
    SetLastError(ERROR_MOD_NOT_FOUND);
    return 0;
  }

  *module = image->base;
  return 1;
}

static int32_t LIBRARY_ABI FreeKernel32Library(const void* module)
{
  struct Module* image;

  if ((module == Kernel32Module) ||
      (((image = GetLibraryByAddress(module)) != NULL) && (image->base == module)))
    return 1;

  SetLastError(ERROR_INVALID_HANDLE);
  return 0;
}

static void* LIBRARY_ABI WinGetProcAddress(const void* module, const char* name)
{
  const struct LibraryImport* entry;
  struct Module* image;
  void* function;

  function = NULL;

  if (module == Kernel32Module)
  {
    if ((uintptr_t)name >= 0x10000)
    {
      entry    = FindLibraryImport(Kernel32Module, name);
      function = entry ? entry->function : NULL;
    }
  }
  else if ((image = GetLibraryByAddress(module)) != NULL)
  {
    function = GetProcAddress(image, name);
  }

  if (function == NULL)
    SetLastError(ERROR_PROC_NOT_FOUND);

  return function;
}

static uint32_t LIBRARY_ABI GetModuleFileNameA(const void* module, char* buffer, uint32_t size)
{
  struct Module* image;
  char path[PATH_MAX];
  ssize_t length;

  if (size == 0)
    return 0;

  if ((module == NULL) ||
      (module == ProcessModule))
  {
    length = readlink("/proc/self/exe", path, sizeof(path) - 1);
    path[(length > 0) ? length : 0] = '\0';
  }
  else if (module == Kernel32Module)
  {
    snprintf(path, sizeof(path), "%s", Kernel32Module);
  }
  else if ((image = GetLibraryByAddress(module)) != NULL)
  {
    snprintf(path, sizeof(path), "%s/%s", image->directory, image->name);
  }
  else
  {
    SetLastError(ERROR_MOD_NOT_FOUND);
    return 0;
  }

  length = strlen(path);

  if ((size_t)length >= size)
  {
    // Truncated as Windows does: size - 1 characters, the result is size
    memcpy(buffer, path, size - 1);
    buffer[size - 1] = '\0';
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return size;
  }

  memcpy(buffer, path, length + 1);
  return (uint32_t)length;
}

static int32_t LIBRARY_ABI DisableThreadLibraryCalls(const void* module)
{
  return SetLibraryThreadCalls(module, 0) == 0;
}

// Process: what the startup code of the CRT asks for

static int32_t LIBRARY_ABI IsDebuggerPresent()
{
  return 0;
}

static void* LIBRARY_ABI GetCurrentProcess()
{
  return (void*)(intptr_t)-1;
}

static const uint16_t EmptyCommandLine[1] = { 0 };
static const uint16_t* WideCommandLine   = EmptyCommandLine;

static const char* LIBRARY_ABI GetCommandLineA()
{
  return program_invocation_name;
}

static const uint16_t* LIBRARY_ABI GetCommandLineW()
{
  // Converted once from the ANSI page by the constructor
  return WideCommandLine;
}

static void LIBRARY_ABI GetStartupInfoA(uint8_t* information)
{
  // STARTUPINFOA of x64 is 104 bytes, cb first; no redirected handles
  memset(information, 0, 104);
  *(uint32_t*)information = 104;
}

static void LIBRARY_ABI GetStartupInfoW(uint8_t* information)
{
  // STARTUPINFOW has the layout of STARTUPINFOA, its strings are wide
  GetStartupInfoA(information);
}

static const char EmptyEnvironment[2]      = { 0, 0 };
static const uint16_t EmptyEnvironmentW[2] = { 0, 0 };

static const char* LIBRARY_ABI GetEnvironmentStrings()
{
  // The environment of the process stays out of the DLL
  return EmptyEnvironment;
}

static const uint16_t* LIBRARY_ABI GetEnvironmentStringsW()
{
  return EmptyEnvironmentW;
}

static int32_t LIBRARY_ABI FreeEnvironmentStringsA(const char* strings)
{
  return 1;
}

static int32_t LIBRARY_ABI FreeEnvironmentStringsW(const uint16_t* strings)
{
  return 1;
}

static void* LIBRARY_ABI EncodePointer(void* pointer)
{
  return pointer;
}

static void* LIBRARY_ABI DecodePointer(void* pointer)
{
  return pointer;
}

static void* ExceptionFilter = NULL;

static void* LIBRARY_ABI SetUnhandledExceptionFilter(void* filter)
{
  void* previous  = ExceptionFilter;
  ExceptionFilter = filter;
  return previous;
}

static int32_t LIBRARY_ABI UnhandledExceptionFilter(void* information)
{
  // The filter of SetUnhandledExceptionFilter() decides, without one EXCEPTION_CONTINUE_SEARCH
  int32_t (LIBRARY_ABI *filter)(void* information) = ExceptionFilter;
  return (filter != NULL) ? filter(information) : 0;
}

static void LIBRARY_ABI __attribute__((noreturn)) ExitProcess(uint32_t code)
{
  // The CRT calls it on a fatal error: the DLL must not end the host process quietly
  LibraryReport(LOG_CRIT, "PE image called ExitProcess(%u), aborting\n", code);
  abort();
}

static int32_t LIBRARY_ABI TerminateProcess(void* process, uint32_t code)
{
  if (process != GetCurrentProcess())
    return 0;

  LibraryReport(LOG_CRIT, "PE image called TerminateProcess(%u), aborting\n", code);
  abort();
}

static uint64_t ConvertFileTime(const struct timespec* time)
{
  // FILETIME: 100 ns since 1601-01-01
  return (uint64_t)time->tv_sec * 10000000ULL + time->tv_nsec / 100 + 116444736000000000ULL;
}

static void LIBRARY_ABI GetSystemTimeAsFileTime(uint64_t* value)
{
  struct timespec time;

  clock_gettime(CLOCK_REALTIME, &time);
  *value = ConvertFileTime(&time);
}

// Interlocked singly linked lists: SLIST_HEADER of x64 is 16 bytes, the depth and a sequence in the first quadword,
// the first entry in the second (its low 4 bits are not stored). The startup of a static MSVC CRT keeps the names of
// type_info in one, initialized at the attach and flushed at the detach. Nothing pushes here
// (InterlockedPushEntrySList is not here), so the two quadwords need not change together

static void LIBRARY_ABI InitializeSListHead(uint64_t* header)
{
  __atomic_store_n(&header[0], 0, __ATOMIC_RELAXED);
  __atomic_store_n(&header[1], 0, __ATOMIC_RELEASE);
}

static void* LIBRARY_ABI InterlockedFlushSList(uint64_t* header)
{
  uint64_t first;

  first = __atomic_exchange_n(&header[1], 0, __ATOMIC_ACQ_REL);
  __atomic_and_fetch(&header[0], ~(uint64_t)0xffff, __ATOMIC_RELAXED);
  return (void*)(uintptr_t)(first & ~(uint64_t)0xf);
}

// Code pages: Windows-1252 as the ANSI page, 437 as the OEM page, UTF-8 (65001); characters above 0xff become
// the default character outside UTF-8

#define CP_UTF8                      65001

static uint32_t LIBRARY_ABI GetACP()
{
  return 1252;
}

static uint32_t LIBRARY_ABI GetOEMCP()
{
  return 437;
}

static uint32_t LIBRARY_ABI GetThreadLocale()
{
  // en-US
  return 0x0409;
}

static int32_t LIBRARY_ABI IsValidCodePage(uint32_t page)
{
  return (page == 1252) || (page == 437) || (page == CP_UTF8);
}

static int32_t LIBRARY_ABI GetCPInfo(uint32_t page, uint8_t* information)
{
  // CPINFO: MaxCharSize, DefaultChar[2], LeadByte[12]
  memset(information, 0, 20);
  *(uint32_t*)information = (page == CP_UTF8) ? 4 : 1;
  information[4] = '?';
  return 1;
}

static int32_t LIBRARY_ABI WideCharToMultiByte(uint32_t page, uint32_t flags, const uint16_t* input, int32_t length, char* output, int32_t size, const char* fallback, int32_t* used)
{
  char buffer[4];
  uint32_t code;
  int32_t count;
  int32_t width;

  if (length < 0)
  {
    // A terminated string, the terminator is a part of the result
    for (length = 0; input[length] != 0; length ++);
    length ++;
  }

  count = 0;

  for (int32_t index = 0; index < length; index ++)
  {
    code  = input[index];
    width = 1;

    if (page == CP_UTF8)
    {
      if ((code >= 0xd800) && (code < 0xdc00) && (index + 1 < length) && (input[index + 1] >= 0xdc00) && (input[index + 1] < 0xe000))
      {
        code = 0x10000 + ((code - 0xd800) << 10) + (input[index + 1] - 0xdc00);
        index ++;
      }

      if (code < 0x80)
      {
        buffer[0] = code;
      }
      else if (code < 0x800)
      {
        width     = 2;
        buffer[0] = 0xc0 | (code >> 6);
        buffer[1] = 0x80 | (code & 0x3f);
      }
      else if (code < 0x10000)
      {
        width     = 3;
        buffer[0] = 0xe0 | (code >> 12);
        buffer[1] = 0x80 | ((code >> 6) & 0x3f);
        buffer[2] = 0x80 | (code & 0x3f);
      }
      else
      {
        width     = 4;
        buffer[0] = 0xf0 | (code >> 18);
        buffer[1] = 0x80 | ((code >> 12) & 0x3f);
        buffer[2] = 0x80 | ((code >> 6) & 0x3f);
        buffer[3] = 0x80 | (code & 0x3f);
      }
    }
    else
    {
      buffer[0] = (code < 0x100) ? (char)code : (fallback ? *fallback : '?');

      if ((code >= 0x100) && (used != NULL))
        *used = 1;
    }

    if (size != 0)
    {
      if (count + width > size)
      {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
      }

      memcpy(output + count, buffer, width);
    }

    count += width;
  }

  return count;
}

static int32_t LIBRARY_ABI MultiByteToWideChar(uint32_t page, uint32_t flags, const uint8_t* input, int32_t length, uint16_t* output, int32_t size)
{
  uint32_t code;
  int32_t count;
  int32_t extra;
  int32_t width;

  if (length < 0)
  {
    for (length = 0; input[length] != 0; length ++);
    length ++;
  }

  count = 0;

  for (int32_t index = 0; index < length; index ++)
  {
    code = input[index];

    if ((page == CP_UTF8) && (code >= 0xc0))
    {
      extra = (code >= 0xf0) ? 3 : (code >= 0xe0) ? 2 : 1;
      code &= 0x3f >> extra;

      for (int32_t part = 0; (part < extra) && (index + 1 < length); part ++)
        code = (code << 6) | (input[++ index] & 0x3f);
    }

    width = (code >= 0x10000) ? 2 : 1;

    if (size != 0)
    {
      if (count + width > size)
      {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return 0;
      }

      if (width == 2)
      {
        output[count]     = 0xd800 + ((code - 0x10000) >> 10);
        output[count + 1] = 0xdc00 + ((code - 0x10000) & 0x3ff);
      }
      else
      {
        output[count] = (uint16_t)code;
      }
    }

    count += width;
  }

  return count;
}

// Character types and case mapping of Latin-1 (Windows-1252 below 0x80 and 0xa0-0xff), what the CRT builds its
// tables of with; characters above 0xff have no type and map to themselves

#define CT_CTYPE1                    1
#define C1_UPPER                     0x0001
#define C1_LOWER                     0x0002
#define C1_DIGIT                     0x0004
#define C1_SPACE                     0x0008
#define C1_PUNCT                     0x0010
#define C1_CNTRL                     0x0020
#define C1_BLANK                     0x0040
#define C1_XDIGIT                    0x0080
#define C1_ALPHA                     0x0100
#define C1_DEFINED                   0x0200
#define LCMAP_LOWERCASE              0x00000100
#define LCMAP_UPPERCASE              0x00000200

static uint16_t GetCharacterType(uint32_t code)
{
  uint16_t type;

  if (code >= 0x100)
    return 0;

  type = C1_DEFINED;

  if (((code >= 'A') && (code <= 'Z')) || ((code >= 0xc0) && (code <= 0xde) && (code != 0xd7)))
    type |= C1_UPPER | C1_ALPHA;
  if (((code >= 'a') && (code <= 'z')) || ((code >= 0xdf) && (code != 0xf7)))
    type |= C1_LOWER | C1_ALPHA;
  if ((code >= '0') && (code <= '9'))
    type |= C1_DIGIT;
  if (((code >= '0') && (code <= '9')) || ((code >= 'A') && (code <= 'F')) || ((code >= 'a') && (code <= 'f')))
    type |= C1_XDIGIT;
  if (((code >= 0x09) && (code <= 0x0d)) || (code == ' ') || (code == 0xa0))
    type |= C1_SPACE;
  if ((code == ' ') || (code == '\t') || (code == 0xa0))
    type |= C1_BLANK;
  if ((code < 0x20) || (code == 0x7f) || ((code >= 0x80) && (code < 0xa0)))
    type |= C1_CNTRL;
  if ((((code >= 0x21) && (code <= 0x7e)) || ((code >= 0xa1) && (code <= 0xbf)) || (code == 0xd7) || (code == 0xf7)) && !(type & (C1_ALPHA | C1_DIGIT)))
    type |= C1_PUNCT;

  return type;
}

static uint32_t MapCharacter(uint32_t code, uint32_t flags)
{
  if ((flags & LCMAP_LOWERCASE) && (GetCharacterType(code) & C1_UPPER))
    return code + 0x20;
  if ((flags & LCMAP_UPPERCASE) && (GetCharacterType(code) & C1_LOWER) && (code != 0xdf) && (code != 0xff))
    return code - 0x20;

  return code;
}

static int32_t LIBRARY_ABI GetStringTypeW(uint32_t kind, const uint16_t* input, int32_t length, uint16_t* types)
{
  if (length < 0)
    for (length = 0; input[length] != 0; length ++);

  for (int32_t index = 0; index < length; index ++)
    types[index] = (kind == CT_CTYPE1) ? GetCharacterType(input[index]) : 0;

  return 1;
}

static int32_t LIBRARY_ABI GetStringTypeA(uint32_t locale, uint32_t kind, const uint8_t* input, int32_t length, uint16_t* types)
{
  if (length < 0)
    for (length = 0; input[length] != 0; length ++);

  for (int32_t index = 0; index < length; index ++)
    types[index] = (kind == CT_CTYPE1) ? GetCharacterType(input[index]) : 0;

  return 1;
}

static int32_t LIBRARY_ABI LCMapStringW(uint32_t locale, uint32_t flags, const uint16_t* input, int32_t length, uint16_t* output, int32_t size)
{
  if (length < 0)
  {
    for (length = 0; input[length] != 0; length ++);
    length ++;
  }

  if (size == 0)
    return length;

  if (size < length)
  {
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return 0;
  }

  for (int32_t index = 0; index < length; index ++)
    output[index] = (uint16_t)MapCharacter(input[index], flags);

  return length;
}

static int32_t LIBRARY_ABI LCMapStringA(uint32_t locale, uint32_t flags, const uint8_t* input, int32_t length, uint8_t* output, int32_t size)
{
  if (length < 0)
  {
    for (length = 0; input[length] != 0; length ++);
    length ++;
  }

  if (size == 0)
    return length;

  if (size < length)
  {
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return 0;
  }

  for (int32_t index = 0; index < length; index ++)
    output[index] = (uint8_t)MapCharacter(input[index], flags);

  return length;
}

// Locale: en-US with the code pages above, other items are empty strings

#define LOCALE_IDEFAULTCODEPAGE      0x0000000b
#define LOCALE_IDEFAULTANSICODEPAGE  0x00001004
#define LOCALE_RETURN_NUMBER         0x20000000

static int32_t LIBRARY_ABI GetLocaleInfoA(uint32_t locale, uint32_t type, char* output, int32_t size)
{
  const char* value;
  int32_t length;

  switch (type & ~LOCALE_RETURN_NUMBER)
  {
    case LOCALE_IDEFAULTCODEPAGE:      value = "437";  break;
    case LOCALE_IDEFAULTANSICODEPAGE:  value = "1252"; break;
    default:                           value = "";     break;
  }

  if (type & LOCALE_RETURN_NUMBER)
  {
    // A DWORD instead of a string, its length is counted in characters
    if (size == 0)
      return sizeof(uint32_t);
    if (size < (int32_t)sizeof(uint32_t))
      return 0;
    *(uint32_t*)output = (uint32_t)strtoul(value, NULL, 10);
    return sizeof(uint32_t);
  }

  length = strlen(value) + 1;

  if (size == 0)
    return length;

  if (size < length)
  {
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return 0;
  }

  memcpy(output, value, length);
  return length;
}

// Files: a handle is a file descriptor behind HANDLE_BASE, a small value as handles of Windows are; the standard
// handles are the descriptors 0, 1 and 2 until SetStdHandle() changes them. A handle is the descriptor as a shared
// object of the process sees it: one the host closes and opens again is the new file. Names are UTF-16 (the ANSI page
// in the functions of A), converted to UTF-8 with \ as /, relative to the current directory of the process; there are
// no drives, NUL opens /dev/null and the console is not here. Sharing modes are not kept, programs the process runs
// inherit no descriptor (O_CLOEXEC), OVERLAPPED and FILE_FLAG_DELETE_ON_CLOSE are refused (a name removed after the
// open could be another file by then)

#define STD_INPUT_HANDLE             ((uint32_t)-10)
#define STD_OUTPUT_HANDLE            ((uint32_t)-11)
#define STD_ERROR_HANDLE             ((uint32_t)-12)
#define HANDLE_BASE                  0x100
#define INVALID_HANDLE_VALUE         ((void*)(intptr_t)-1)
#define INVALID_SET_FILE_POINTER     ((uint32_t)-1)
#define FILE_TYPE_UNKNOWN            0
#define FILE_TYPE_DISK               1
#define FILE_TYPE_CHAR               2
#define FILE_TYPE_PIPE               3
#define GENERIC_READ                 0x80000000
#define GENERIC_WRITE                0x40000000
#define GENERIC_ALL                  0x10000000
#define FILE_READ_DATA               0x00000001
#define FILE_WRITE_DATA              0x00000002
#define FILE_APPEND_DATA             0x00000004
#define CREATE_NEW                   1
#define CREATE_ALWAYS                2
#define OPEN_EXISTING                3
#define OPEN_ALWAYS                  4
#define TRUNCATE_EXISTING            5
#define FILE_ATTRIBUTE_READONLY      0x00000001
#define FILE_ATTRIBUTE_HIDDEN        0x00000002
#define FILE_ATTRIBUTE_DIRECTORY     0x00000010
#define FILE_ATTRIBUTE_ARCHIVE       0x00000020
#define FILE_FLAG_BACKUP_SEMANTICS   0x02000000
#define FILE_FLAG_DELETE_ON_CLOSE    0x04000000
#define FILE_FLAG_OVERLAPPED         0x40000000
#define MOVEFILE_REPLACE_EXISTING    0x00000001
#define MOVEFILE_DELAY_UNTIL_REBOOT  0x00000004

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE             (1 << 0)
#endif

static uint32_t ConvertSystemError(int number)
{
  switch (number)
  {
    case ENOENT:        return ERROR_FILE_NOT_FOUND;
    case ENOTDIR:       return ERROR_PATH_NOT_FOUND;
    case EMFILE:
    case ENFILE:        return ERROR_TOO_MANY_OPEN_FILES;
    case EACCES:
    case EPERM:
    case EISDIR:        return ERROR_ACCESS_DENIED;
    case EBADF:         return ERROR_INVALID_HANDLE;
    case ENOMEM:        return ERROR_NOT_ENOUGH_MEMORY;
    case EXDEV:         return ERROR_NOT_SAME_DEVICE;
    case EROFS:         return ERROR_WRITE_PROTECT;
    case EBUSY:
    case ETXTBSY:       return ERROR_SHARING_VIOLATION;
    case EINVAL:        return ERROR_INVALID_PARAMETER;
    case EPIPE:         return ERROR_BROKEN_PIPE;
    case ENOSPC:
    case EDQUOT:        return ERROR_DISK_FULL;
    case ESPIPE:        return ERROR_SEEK_ON_DEVICE;
    case ENOTEMPTY:     return ERROR_DIR_NOT_EMPTY;
    case EEXIST:        return ERROR_ALREADY_EXISTS;
    case ENAMETOOLONG:  return ERROR_FILENAME_EXCED_RANGE;
  }

  return ERROR_GEN_FAILURE;
}

static void SetSystemError()
{
  SetLastError(ConvertSystemError(errno));
}

// The descriptor of a handle, or -1 and ERROR_INVALID_HANDLE

static int GetDescriptor(const void* handle)
{
  intptr_t value = (intptr_t)handle - HANDLE_BASE;

  if ((value >= 0) &&
      (value <= INT_MAX))
    return (int)value;

  SetLastError(ERROR_INVALID_HANDLE);
  return -1;
}

static void* MakeFileHandle(int descriptor)
{
  return (void*)((intptr_t)descriptor + HANDLE_BASE);
}

static void* StandardHandles[3] =
{
  (void*)(intptr_t)(HANDLE_BASE + STDIN_FILENO),
  (void*)(intptr_t)(HANDLE_BASE + STDOUT_FILENO),
  (void*)(intptr_t)(HANDLE_BASE + STDERR_FILENO)
};

static void* LIBRARY_ABI GetStdHandle(uint32_t number)
{
  // STD_INPUT_HANDLE, STD_OUTPUT_HANDLE and STD_ERROR_HANDLE are -10, -11 and -12
  uint32_t index = STD_INPUT_HANDLE - number;

  if (index < 3)
    return __atomic_load_n(&StandardHandles[index], __ATOMIC_RELAXED);

  SetLastError(ERROR_INVALID_HANDLE);
  return INVALID_HANDLE_VALUE;
}

static int32_t LIBRARY_ABI SetStdHandle(uint32_t number, void* handle)
{
  uint32_t index = STD_INPUT_HANDLE - number;

  if (index < 3)
  {
    __atomic_store_n(&StandardHandles[index], handle, __ATOMIC_RELAXED);
    return 1;
  }

  SetLastError(ERROR_INVALID_HANDLE);
  return 0;
}

static uint32_t LIBRARY_ABI GetFileType(void* handle)
{
  struct stat status;
  int descriptor;

  if ((descriptor = GetDescriptor(handle)) < 0)
    return FILE_TYPE_UNKNOWN;

  if (fstat(descriptor, &status) < 0)
  {
    SetSystemError();
    return FILE_TYPE_UNKNOWN;
  }

  if (S_ISREG(status.st_mode) || S_ISDIR(status.st_mode))
    return FILE_TYPE_DISK;
  if (S_ISCHR(status.st_mode))
    return FILE_TYPE_CHAR;
  if (S_ISFIFO(status.st_mode) || S_ISSOCK(status.st_mode))
    return FILE_TYPE_PIPE;

  return FILE_TYPE_UNKNOWN;
}

static uint32_t LIBRARY_ABI SetHandleCount(uint32_t count)
{
  return count;
}

// A name of Linux in a buffer of PATH_MAX: \ is /. Names of devices are for opening alone: NUL opens /dev/null, the
// names of the console are not found, and other functions refuse them, so DeleteFileW(L"NUL") leaves /dev/null

static int AdjustFileName(char* name, int opening)
{
  char* character;

  for (character = name; *character != '\0'; character ++)
    if (*character == '\\')
      *character = '/';

  if ((opening != 0) &&
      (strcasecmp(name, "NUL") == 0))
  {
    strcpy(name, "/dev/null");
    return 0;
  }

  if ((strcasecmp(name, "NUL") == 0) ||
      (strcasecmp(name, "CON") == 0) ||
      (strcasecmp(name, "CONIN$") == 0) ||
      (strcasecmp(name, "CONOUT$") == 0))
  {
    SetLastError((opening != 0) ? ERROR_FILE_NOT_FOUND : ERROR_ACCESS_DENIED);
    return -1;
  }

  return 0;
}

static int ConvertFileName(const uint16_t* name, char* buffer, int opening)
{
  if (name == NULL)
  {
    SetLastError(ERROR_PATH_NOT_FOUND);
    return -1;
  }

  if (WideCharToMultiByte(CP_UTF8, 0, name, -1, buffer, PATH_MAX, NULL, NULL) == 0)
  {
    SetLastError(ERROR_FILENAME_EXCED_RANGE);
    return -1;
  }

  return AdjustFileName(buffer, opening);
}

// EBADF of an open descriptor is a handle without the access (O_PATH, or the other direction), as in Windows

static void SetTransferError(int descriptor)
{
  if ((errno == EBADF) &&
      (fcntl(descriptor, F_GETFD) >= 0))
    SetLastError(ERROR_ACCESS_DENIED);
  else
    SetSystemError();
}

static void* LIBRARY_ABI CreateFileW(const uint16_t* name, uint32_t access, uint32_t share, void* security, uint32_t disposition, uint32_t flags, void* model)
{
  // O_ flags of CREATE_NEW, CREATE_ALWAYS, OPEN_EXISTING, OPEN_ALWAYS and TRUNCATE_EXISTING
  static const int creations[] = { 0, O_CREAT | O_EXCL, O_CREAT | O_TRUNC, 0, O_CREAT, O_TRUNC };

  char path[PATH_MAX];
  struct stat status;
  mode_t permissions;
  uint32_t reading;
  uint32_t writing;
  int descriptor;
  int creation;
  int existed;
  int mode;

  if ((disposition < CREATE_NEW) ||
      (disposition > TRUNCATE_EXISTING) ||
      ((flags & (FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE)) != 0) ||
      ((disposition == TRUNCATE_EXISTING) && ((access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA)) == 0)))
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return INVALID_HANDLE_VALUE;
  }

  if (ConvertFileName(name, path, 1) < 0)
    return INVALID_HANDLE_VALUE;

  reading  = access & (GENERIC_READ | GENERIC_ALL | FILE_READ_DATA);
  writing  = access & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA);
  creation = creations[disposition];

  // No access to the data (attributes alone) is O_PATH, which reads and writes nothing; O_PATH does not create, so a
  // file created without such access is opened for reading
  if (writing != 0)
    mode = (reading != 0) ? O_RDWR : O_WRONLY;
  else if ((reading != 0) || (creation != 0))
    mode = O_RDONLY;
  else
    mode = O_PATH;

  mode |= O_CLOEXEC;

  // FILE_APPEND_DATA without FILE_WRITE_DATA writes at the end alone
  if (writing == FILE_APPEND_DATA)
    mode |= O_APPEND;

  permissions = ((flags & FILE_ATTRIBUTE_READONLY) != 0) ? 0444 : 0666;
  existed     = 0;

  if ((creation & (O_CREAT | O_EXCL)) == O_CREAT)
  {
    // CREATE_ALWAYS and OPEN_ALWAYS tell whether the file was there: created exclusively first
    descriptor = open(path, mode | O_CREAT | O_EXCL, permissions);

    if ((descriptor < 0) &&
        (errno == EEXIST))
    {
      descriptor = open(path, mode | creation, permissions);
      existed    = 1;
    }
  }
  else
  {
    descriptor = open(path, mode | creation, permissions);
  }

  if (descriptor < 0)
  {
    SetLastError((errno == EEXIST) ? ERROR_FILE_EXISTS : ConvertSystemError(errno));
    return INVALID_HANDLE_VALUE;
  }

  if ((fstat(descriptor, &status) == 0) &&
      (S_ISDIR(status.st_mode)) &&
      ((flags & FILE_FLAG_BACKUP_SEMANTICS) == 0))
  {
    // A directory opens with FILE_FLAG_BACKUP_SEMANTICS
    close(descriptor);
    SetLastError(ERROR_ACCESS_DENIED);
    return INVALID_HANDLE_VALUE;
  }

  SetLastError(existed ? ERROR_ALREADY_EXISTS : 0);
  return MakeFileHandle(descriptor);
}

// The name in the ANSI page, converted to UTF-16 for CreateFileW() as in Windows

static void* LIBRARY_ABI CreateFileA(const char* name, uint32_t access, uint32_t share, void* security, uint32_t disposition, uint32_t flags, void* model)
{
  uint16_t wide[PATH_MAX];

  if (name == NULL)
    return CreateFileW(NULL, access, share, security, disposition, flags, model);

  if (MultiByteToWideChar(0, 0, (const uint8_t*)name, -1, wide, PATH_MAX) == 0)
  {
    SetLastError(ERROR_FILENAME_EXCED_RANGE);
    return INVALID_HANDLE_VALUE;
  }

  return CreateFileW(wide, access, share, security, disposition, flags, model);
}

static int32_t LIBRARY_ABI ReadFile(void* handle, void* data, uint32_t length, uint32_t* count, void* overlapped)
{
  ssize_t result;
  int descriptor;

  if (count != NULL)
    *count = 0;

  if ((descriptor = GetDescriptor(handle)) < 0)
    return 0;

  if (overlapped != NULL)
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return 0;
  }

  // The end of a pipe is TRUE and 0 bytes here, FALSE and ERROR_BROKEN_PIPE in Windows; the CRT takes both as the end
  do
    result = read(descriptor, data, length);
  while ((result < 0) &&
         (errno == EINTR));

  if (result < 0)
  {
    SetTransferError(descriptor);
    return 0;
  }

  if (count != NULL)
    *count = (uint32_t)result;

  return 1;
}

static int32_t LIBRARY_ABI WriteFile(void* handle, const void* data, uint32_t length, uint32_t* written, void* overlapped)
{
  ssize_t result;
  uint32_t count;
  int descriptor;

  if (written != NULL)
    *written = 0;

  if ((descriptor = GetDescriptor(handle)) < 0)
    return 0;

  if (overlapped != NULL)
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return 0;
  }

  // All of it, as a synchronous WriteFile() of Windows writes; a write of 0 bytes still checks the descriptor
  count = 0;

  for (;;)
  {
    result = write(descriptor, (const uint8_t*)data + count, length - count);

    if ((result < 0) &&
        (errno == EINTR))
      continue;

    if (result > 0)
      count += (uint32_t)result;

    if ((result <= 0) ||
        (count >= length))
      break;
  }

  if (written != NULL)
    *written = count;

  // Bytes written are a success with their count, so a caller does not write them again; so is a full pipe of
  // O_NONBLOCK (EAGAIN), as a pipe of PIPE_NOWAIT in Windows
  if ((result < 0) &&
      (count == 0) &&
      (errno != EAGAIN))
  {
    SetTransferError(descriptor);
    return 0;
  }

  return 1;
}

static int32_t LIBRARY_ABI SetFilePointerEx(void* handle, int64_t distance, int64_t* position, uint32_t method)
{
  off_t offset;
  int descriptor;

  if ((descriptor = GetDescriptor(handle)) < 0)
    return 0;

  // FILE_BEGIN, FILE_CURRENT and FILE_END are SEEK_SET, SEEK_CUR and SEEK_END
  if (method > SEEK_END)
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return 0;
  }

  if ((offset = lseek(descriptor, distance, (int)method)) < 0)
  {
    SetLastError((errno == EINVAL) ? ERROR_NEGATIVE_SEEK : ConvertSystemError(errno));
    return 0;
  }

  if (position != NULL)
    *position = offset;

  return 1;
}

// The distance in two halves, or a signed one of 32 bits when high is NULL; the low half of the new position is the
// result, with high NULL a position past 4 GB too, as in Wine. A low half of 0xffffffff clears the last error, so a
// caller tells it from INVALID_SET_FILE_POINTER of a failure

static uint32_t LIBRARY_ABI SetFilePointer(void* handle, int32_t distance, int32_t* high, uint32_t method)
{
  int64_t position;
  int64_t value;
  uint32_t low;

  value = (high != NULL) ? (int64_t)(((uint64_t)(uint32_t)*high << 32) | (uint32_t)distance) : distance;

  if (SetFilePointerEx(handle, value, &position, method) == 0)
    return INVALID_SET_FILE_POINTER;

  if (high != NULL)
    *high = (int32_t)(position >> 32);

  low = (uint32_t)position;

  if (low == INVALID_SET_FILE_POINTER)
    SetLastError(0);

  return low;
}

static int32_t LIBRARY_ABI SetEndOfFile(void* handle)
{
  off_t offset;
  int descriptor;

  if ((descriptor = GetDescriptor(handle)) < 0)
    return 0;

  if (((offset = lseek(descriptor, 0, SEEK_CUR)) < 0) ||
      (ftruncate(descriptor, offset) < 0))
  {
    SetSystemError();
    return 0;
  }

  return 1;
}

static int32_t LIBRARY_ABI FlushFileBuffers(void* handle)
{
  int descriptor;

  if ((descriptor = GetDescriptor(handle)) < 0)
    return 0;

  // Pipes and terminals have nothing to write out (EINVAL)
  if ((fsync(descriptor) < 0) &&
      (errno != EINVAL))
  {
    SetSystemError();
    return 0;
  }

  return 1;
}

static int32_t LIBRARY_ABI CloseHandle(void* handle)
{
  int descriptor;

  if (handle == GetCurrentProcess())
    return 1;

  if ((descriptor = GetDescriptor(handle)) < 0)
    return 0;

  // Linux frees the descriptor even when close() is interrupted
  if ((close(descriptor) < 0) &&
      (errno != EINTR))
  {
    SetSystemError();
    return 0;
  }

  return 1;
}

static int32_t LIBRARY_ABI DeleteFileW(const uint16_t* name)
{
  char path[PATH_MAX];

  if (ConvertFileName(name, path, 0) < 0)
    return 0;

  // A directory is EISDIR, ERROR_ACCESS_DENIED as in Windows
  if (unlink(path) < 0)
  {
    SetSystemError();
    return 0;
  }

  return 1;
}

static int32_t LIBRARY_ABI MoveFileExW(const uint16_t* from, const uint16_t* to, uint32_t flags)
{
  char source[PATH_MAX];
  char target[PATH_MAX];
  long result;
  int error;

  if ((to == NULL) ||
      ((flags & MOVEFILE_DELAY_UNTIL_REBOOT) != 0))
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return 0;
  }

  if ((ConvertFileName(from, source, 0) < 0) ||
      (ConvertFileName(to, target, 0) < 0))
    return 0;

  if ((flags & MOVEFILE_REPLACE_EXISTING) != 0)
  {
    result = rename(source, target);
  }
  else if (((result = syscall(SYS_renameat2, (long)AT_FDCWD, source, (long)AT_FDCWD, target, (long)RENAME_NOREPLACE)) < 0) &&
           ((errno == EINVAL) || (errno == ENOSYS)))
  {
    // A file system or a kernel without RENAME_NOREPLACE: a link fails on an existing target as atomically, then the
    // source goes (a directory has no links: EPERM, ERROR_ACCESS_DENIED)
    if (((result = link(source, target)) == 0) &&
        (unlink(source) < 0))
    {
      error  = errno;
      result = -1;
      unlink(target);
      errno  = error;
    }
  }

  // EXDEV is ERROR_NOT_SAME_DEVICE: MOVEFILE_COPY_ALLOWED does not copy a file to another file system here
  if (result < 0)
  {
    SetSystemError();
    return 0;
  }

  return 1;
}

// Searches of FindFirstFileExA(): a directory read for the names the last part of the pattern matches, as Windows
// matches them: in the ANSI page, one character a byte, * and ? with no case of Latin-1, and a pattern that ends with
// .* also without it (*.* is any name). WIN32_FIND_DATAA of x64 is 320 bytes: the attributes, three FILETIMEs
// (creation, access, write; Linux has no time of creation, the time of the last write stands for it), the size in two
// halves (high first), two reserved words, the name (260) and the short name (14), which stays empty.
// A handle is a search in the list of open ones: another value, a closed search included, is ERROR_INVALID_HANDLE. The
// lock of the list is held while a search reads its directory, so FindClose() does not free it under FindNextFileA()

#define FIND_DATA_SIZE               320
#define FIND_DATA_NAME               44
#define FIND_DATA_NAME_SIZE          260
#define FIND_EX_INFO_BASIC           1
#define FIND_EX_SEARCH_LIMIT_TO_DEVICES  2

struct FileSearch
{
  struct FileSearch* next;
  DIR* directory;
  char pattern[PATH_MAX];
  char stem[PATH_MAX];
};

static pthread_mutex_t SearchLock = PTHREAD_MUTEX_INITIALIZER;
static struct FileSearch* Searches = NULL;

static int MatchFileName(const char* pattern, const char* name)
{
  const char* star   = NULL;
  const char* resume = NULL;

  while (*name != '\0')
  {
    if ((*pattern == '?') ||
        ((*pattern != '*') && (*pattern != '\0') &&
         (MapCharacter((uint8_t)*pattern, LCMAP_LOWERCASE) == MapCharacter((uint8_t)*name, LCMAP_LOWERCASE))))
    {
      pattern ++;
      name ++;
    }
    else if (*pattern == '*')
    {
      star   = pattern ++;
      resume = name;
    }
    else if (star != NULL)
    {
      pattern = star + 1;
      name    = ++ resume;
    }
    else
    {
      return 0;
    }
  }

  while (*pattern == '*')
    pattern ++;

  return *pattern == '\0';
}

// A name from one code page to another (CP_ACP and CP_UTF8) through UTF-16, in a buffer of size bytes

static int ConvertCodePage(uint32_t from, uint32_t to, const char* name, char* buffer, int32_t size)
{
  uint16_t wide[PATH_MAX];
  int32_t length;

  if (((length = MultiByteToWideChar(from, 0, (const uint8_t*)name, -1, wide, PATH_MAX)) == 0) ||
      (WideCharToMultiByte(to, 0, wide, length, buffer, size, NULL, NULL) == 0))
  {
    SetLastError(ERROR_FILENAME_EXCED_RANGE);
    return -1;
  }

  return 0;
}

static int FindNextMatch(struct FileSearch* search, uint8_t* data)
{
  char name[FIND_DATA_NAME_SIZE];
  struct dirent* entry;
  struct stat status;
  uint32_t attributes;
  uint64_t value;

  while ((entry = readdir(search->directory)) != NULL)
  {
    if (ConvertCodePage(CP_UTF8, 0, entry->d_name, name, sizeof(name)) < 0)
      continue;

    if ((MatchFileName(search->pattern, name) == 0) &&
        ((search->stem[0] == '\0') || (MatchFileName(search->stem, name) == 0)))
      continue;

    if ((fstatat(dirfd(search->directory), entry->d_name, &status, 0) < 0) &&
        (fstatat(dirfd(search->directory), entry->d_name, &status, AT_SYMLINK_NOFOLLOW) < 0))
      continue;

    attributes = S_ISDIR(status.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_ARCHIVE;

    if ((status.st_mode & S_IWUSR) == 0)
      attributes |= FILE_ATTRIBUTE_READONLY;

    if ((entry->d_name[0] == '.') &&
        (strcmp(entry->d_name, ".") != 0) &&
        (strcmp(entry->d_name, "..") != 0))
      attributes |= FILE_ATTRIBUTE_HIDDEN;

    memset(data, 0, FIND_DATA_SIZE);
    memcpy(data + FIND_DATA_NAME, name, strlen(name) + 1);
    *(uint32_t*)data = attributes;
    value = ConvertFileTime(&status.st_mtim);
    memcpy(data + 4, &value, sizeof(value));
    value = ConvertFileTime(&status.st_atim);
    memcpy(data + 12, &value, sizeof(value));
    value = ConvertFileTime(&status.st_mtim);
    memcpy(data + 20, &value, sizeof(value));
    value = S_ISDIR(status.st_mode) ? 0 : (uint64_t)status.st_size;
    *(uint32_t*)(data + 28) = (uint32_t)(value >> 32);
    *(uint32_t*)(data + 32) = (uint32_t)value;
    return 1;
  }

  return 0;
}

static void* LIBRARY_ABI FindFirstFileExA(const char* name, uint32_t level, uint8_t* data, uint32_t operation, void* filter, uint32_t flags)
{
  struct FileSearch* search;
  const char* character;
  const char* pattern;
  char directory[PATH_MAX];
  char path[PATH_MAX];
  size_t length;

  if ((name == NULL) ||
      (data == NULL) ||
      (level > FIND_EX_INFO_BASIC) ||
      (operation >= FIND_EX_SEARCH_LIMIT_TO_DEVICES) ||
      (filter != NULL))
  {
    SetLastError(ERROR_INVALID_PARAMETER);
    return INVALID_HANDLE_VALUE;
  }

  // The pattern stays in the ANSI page, the directory goes to UTF-8 without its last separator (but for the root)
  for (character = name, pattern = name; *character != '\0'; character ++)
    if ((*character == '\\') || (*character == '/'))
      pattern = character + 1;

  length = (size_t)(pattern - name);
  length = (length > 1) ? (length - 1) : length;

  if ((length >= sizeof(directory)) ||
      (strlen(pattern) >= sizeof(search->pattern)))
  {
    SetLastError(ERROR_FILENAME_EXCED_RANGE);
    return INVALID_HANDLE_VALUE;
  }

  memcpy(directory, name, length);
  directory[length] = '\0';

  if ((ConvertCodePage(0, CP_UTF8, (length == 0) ? "." : directory, path, sizeof(path)) < 0) ||
      (AdjustFileName(path, 0) < 0))
    return INVALID_HANDLE_VALUE;

  if ((search = calloc(1, sizeof(struct FileSearch))) == NULL)
  {
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return INVALID_HANDLE_VALUE;
  }

  strcpy(search->pattern, pattern);
  length = strlen(pattern);

  if ((length >= 2) &&
      (strcmp(pattern + length - 2, ".*") == 0))
    memcpy(search->stem, pattern, length - 2);

  if ((search->directory = opendir(path)) == NULL)
  {
    SetLastError(((errno == ENOENT) || (errno == ENOTDIR)) ? ERROR_PATH_NOT_FOUND : ConvertSystemError(errno));
    free(search);
    return INVALID_HANDLE_VALUE;
  }

  if (FindNextMatch(search, data) == 0)
  {
    closedir(search->directory);
    free(search);
    SetLastError(ERROR_FILE_NOT_FOUND);
    return INVALID_HANDLE_VALUE;
  }

  pthread_mutex_lock(&SearchLock);
  search->next = Searches;
  Searches     = search;
  pthread_mutex_unlock(&SearchLock);
  return search;
}

// Under the lock: the link to a search in the list, to NULL when the handle is not there

static struct FileSearch** FindSearchLink(void* handle)
{
  struct FileSearch** link;

  for (link = &Searches; (*link != NULL) && (*link != handle); link = &(*link)->next);
  return link;
}

static int32_t LIBRARY_ABI FindNextFileA(void* handle, uint8_t* data)
{
  struct FileSearch* search;
  int found;

  pthread_mutex_lock(&SearchLock);
  search = *FindSearchLink(handle);
  found  = (search != NULL) ? FindNextMatch(search, data) : -1;
  pthread_mutex_unlock(&SearchLock);

  if (found <= 0)
  {
    SetLastError((found < 0) ? ERROR_INVALID_HANDLE : ERROR_NO_MORE_FILES);
    return 0;
  }

  return 1;
}

static int32_t LIBRARY_ABI FindClose(void* handle)
{
  struct FileSearch** link;
  struct FileSearch* search;

  pthread_mutex_lock(&SearchLock);
  link = FindSearchLink(handle);

  if ((search = *link) != NULL)
    *link = search->next;

  pthread_mutex_unlock(&SearchLock);

  if (search == NULL)
  {
    SetLastError(ERROR_INVALID_HANDLE);
    return 0;
  }

  closedir(search->directory);
  free(search);
  return 1;
}

// No console: GetConsoleMode() fails as for a handle that is no console, so the CRT writes and reads with WriteFile()
// and ReadFile() and never comes to WriteConsoleW() and ReadConsoleW(); GetConsoleCP() fails as in a process
// without a console

static int32_t LIBRARY_ABI GetConsoleMode(void* handle, uint32_t* mode)
{
  SetLastError(ERROR_INVALID_HANDLE);
  return 0;
}

static uint32_t LIBRARY_ABI GetConsoleCP()
{
  SetLastError(ERROR_INVALID_HANDLE);
  return 0;
}

static int32_t LIBRARY_ABI WriteConsoleW(void* handle, const uint16_t* data, uint32_t length, uint32_t* written, void* reserved)
{
  if (written != NULL)
    *written = 0;

  SetLastError(ERROR_INVALID_HANDLE);
  return 0;
}

static int32_t LIBRARY_ABI ReadConsoleW(void* handle, uint16_t* data, uint32_t length, uint32_t* count, void* control)
{
  if (count != NULL)
    *count = 0;

  SetLastError(ERROR_INVALID_HANDLE);
  return 0;
}

// Features of the processor: what x86-64 always has, and the rest as the processor reports it. __fastfail() is not
// here (PF_FASTFAIL_AVAILABLE is 0): it is int 0x29, a SIGSEGV on Linux; without it the CRT ends a failure through
// TerminateProcess(), which reports and aborts

#define PF_COMPARE_EXCHANGE_DOUBLE        2
#define PF_MMX_INSTRUCTIONS_AVAILABLE     3
#define PF_XMMI_INSTRUCTIONS_AVAILABLE    6
#define PF_RDTSC_INSTRUCTION_AVAILABLE    8
#define PF_PAE_ENABLED                    9
#define PF_XMMI64_INSTRUCTIONS_AVAILABLE  10
#define PF_NX_ENABLED                     12
#define PF_SSE3_INSTRUCTIONS_AVAILABLE    13
#define PF_COMPARE_EXCHANGE128            14
#define PF_FASTFAIL_AVAILABLE             23
#define PF_RDRAND_INSTRUCTION_AVAILABLE   28
#define PF_RDTSCP_INSTRUCTION_AVAILABLE   32
#define PF_SSSE3_INSTRUCTIONS_AVAILABLE   36
#define PF_SSE4_1_INSTRUCTIONS_AVAILABLE  37
#define PF_SSE4_2_INSTRUCTIONS_AVAILABLE  38
#define PF_AVX_INSTRUCTIONS_AVAILABLE     39
#define PF_AVX2_INSTRUCTIONS_AVAILABLE    40
#define PF_AVX512F_INSTRUCTIONS_AVAILABLE 41
#define CPUID_RDTSCP                      (1 << 27)  // EDX of 0x80000001, not in cpuid.h of GCC

static int32_t LIBRARY_ABI IsProcessorFeaturePresent(uint32_t feature)
{
  uint32_t eax, ebx, ecx, edx;

  switch (feature)
  {
    case PF_COMPARE_EXCHANGE_DOUBLE:
    case PF_MMX_INSTRUCTIONS_AVAILABLE:
    case PF_XMMI_INSTRUCTIONS_AVAILABLE:
    case PF_RDTSC_INSTRUCTION_AVAILABLE:
    case PF_PAE_ENABLED:
    case PF_XMMI64_INSTRUCTIONS_AVAILABLE:
    case PF_NX_ENABLED:                     return 1;
    case PF_SSE3_INSTRUCTIONS_AVAILABLE:    return __builtin_cpu_supports("sse3") != 0;
    case PF_SSSE3_INSTRUCTIONS_AVAILABLE:   return __builtin_cpu_supports("ssse3") != 0;
    case PF_SSE4_1_INSTRUCTIONS_AVAILABLE:  return __builtin_cpu_supports("sse4.1") != 0;
    case PF_SSE4_2_INSTRUCTIONS_AVAILABLE:  return __builtin_cpu_supports("sse4.2") != 0;
    case PF_AVX_INSTRUCTIONS_AVAILABLE:     return __builtin_cpu_supports("avx") != 0;
    case PF_AVX2_INSTRUCTIONS_AVAILABLE:    return __builtin_cpu_supports("avx2") != 0;
    case PF_AVX512F_INSTRUCTIONS_AVAILABLE: return __builtin_cpu_supports("avx512f") != 0;
    case PF_COMPARE_EXCHANGE128:            return (__get_cpuid(1, &eax, &ebx, &ecx, &edx) != 0) && ((ecx & bit_CMPXCHG16B) != 0);
    case PF_RDRAND_INSTRUCTION_AVAILABLE:   return (__get_cpuid(1, &eax, &ebx, &ecx, &edx) != 0) && ((ecx & bit_RDRND) != 0);
    case PF_RDTSCP_INSTRUCTION_AVAILABLE:   return (__get_cpuid(0x80000001, &eax, &ebx, &ecx, &edx) != 0) && ((edx & CPUID_RDTSCP) != 0);
  }

  return 0;
}

// Nothing outside refers to the table: the provider registers it when the object is loaded

static const struct LibraryImport Kernel32Imports[] =
{
  LIBRARY_IMPORT(GetLastError),
  LIBRARY_IMPORT(SetLastError),
  LIBRARY_IMPORT(GetCurrentThreadId),
  LIBRARY_IMPORT(GetCurrentProcessId),
  LIBRARY_IMPORT(GetTickCount),
  LIBRARY_IMPORT(QueryPerformanceCounter),
  LIBRARY_IMPORT(QueryPerformanceFrequency),
  LIBRARY_IMPORT(Sleep),
  LIBRARY_IMPORT(InitializeCriticalSection),
  LIBRARY_IMPORT(InitializeCriticalSectionAndSpinCount),
  LIBRARY_IMPORT(EnterCriticalSection),
  LIBRARY_IMPORT(LeaveCriticalSection),
  LIBRARY_IMPORT(DeleteCriticalSection),
  LIBRARY_IMPORT(GetProcessHeap),
  LIBRARY_IMPORT(HeapAlloc),
  LIBRARY_IMPORT(HeapFree),
  LIBRARY_IMPORT(HeapReAlloc),
  LIBRARY_IMPORT(HeapSize),
  LIBRARY_IMPORT(HeapCreate),
  LIBRARY_IMPORT(HeapDestroy),
  LIBRARY_IMPORT(HeapSetInformation),
  LIBRARY_IMPORT(TlsAlloc),
  LIBRARY_IMPORT(TlsGetValue),
  LIBRARY_IMPORT(TlsSetValue),
  LIBRARY_IMPORT(TlsFree),
  LIBRARY_IMPORT(FlsAlloc),
  LIBRARY_IMPORT(FlsGetValue),
  LIBRARY_IMPORT(FlsSetValue),
  LIBRARY_IMPORT(FlsFree),
  LIBRARY_IMPORT(GetModuleHandleA),
  LIBRARY_IMPORT(GetModuleHandleW),
  LIBRARY_IMPORT(GetModuleHandleExW),
  LIBRARY_IMPORT(LoadLibraryExW),
  { "FreeLibrary",    (void*)FreeKernel32Library },
  { "GetProcAddress", (void*)WinGetProcAddress   },
  LIBRARY_IMPORT(GetModuleFileNameA),
  LIBRARY_IMPORT(DisableThreadLibraryCalls),
  LIBRARY_IMPORT(IsDebuggerPresent),
  LIBRARY_IMPORT(GetCurrentProcess),
  LIBRARY_IMPORT(GetCommandLineA),
  LIBRARY_IMPORT(GetCommandLineW),
  LIBRARY_IMPORT(GetStartupInfoA),
  LIBRARY_IMPORT(GetStartupInfoW),
  LIBRARY_IMPORT(GetEnvironmentStrings),
  LIBRARY_IMPORT(GetEnvironmentStringsW),
  LIBRARY_IMPORT(FreeEnvironmentStringsA),
  LIBRARY_IMPORT(FreeEnvironmentStringsW),
  LIBRARY_IMPORT(EncodePointer),
  LIBRARY_IMPORT(DecodePointer),
  LIBRARY_IMPORT(SetUnhandledExceptionFilter),
  LIBRARY_IMPORT(UnhandledExceptionFilter),
  LIBRARY_IMPORT(ExitProcess),
  LIBRARY_IMPORT(TerminateProcess),
  LIBRARY_IMPORT(GetSystemTimeAsFileTime),
  LIBRARY_IMPORT(InitializeSListHead),
  LIBRARY_IMPORT(InterlockedFlushSList),
  LIBRARY_IMPORT(GetStdHandle),
  LIBRARY_IMPORT(SetStdHandle),
  LIBRARY_IMPORT(GetFileType),
  LIBRARY_IMPORT(SetHandleCount),
  LIBRARY_IMPORT(CreateFileA),
  LIBRARY_IMPORT(CreateFileW),
  LIBRARY_IMPORT(ReadFile),
  LIBRARY_IMPORT(WriteFile),
  LIBRARY_IMPORT(SetFilePointer),
  LIBRARY_IMPORT(SetFilePointerEx),
  LIBRARY_IMPORT(SetEndOfFile),
  LIBRARY_IMPORT(FlushFileBuffers),
  LIBRARY_IMPORT(CloseHandle),
  LIBRARY_IMPORT(DeleteFileW),
  LIBRARY_IMPORT(MoveFileExW),
  LIBRARY_IMPORT(FindFirstFileExA),
  LIBRARY_IMPORT(FindNextFileA),
  LIBRARY_IMPORT(FindClose),
  LIBRARY_IMPORT(GetConsoleMode),
  LIBRARY_IMPORT(GetConsoleCP),
  LIBRARY_IMPORT(WriteConsoleW),
  LIBRARY_IMPORT(ReadConsoleW),
  LIBRARY_IMPORT(IsProcessorFeaturePresent),
  LIBRARY_IMPORT(GetACP),
  LIBRARY_IMPORT(GetOEMCP),
  LIBRARY_IMPORT(GetThreadLocale),
  LIBRARY_IMPORT(IsValidCodePage),
  LIBRARY_IMPORT(GetCPInfo),
  LIBRARY_IMPORT(WideCharToMultiByte),
  LIBRARY_IMPORT(MultiByteToWideChar),
  LIBRARY_IMPORT(GetStringTypeW),
  LIBRARY_IMPORT(GetStringTypeA),
  LIBRARY_IMPORT(LCMapStringW),
  LIBRARY_IMPORT(LCMapStringA),
  LIBRARY_IMPORT(GetLocaleInfoA),
  { NULL, NULL }
};

LIBRARY_PROVIDER(Kernel32Provider, "KERNEL32.dll", Kernel32Imports)

// The heap of the process in the PEB, as GetProcessHeap() returns it, FLS callbacks at the exit of threads and the
// command line of GetCommandLineW()

static void __attribute__((constructor)) InitializeKernel32()
{
  uint16_t* line;
  int32_t count;

  *(void**)(GetLibraryPEB() + LIBRARY_PEB_PROCESS_HEAP) = PROCESS_HEAP;
  RegisterLibraryThreadExit(ReleaseThisThread);

  count = MultiByteToWideChar(0, 0, (const uint8_t*)program_invocation_name, -1, NULL, 0);

  if ((line = malloc(count * sizeof(uint16_t))) != NULL)
  {
    MultiByteToWideChar(0, 0, (const uint8_t*)program_invocation_name, -1, line, count);
    WideCommandLine = line;
  }
}
