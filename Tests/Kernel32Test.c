#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#include "LoadLibrary.h"

// Calls functions of the KERNEL32.dll provider through ms_abi pointers, as Windows code would

// Through the registry: Kernel32.c registered itself as the provider of KERNEL32.dll in its constructor

static void* Find(const char* name)
{
  const struct LibraryImport* entry = FindLibraryImport("kernel32.DLL", name);

  if ((entry == NULL) ||
      (entry->function == NULL))
  {
    fprintf(stderr, "missing %s\n", name);
    exit(EXIT_FAILURE);
  }

  return entry->function;
}

// Names of modules for the wide functions, ASCII

static void WidenName(const char* name, uint16_t* buffer)
{
  size_t index;

  for (index = 0; name[index] != 0; index ++)
    buffer[index] = (uint8_t)name[index];
  buffer[index] = 0;
}

#define CHECK(condition)  do { if (!(condition)) { fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #condition); failures ++; } } while (0)

static int failures = 0;
static uint8_t section[40] __attribute__((aligned(8)));
static int counter = 0;

static void* Worker(void* argument)
{
  void (LIBRARY_ABI *enter)(void*) = Find("EnterCriticalSection");
  void (LIBRARY_ABI *leave)(void*) = Find("LeaveCriticalSection");

  for (int index = 0; index < 100000; index ++)
  {
    enter(section);
    enter(section);  // recursive
    counter ++;
    leave(section);
    leave(section);
  }

  return NULL;
}

// FLS callbacks: at the exit of a prepared thread for values still set, and in FlsFree()

static uint32_t FlsIndex;
static void* FlsCalled[8];
static int FlsCount = 0;
static int32_t (LIBRARY_ABI *FlsSet)(uint32_t, void*);

static void LIBRARY_ABI FlsCallbackFunction(void* value)
{
  if (FlsCount < 8)
    FlsCalled[FlsCount ++] = value;
}

static void* FlsThread(void* argument)
{
  PrepareLibraryThread();
  FlsSet(FlsIndex, argument);
  return NULL;
}

// A thread that holds values while another one frees the indexes and takes them again

static uint32_t TlsIndex;
static void* Seen[2];
static pthread_barrier_t Barrier;
static int32_t (LIBRARY_ABI *TlsSet)(uint32_t, void*);
static void* (LIBRARY_ABI *TlsGet)(uint32_t);
static void* (LIBRARY_ABI *FlsGet)(uint32_t);

static void* HoldingThread(void* argument)
{
  PrepareLibraryThread();
  TlsSet(TlsIndex, (void*)0x4321);
  FlsSet(FlsIndex, (void*)0x9abc);
  pthread_barrier_wait(&Barrier);                              // values set
  pthread_barrier_wait(&Barrier);                              // freed and taken again by the main thread
  Seen[0] = TlsGet(TlsIndex);
  Seen[1] = FlsGet(FlsIndex);
  pthread_barrier_wait(&Barrier);                              // read
  return NULL;
}

int main()
{
  uint32_t (LIBRARY_ABI *getError)() = Find("GetLastError");
  void (LIBRARY_ABI *setError)(uint32_t) = Find("SetLastError");
  uint32_t (LIBRARY_ABI *thread)() = Find("GetCurrentThreadId");
  uint32_t (LIBRARY_ABI *process)() = Find("GetCurrentProcessId");
  uint32_t (LIBRARY_ABI *ticks)() = Find("GetTickCount");
  int32_t (LIBRARY_ABI *counterValue)(int64_t*) = Find("QueryPerformanceCounter");
  int32_t (LIBRARY_ABI *frequency)(int64_t*) = Find("QueryPerformanceFrequency");
  void (LIBRARY_ABI *sleep)(uint32_t) = Find("Sleep");
  int32_t (LIBRARY_ABI *initialize)(void*, uint32_t) = Find("InitializeCriticalSectionAndSpinCount");
  void (LIBRARY_ABI *destroy)(void*) = Find("DeleteCriticalSection");
  void* (LIBRARY_ABI *heap)() = Find("GetProcessHeap");
  void* (LIBRARY_ABI *allocate)(void*, uint32_t, size_t) = Find("HeapAlloc");
  void* (LIBRARY_ABI *reallocate)(void*, uint32_t, void*, size_t) = Find("HeapReAlloc");
  size_t (LIBRARY_ABI *measure)(void*, uint32_t, const void*) = Find("HeapSize");
  int32_t (LIBRARY_ABI *release)(void*, uint32_t, void*) = Find("HeapFree");

  setError(1234);
  CHECK(getError() == 1234);
  CHECK(thread() != 0);
  CHECK(process() != 0);

  int64_t value1, value2, rate;
  uint32_t tick1 = ticks();
  CHECK(counterValue(&value1) == 1);
  sleep(0);  // yields, returns at once
  sleep(50);
  CHECK(counterValue(&value2) == 1);
  CHECK(frequency(&rate) == 1);
  CHECK((value2 - value1) * 1000 / rate >= 50);
  CHECK(ticks() - tick1 >= 49);

  CHECK(initialize(section, 4000) == 1);
  pthread_t threads[4];
  for (int index = 0; index < 4; index ++)
    pthread_create(threads + index, NULL, Worker, NULL);
  for (int index = 0; index < 4; index ++)
    pthread_join(threads[index], NULL);
  CHECK(counter == 400000);
  destroy(section);

  void* handle = heap();
  CHECK(handle != NULL);
  uint8_t* block = allocate(handle, 0x08, 100);
  int zero = 1;
  for (int index = 0; index < 100; index ++)
    zero &= block[index] == 0;
  CHECK(zero);
  memset(block, 0xaa, 100);
  block = reallocate(handle, 0x08, block, 100000);
  CHECK(block != NULL);
  CHECK(block[99] == 0xaa);
  CHECK(block[99999] == 0);
  CHECK(reallocate(handle, 0x10, block, 1 << 30) == NULL);
  CHECK(measure(handle, 0, block) == 100000);
  CHECK(((uintptr_t)block & 15) == 0);
  CHECK(release(handle, 0, block) == 1);

  // HEAP_ZERO_MEMORY zeroes exactly from the old requested size, HeapSize returns the requested size

  block = allocate(handle, 0, 10);
  memset(block, 0xaa, 10);
  CHECK(measure(handle, 0, block) == 10);
  memset(block + 10, 0x55, 6);                                 // the slack of malloc beyond the requested size
  block = reallocate(handle, 0x08, block, 16);
  zero = 1;
  for (int index = 10; index < 16; index ++)
    zero &= block[index] == 0;
  CHECK(zero && (block[9] == 0xaa) && (measure(handle, 0, block) == 16));
  CHECK(reallocate(handle, 0, NULL, 10) == NULL);
  CHECK(measure(handle, 0, NULL) == (size_t)-1);
  CHECK(release(handle, 0, NULL) == 1);
  CHECK(release(handle, 0, block) == 1);

  uint32_t (LIBRARY_ABI *flsAllocate)(void*) = Find("FlsAlloc");
  int32_t (LIBRARY_ABI *flsFree)(uint32_t) = Find("FlsFree");
  FlsSet   = Find("FlsSetValue");
  FlsIndex = flsAllocate((void*)FlsCallbackFunction);
  CHECK(FlsIndex != 0xffffffff);

  pthread_t worker;
  pthread_create(&worker, NULL, FlsThread, (void*)0x1234);
  pthread_join(worker, NULL);
  CHECK((FlsCount == 1) && (FlsCalled[0] == (void*)0x1234));          // at the exit of the thread
  pthread_create(&worker, NULL, FlsThread, NULL);
  pthread_join(worker, NULL);
  CHECK(FlsCount == 1);                                                // not for NULL values

  CHECK(FlsSet(FlsIndex, (void*)0x5678) == 1);
  CHECK(flsFree(FlsIndex) == 1);
  CHECK((FlsCount == 2) && (FlsCalled[1] == (void*)0x5678));          // FlsFree of the calling thread

  // Freed while another thread holds values: as in Windows the index is cleared in every thread and the value of
  // every thread goes to the callback, so whoever takes the index next finds it empty there
  uint32_t (LIBRARY_ABI *tlsAllocate)() = Find("TlsAlloc");
  int32_t (LIBRARY_ABI *tlsFree)(uint32_t) = Find("TlsFree");
  TlsSet   = Find("TlsSetValue");
  TlsGet   = Find("TlsGetValue");
  FlsGet   = Find("FlsGetValue");
  TlsIndex = tlsAllocate();
  FlsIndex = flsAllocate((void*)FlsCallbackFunction);
  CHECK((TlsIndex != 0xffffffff) && (FlsIndex != 0xffffffff));

  pthread_barrier_init(&Barrier, NULL, 2);
  pthread_create(&worker, NULL, HoldingThread, NULL);
  pthread_barrier_wait(&Barrier);
  CHECK(tlsFree(TlsIndex) == 1);
  CHECK(flsFree(FlsIndex) == 1);
  CHECK((FlsCount == 3) && (FlsCalled[2] == (void*)0x9abc));          // the value of the other thread, in FlsFree
  CHECK(tlsAllocate() == TlsIndex);
  CHECK(flsAllocate((void*)FlsCallbackFunction) == FlsIndex);
  pthread_barrier_wait(&Barrier);
  pthread_barrier_wait(&Barrier);
  CHECK((Seen[0] == NULL) && (Seen[1] == NULL));                       // taken again, empty in the other thread
  pthread_join(worker, NULL);
  CHECK(FlsCount == 3);                                                // and nothing more at its exit
  pthread_barrier_destroy(&Barrier);

  // What the startup of a static MSVC CRT asks for: LoadLibraryExW() finds KERNEL32 alone, GetProcAddress() on its
  // handle gives the functions of the provider, other modules are not found and the CRT takes what it imports
  const void* (LIBRARY_ABI *loader)(const uint16_t*, void*, uint32_t) = Find("LoadLibraryExW");
  int32_t (LIBRARY_ABI *unloader)(const void*) = Find("FreeLibrary");
  const void* (LIBRARY_ABI *finder)(const char*) = Find("GetModuleHandleA");
  void* (LIBRARY_ABI *resolver)(const void*, const char*) = Find("GetProcAddress");
  uint16_t name[64];

  WidenName("kernel32", name);
  const void* module = loader(name, NULL, 0x800);                     // LOAD_LIBRARY_SEARCH_SYSTEM32
  CHECK((module != NULL) && (module == finder("KERNEL32.dll")));
  CHECK(resolver(module, "FlsAlloc") == (void*)flsAllocate);
  WidenName("api-ms-win-core-synch-l1-2-0", name);
  setError(0);
  CHECK((loader(name, NULL, 0x800) == NULL) && (getError() == 126));  // ERROR_MOD_NOT_FOUND
  CHECK(unloader(module) == 1);
  CHECK((unloader(&module) == 0) && (getError() == 6));               // ERROR_INVALID_HANDLE

  // The command line in UTF-16 from the ANSI page, STARTUPINFOW without redirected handles
  const char* (LIBRARY_ABI *narrowReader)() = Find("GetCommandLineA");
  const uint16_t* (LIBRARY_ABI *wideReader)() = Find("GetCommandLineW");
  void (LIBRARY_ABI *startupReader)(uint8_t*) = Find("GetStartupInfoW");
  const uint8_t* narrow = (const uint8_t*)narrowReader();
  const uint16_t* wide = wideReader();
  uint8_t startup[104];
  int same = 1;

  for (int index = 0; same && ((narrow[index] != 0) || (wide[index] != 0)); index ++)
    same = (wide[index] == narrow[index]);
  CHECK(same && (wide[0] != 0));
  memset(startup, 0xff, sizeof(startup));
  startupReader(startup);
  CHECK(*(uint32_t*)startup == 104);
  zero = 1;
  for (int index = 4; index < 104; index ++)
    zero &= (startup[index] == 0);
  CHECK(zero);

  // SLIST_HEADER: the depth in the low 16 bits of the first quadword, the sequence above, the first entry in the second
  void (LIBRARY_ABI *listInitializer)(uint64_t*) = Find("InitializeSListHead");
  void* (LIBRARY_ABI *listFlusher)(uint64_t*) = Find("InterlockedFlushSList");
  uint64_t header[2] __attribute__((aligned(16))) = { 0x1234567890abcdefULL, 0xfedcba0987654321ULL };
  uint64_t entry[2] __attribute__((aligned(16))) = { 0, 0 };

  listInitializer(header);
  CHECK((header[0] == 0) && (header[1] == 0));
  CHECK(listFlusher(header) == NULL);
  header[0] = (7ULL << 16) | 1;
  header[1] = (uintptr_t)entry;
  CHECK(listFlusher(header) == entry);
  CHECK((header[0] == (7ULL << 16)) && (header[1] == 0));

  printf("Kernel32: %s\n", failures ? "FAILED" : "ok");
  return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
