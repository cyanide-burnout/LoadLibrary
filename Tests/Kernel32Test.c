#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>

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

// Searches: the number of names a pattern matches, the data of the one named wanted

static void* (LIBRARY_ABI *SearchOpener)(const char*, uint32_t, uint8_t*, uint32_t, void*, uint32_t);
static int32_t (LIBRARY_ABI *SearchAdvancer)(void*, uint8_t*);
static int32_t (LIBRARY_ABI *SearchCloser)(void*);

static int CountFileMatches(const char* directory, const char* pattern, const char* wanted, uint8_t* found)
{
  uint8_t data[320];
  char path[256];
  void* search;
  int count;

  snprintf(path, sizeof(path), "%s\\%s", directory, pattern);
  memset(found, 0, 320);

  if ((search = SearchOpener(path, 0, data, 0, NULL, 0)) == (void*)(intptr_t)-1)
    return -1;

  count = 0;

  do
  {
    if (strcmp((char*)data + 44, wanted) == 0)
      memcpy(found, data, 320);
    count ++;
  }
  while (SearchAdvancer(search, data) == 1);

  SearchCloser(search);
  return count;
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

  // GetModuleHandleExW() by name and by an address, which is in no image here
  int32_t (LIBRARY_ABI *moduleFinder)(uint32_t, const void*, const void**) = Find("GetModuleHandleExW");
  const void* found;

  WidenName("kernel32", name);
  CHECK((moduleFinder(0, name, &found) == 1) && (found == module));
  CHECK((moduleFinder(4, &found, &found) == 0) && (found == NULL) && (getError() == 126));
  CHECK((moduleFinder(3, name, &found) == 0) && (getError() == 87));  // PIN with UNCHANGED_REFCOUNT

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

  // Files: descriptors behind handles, names of UTF-16 with \ as /, the errors of Windows
  void* (LIBRARY_ABI *fileCreator)(const uint16_t*, uint32_t, uint32_t, void*, uint32_t, uint32_t, void*) = Find("CreateFileW");
  int32_t (LIBRARY_ABI *fileReader)(void*, void*, uint32_t, uint32_t*, void*) = Find("ReadFile");
  int32_t (LIBRARY_ABI *fileWriter)(void*, const void*, uint32_t, uint32_t*, void*) = Find("WriteFile");
  int32_t (LIBRARY_ABI *pointerSetter)(void*, int64_t, int64_t*, uint32_t) = Find("SetFilePointerEx");
  int32_t (LIBRARY_ABI *endSetter)(void*) = Find("SetEndOfFile");
  int32_t (LIBRARY_ABI *bufferFlusher)(void*) = Find("FlushFileBuffers");
  int32_t (LIBRARY_ABI *handleCloser)(void*) = Find("CloseHandle");
  int32_t (LIBRARY_ABI *fileDeleter)(const uint16_t*) = Find("DeleteFileW");
  int32_t (LIBRARY_ABI *fileMover)(const uint16_t*, const uint16_t*, uint32_t) = Find("MoveFileExW");
  uint32_t (LIBRARY_ABI *typeReader)(void*) = Find("GetFileType");
  void* invalid = (void*)(intptr_t)-1;
  char directory[] = "/tmp/kernel32-XXXXXX";
  char path[256];
  uint16_t fileName[256];
  uint16_t otherName[256];
  uint8_t data[320];
  struct stat status;
  uint32_t count;
  int64_t position;
  size_t length;
  void* file;

  CHECK(mkdtemp(directory) != NULL);
  snprintf(path, sizeof(path), "%s\\File.txt", directory);
  WidenName(path, fileName);
  setError(1234);
  file = fileCreator(fileName, 0x40000000, 0, NULL, 1, 0x80, NULL);                // GENERIC_WRITE, CREATE_NEW
  CHECK((file != invalid) && (getError() == 0));
  CHECK((fileWriter(file, "hello, world", 12, &count, NULL) == 1) && (count == 12));
  CHECK(typeReader(file) == 1);                                                 // FILE_TYPE_DISK
  CHECK((fileCreator(fileName, 0x40000000, 0, NULL, 1, 0, NULL) == invalid) && (getError() == 80));  // ERROR_FILE_EXISTS
  CHECK(handleCloser(file) == 1);
  CHECK((handleCloser(file) == 0) && (getError() == 6));
  CHECK((fileWriter(file, "", 0, &count, NULL) == 0) && (getError() == 6));    // a closed descriptor, 0 bytes
  CHECK((fileCreator(fileName, 0x40000000, 0, NULL, 2, 0x04000000, NULL) == invalid) && (getError() == 87));  // DELETE_ON_CLOSE
  file = fileCreator(fileName, 0xc0000000, 3, NULL, 4, 0, NULL);                    // read and write, OPEN_ALWAYS
  CHECK((file != invalid) && (getError() == 183));                              // ERROR_ALREADY_EXISTS
  CHECK((pointerSetter(file, 0, &position, 2) == 1) && (position == 12));       // FILE_END
  CHECK((pointerSetter(file, -20, &position, 1) == 0) && (getError() == 131));  // ERROR_NEGATIVE_SEEK
  CHECK((pointerSetter(file, 5, NULL, 0) == 1) && (endSetter(file) == 1));
  CHECK((pointerSetter(file, 0, &position, 2) == 1) && (position == 5));
  CHECK(pointerSetter(file, 0, NULL, 0) == 1);
  CHECK((fileReader(file, data, sizeof(data), &count, NULL) == 1) && (count == 5) && (memcmp(data, "hello", 5) == 0));
  CHECK((fileReader(file, data, sizeof(data), &count, NULL) == 1) && (count == 0));
  CHECK((fileReader(file, data, sizeof(data), &count, data) == 0) && (getError() == 87));  // no OVERLAPPED
  CHECK((bufferFlusher(file) == 1) && (handleCloser(file) == 1));
  file = fileCreator(fileName, 0, 3, NULL, 3, 0, NULL);                         // no access to the data: O_PATH
  CHECK((file != invalid) && (typeReader(file) == 1));
  CHECK((fileReader(file, data, sizeof(data), &count, NULL) == 0) && (getError() == 5));  // ERROR_ACCESS_DENIED
  CHECK(handleCloser(file) == 1);
  file = fileCreator(fileName, 0x40000000, 0, NULL, 3, 0, NULL);
  CHECK((fileReader(file, data, sizeof(data), &count, NULL) == 0) && (getError() == 5));  // written alone
  CHECK(handleCloser(file) == 1);
  file = fileCreator(fileName, 4, 0, NULL, 3, 0, NULL);                             // FILE_APPEND_DATA, OPEN_EXISTING
  CHECK((file != invalid) && (pointerSetter(file, 0, NULL, 0) == 1) && (fileWriter(file, "!", 1, &count, NULL) == 1));
  CHECK(handleCloser(file) == 1);
  snprintf(path, sizeof(path), "%s/File.txt", directory);
  CHECK((stat(path, &status) == 0) && (status.st_size == 6));                  // at the end
  file = fileCreator(fileName, 0x40000000, 0, NULL, 2, 0, NULL);                    // CREATE_ALWAYS
  CHECK((file != invalid) && (getError() == 183) && (pointerSetter(file, 0, &position, 2) == 1) && (position == 0));
  CHECK(handleCloser(file) == 1);

  // CreateFileA() takes a name in the ANSI page; SetFilePointer() moves by a signed distance of 32 bits or by two halves
  void* (LIBRARY_ABI *ansiCreator)(const char*, uint32_t, uint32_t, void*, uint32_t, uint32_t, void*) = Find("CreateFileA");
  uint32_t (LIBRARY_ABI *pointerMover)(void*, int32_t, int32_t*, uint32_t) = Find("SetFilePointer");
  int32_t high;

  snprintf(path, sizeof(path), "%s\\\xfc.bin", directory);
  file = ansiCreator(path, 0xc0000000, 0, NULL, 1, 0, NULL);                       // CREATE_NEW
  CHECK((file != invalid) && (fileWriter(file, "abcdef", 6, &count, NULL) == 1));
  CHECK(pointerMover(file, -2, NULL, 1) == 4);                                  // FILE_CURRENT
  CHECK((pointerMover(file, -5, NULL, 1) == 0xffffffff) && (getError() == 131));  // ERROR_NEGATIVE_SEEK
  high = 1;
  CHECK((pointerMover(file, 16, &high, 0) == 16) && (high == 1));               // FILE_BEGIN, past 4 GB
  CHECK(pointerMover(file, 0, NULL, 1) == 16);                                  // the low half without high
  high = 0;
  setError(5);
  CHECK((pointerMover(file, -1, &high, 0) == 0xffffffff) && (high == 0) && (getError() == 0));  // a success
  CHECK(pointerMover(file, 1, NULL, 0) == 1);
  CHECK((fileReader(file, data, 2, &count, NULL) == 1) && (count == 2) && (memcmp(data, "bc", 2) == 0));
  CHECK(handleCloser(file) == 1);
  CHECK((pointerMover(file, 0, NULL, 1) == 0xffffffff) && (getError() == 6));
  CHECK((ansiCreator(path, 0x40000000, 0, NULL, 1, 0, NULL) == invalid) && (getError() == 80));
  CHECK((ansiCreator(NULL, 0x80000000, 1, NULL, 3, 0, NULL) == invalid) && (getError() == 3));
  snprintf(path, sizeof(path), "%s/\xc3\xbc.bin", directory);
  CHECK((stat(path, &status) == 0) && (status.st_size == 6) && (unlink(path) == 0));

  // MoveFileExW() replaces with MOVEFILE_REPLACE_EXISTING alone
  snprintf(path, sizeof(path), "%s\\Other.txt", directory);
  WidenName(path, otherName);
  CHECK(fileMover(fileName, otherName, 2) == 1);                                        // MOVEFILE_COPY_ALLOWED
  CHECK((fileCreator(fileName, 0x80000000, 1, NULL, 3, 0, NULL) == invalid) && (getError() == 2));  // ERROR_FILE_NOT_FOUND
  file = fileCreator(fileName, 0x40000000, 0, NULL, 1, 0, NULL);
  CHECK((file != invalid) && (handleCloser(file) == 1));
  CHECK((fileMover(fileName, otherName, 0) == 0) && (getError() == 183));
  CHECK(fileMover(fileName, otherName, 1) == 1);
  CHECK(fileDeleter(otherName) == 1);
  CHECK((fileDeleter(otherName) == 0) && (getError() == 2));
  CHECK((fileMover(otherName, fileName, 4) == 0) && (getError() == 87));              // MOVEFILE_DELAY_UNTIL_REBOOT

  // A directory takes FILE_FLAG_BACKUP_SEMANTICS and is not deleted as a file; NUL, no console
  WidenName(directory, fileName);
  CHECK((fileCreator(fileName, 0x80000000, 1, NULL, 3, 0, NULL) == invalid) && (getError() == 5));  // ERROR_ACCESS_DENIED
  file = fileCreator(fileName, 0x80000000, 1, NULL, 3, 0x02000000, NULL);
  CHECK((file != invalid) && (handleCloser(file) == 1));
  CHECK((fileDeleter(fileName) == 0) && (getError() == 5));
  WidenName("nul", fileName);
  file = fileCreator(fileName, 0x40000000, 0, NULL, 3, 0, NULL);
  CHECK((file != invalid) && (typeReader(file) == 2) && (fileWriter(file, "x", 1, &count, NULL) == 1));
  CHECK(handleCloser(file) == 1);
  CHECK((fileDeleter(fileName) == 0) && (getError() == 5));                    // NUL is for opening alone
  CHECK((fileMover(otherName, fileName, 1) == 0) && (getError() == 5));
  WidenName("CONOUT$", fileName);
  CHECK((fileCreator(fileName, 0x40000000, 0, NULL, 3, 0, NULL) == invalid) && (getError() == 2));

  // A name outside ASCII is UTF-8 on the disk and in the ANSI page in a search
  snprintf(path, sizeof(path), "%s/", directory);
  WidenName(path, fileName);
  length = strlen(path);
  memcpy(fileName + length, (const uint16_t[]) { 0xfc, '.', 't', 'x', 't', 0 }, 6 * sizeof(uint16_t));
  file = fileCreator(fileName, 0x40000000, 0, NULL, 1, 0, NULL);
  CHECK((file != invalid) && (handleCloser(file) == 1));
  snprintf(path, sizeof(path), "%s/\xc3\xbc.txt", directory);
  CHECK(stat(path, &status) == 0);
  snprintf(path, sizeof(path), "%s/Data.bin", directory);
  WidenName(path, fileName);
  file = fileCreator(fileName, 0x40000000, 0, NULL, 1, 0, NULL);
  CHECK((file != invalid) && (fileWriter(file, "abc", 3, &count, NULL) == 1) && (handleCloser(file) == 1));
  snprintf(path, sizeof(path), "%s/Sub", directory);
  CHECK(mkdir(path, 0755) == 0);

  // Searches: * and ? without case, a trailing .* matches no extension too, . and .. are there
  SearchOpener   = Find("FindFirstFileExA");
  SearchAdvancer = Find("FindNextFileA");
  SearchCloser   = Find("FindClose");
  CHECK((CountFileMatches(directory, "*.TXT", "\xfc.txt", data) == 1) && (*(uint32_t*)data == 0x20));  // ARCHIVE
  CHECK((CountFileMatches(directory, "*", "Data.bin", data) == 5) && (*(uint32_t*)(data + 32) == 3));
  CHECK((CountFileMatches(directory, "*.*", "Sub", data) == 5) && (*(uint32_t*)data == 0x10));        // DIRECTORY
  CHECK(CountFileMatches(directory, "Sub.*", "Sub", data) == 1);
  CHECK(CountFileMatches(directory, "?ATA.bin", "Data.bin", data) == 1);
  CHECK(CountFileMatches(directory, "?.txt", "\xfc.txt", data) == 1);                                // a character, not a byte
  CHECK(CountFileMatches(directory, "\xdc.TXT", "\xfc.txt", data) == 1);                            // the case of Latin-1
  CHECK((CountFileMatches(directory, "*.none", "", data) == -1) && (getError() == 2));                 // ERROR_FILE_NOT_FOUND
  CHECK((CountFileMatches(directory, "none\\*", "", data) == -1) && (getError() == 3));               // ERROR_PATH_NOT_FOUND
  snprintf(path, sizeof(path), "%s\\Data.bin", directory);
  file = SearchOpener(path, 1, data, 0, NULL, 0);                               // FindExInfoBasic
  CHECK((file != invalid) && (SearchAdvancer(file, data) == 0) && (getError() == 18));  // ERROR_NO_MORE_FILES
  CHECK((SearchCloser(file) == 1) && (SearchCloser(invalid) == 0) && (getError() == 6));
  CHECK((SearchCloser(file) == 0) && (getError() == 6));                       // closed already
  CHECK((SearchAdvancer(file, data) == 0) && (getError() == 6));
  CHECK((SearchCloser((void*)(intptr_t)0x10000) == 0) && (getError() == 6));  // the handle of a descriptor
  CHECK(fileDeleter(fileName) == 1);
  snprintf(path, sizeof(path), "%s/\xc3\xbc.txt", directory);
  CHECK(unlink(path) == 0);
  snprintf(path, sizeof(path), "%s/Sub", directory);
  CHECK((rmdir(path) == 0) && (rmdir(directory) == 0));

  // Standard handles are 0x100 and the descriptor until SetStdHandle(); there is no console
  void* (LIBRARY_ABI *standardReader)(uint32_t) = Find("GetStdHandle");
  int32_t (LIBRARY_ABI *standardWriter)(uint32_t, void*) = Find("SetStdHandle");
  int32_t (LIBRARY_ABI *modeReader)(void*, uint32_t*) = Find("GetConsoleMode");
  uint32_t (LIBRARY_ABI *pageReader)() = Find("GetConsoleCP");
  int32_t (LIBRARY_ABI *consoleWriter)(void*, const uint16_t*, uint32_t, uint32_t*, void*) = Find("WriteConsoleW");
  int32_t (LIBRARY_ABI *consoleReader)(void*, uint16_t*, uint32_t, uint32_t*, void*) = Find("ReadConsoleW");
  void* output = standardReader((uint32_t)-11);

  CHECK(output == (void*)(intptr_t)0x101);
  CHECK((standardWriter((uint32_t)-11, NULL) == 1) && (standardReader((uint32_t)-11) == NULL));
  CHECK(standardWriter((uint32_t)-11, output) == 1);
  CHECK((standardWriter(5, output) == 0) && (getError() == 6));
  CHECK((modeReader(output, &count) == 0) && (getError() == 6));
  CHECK(pageReader() == 0);
  count = 1;
  CHECK((consoleWriter(output, fileName, 1, &count, NULL) == 0) && (count == 0));
  count = 1;
  CHECK((consoleReader(standardReader((uint32_t)-10), fileName, 1, &count, NULL) == 0) && (count == 0));

  // Features of the processor: no __fastfail()
  int32_t (LIBRARY_ABI *featureTester)(uint32_t) = Find("IsProcessorFeaturePresent");

  CHECK(featureTester(10) == 1);                                                // PF_XMMI64_INSTRUCTIONS_AVAILABLE
  CHECK(featureTester(23) == 0);                                                // PF_FASTFAIL_AVAILABLE
  CHECK(featureTester(39) == (__builtin_cpu_supports("avx") != 0));             // PF_AVX_INSTRUCTIONS_AVAILABLE
  CHECK(featureTester(1000) == 0);

  printf("Kernel32: %s\n", failures ? "FAILED" : "ok");
  return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
