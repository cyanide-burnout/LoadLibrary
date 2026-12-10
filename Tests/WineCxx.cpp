// C++ exceptions inside a DLL for WineOracle.c, built twice: MinGW.dll by g++ of MinGW (__gxx_personality_seh0 of
// libstdc++ and _GCC_specific_handler of libgcc, both linked statically) and MSVC.dll by clang-cl with the static CRT
// of MSVC (/MT, __CxxFrameHandler3 of libvcruntime), each with the startup of its CRT (a static constructor). Every
// scenario throws through two frames with destructors, which report to the host in the order they run. MSVC.dll
// also exports scenarios of faults of the processor under __try of C, of stdio and files of its CRT and of files and
// searches of KERNEL32, which the host runs when it finds them
#define _CRT_SECURE_NO_WARNINGS  // fopen() of standard C, not fopen_s()

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>

#ifdef _MSC_VER
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define NOGDI  // Escape() of GDI
#include <windows.h>
#include <float.h>
#include <stdint.h>
#endif

typedef void (*TraceFunction)(int value);

static TraceFunction Trace;

struct Mark
{
  int value;
  explicit Mark(int value) : value(value) { }
  ~Mark() { Trace(value); }
};

struct Careful
{
  ~Careful()
  {
    try { throw 7; }
    catch (int caught) { Trace(300 + caught); }
  }
};

static int ComputeConstructedValue(int value) { return value * 6; }
static volatile int Seed = 7;
static int Constructed = ComputeConstructedValue(Seed);

__attribute__((noinline)) static void Throw(int value)
{
  Mark mark(value * 10 + 1);
  throw value;
}

__attribute__((noinline)) static void ThrowPlain(int value)
{
  throw value;
}

// An exception a guard describes and destroys: what() and code in its body, its destructor counts. No destructor on
// the way: Wine does not land the exit unwind of g++ that one would take (see Escape)

static int Destroyed;

struct Failure : std::runtime_error
{
  int code;
  explicit Failure(int value) : std::runtime_error("escaped " + std::to_string(value)), code(value) { }
  ~Failure() { Destroyed ++; }
};

__attribute__((noinline)) static void ThrowError(int value)
{
  throw Failure(value);
}

__attribute__((noinline)) static void Pass(int value)
{
  Mark mark(value * 10 + 2);
  Throw(value);
  Trace(-1);
}

extern "C" __declspec(dllexport) void SetTrace(TraceFunction function) { Trace = function; }
extern "C" __declspec(dllexport) int GetConstructed() { return Constructed; }
extern "C" __declspec(dllexport) int GetDestroyed() { return Destroyed; }

extern "C" __declspec(dllexport) int Catch(int value)
{
  try { Pass(value); }
  catch (int caught) { return caught + 1; }
  return -1;
}

extern "C" __declspec(dllexport) int SkipMismatch(int value)
{
  try
  {
    try { Pass(value); }
    catch (double) { return -2; }
  }
  catch (int caught) { return caught + 2; }
  return -1;
}

extern "C" __declspec(dllexport) int Rethrow(int value)
{
  try
  {
    try { Pass(value); }
    catch (...) { Trace(100); throw; }
  }
  catch (int caught) { return caught + 3; }
  return -1;
}

extern "C" __declspec(dllexport) int Replace(int value)
{
  try
  {
    try { Pass(value); }
    catch (int) { Mark mark(200); throw std::runtime_error("replaced"); }
  }
  catch (const std::exception& error) { return (std::strcmp(error.what(), "replaced") == 0) ? (value + 4) : -3; }
  return -1;
}

extern "C" __declspec(dllexport) int CatchInDestructor(int value)
{
  try { Careful careful; Pass(value); }
  catch (int caught) { return caught + 5; }
  return -1;
}

extern "C" __declspec(dllexport) int CatchOutOfRange(int value)
{
  try { std::string text("abc"); return text.at(value); }
  catch (const std::out_of_range&) { return value + 6; }
}

extern "C" __declspec(dllexport) int Escape(int value)
{
  Pass(value);
  return -1;
}

extern "C" __declspec(dllexport) int EscapePlain(int value)
{
  ThrowPlain(value);
  return -1;
}

extern "C" __declspec(dllexport) int EscapeError(int value)
{
  ThrowError(value);
  return -1;
}

#ifdef _MSC_VER

// Exceptions a guard here destroys, as catch (...) does at its end: after the frames on the way are unwound (it counts
// 10 then, 20 before), and so that what their destructors raise ends at a guard of its own. Raising raises one of SEH
// (a destructor is noexcept, functions of C under /EHsc throw nothing of C++, so it leaves the destructor), Throwing
// throws its own type, whose object that guard keeps (100 for one destructor, more for each next one)

static int Unwound;

struct Unwinding
{
  ~Unwinding() { Unwound = 1; }
};

struct Raising
{
  ~Raising() { Destroyed += (Unwound != 0) ? 10 : 20; RaiseException(0xe0000123, 0, 0, NULL); }
};

struct Throwing
{
  int depth;
  ~Throwing() noexcept(false) { Destroyed += 100; if (depth < 8) throw Throwing{ depth + 1 }; }
};

__attribute__((noinline)) static void ThrowRaising(int value)
{
  if (value != 0)
    throw Raising();
}

__attribute__((noinline)) static void ThrowThrowing(int value)
{
  if (value != 0)
    throw Throwing{ 0 };
}

extern "C" __declspec(dllexport) int EscapeRaising(int value)
{
  Unwinding unwinding;
  Unwound = 0;
  ThrowRaising(value);
  return -1;
}

extern "C" __declspec(dllexport) int EscapeThrowing(int value)
{
  ThrowThrowing(value);
  return -1;
}

#endif

#ifdef _MSC_VER

// Faults of the processor under __try of C (__C_specific_handler of the CRT): a read of NULL, a write, an integer and
// an SSE division by zero (unmasked by _controlfp_s()), ud2, each taken by __except; a read continued by the filter
// with RCX pointed to Fixed (when the read takes its address there), a read under __finally. The filter traces the
// code, the parameters and whether the context is that of the fault. EscapeFault leaves one to the guard of the host
// past an object with a destructor that is not run: under /EHsc the call it guards throws nothing of C++

static const int Fixed = 0x5a5a5a5a;
static volatile int One = 1;
static volatile int Zero = 0;
static volatile double ZeroFloat = 0.0;

static volatile int* MakeFaultyAddress(int value) { return (volatile int*)(uintptr_t)value; }

__attribute__((noinline)) static int ReadFaultyAddress(volatile int* address) { return *address; }
__attribute__((noinline)) static void WriteFaultyAddress(volatile int* address, int value) { *address = value; }
__attribute__((noinline)) static int DivideFaultyValue(int value, volatile int* divisor) { return value / *divisor; }
__attribute__((noinline)) static double DivideFloatValue(double value, volatile double* divisor) { return value / *divisor; }

__attribute__((noinline)) static int ExecuteIllegalInstruction(volatile int* flag)
{
  if (*flag != 0)
    __builtin_trap();
  return 1;
}

static int FilterProcessorFault(EXCEPTION_POINTERS* pointers)
{
  EXCEPTION_RECORD* record = pointers->ExceptionRecord;
  CONTEXT* context         = pointers->ContextRecord;

  Trace((int)record->ExceptionCode);
  Trace((int)record->NumberParameters);
  if (record->NumberParameters >= 2)
  {
    Trace((int)record->ExceptionInformation[0]);
    Trace((int)record->ExceptionInformation[1]);
  }
  Trace(context->Rip == (DWORD64)record->ExceptionAddress);

  if ((record->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) &&
      (record->ExceptionInformation[1] == 0x18) &&
      (context->Rcx == 0x18))
  {
    context->Rcx = (DWORD64)&Fixed;
    return EXCEPTION_CONTINUE_EXECUTION;
  }

  return EXCEPTION_EXECUTE_HANDLER;
}

extern "C" __declspec(dllexport) int CatchReadFault(int value)
{
  int result = -1;
  __try { result = ReadFaultyAddress(MakeFaultyAddress(value - 3)); }
  __except (FilterProcessorFault(GetExceptionInformation())) { result = value + 10; }
  return result;
}

extern "C" __declspec(dllexport) int CatchWriteFault(int value)
{
  int result = -1;
  __try { WriteFaultyAddress(MakeFaultyAddress(value * 16), value); }
  __except (FilterProcessorFault(GetExceptionInformation())) { result = value + 20; }
  return result;
}

extern "C" __declspec(dllexport) int CatchDivisionFault(int value)
{
  int result = -1;
  __try { result = DivideFaultyValue(value, &Zero); }
  __except (FilterProcessorFault(GetExceptionInformation())) { result = value + 30; }
  return result;
}

extern "C" __declspec(dllexport) int CatchFloatFault(int value)
{
  unsigned int control;
  int result = -1;

  _controlfp_s(&control, 0, 0);
  _controlfp_s(NULL, control & ~_EM_ZERODIVIDE, _MCW_EM);
  __try { result = (int)DivideFloatValue(value, &ZeroFloat); }
  __except (FilterProcessorFault(GetExceptionInformation())) { result = value + 40; }
  _clearfp();
  _controlfp_s(NULL, control, _MCW_EM);
  return result;
}

extern "C" __declspec(dllexport) int CatchIllegalInstruction(int value)
{
  int result = -1;
  __try { result = ExecuteIllegalInstruction(&One); }
  __except (FilterProcessorFault(GetExceptionInformation())) { result = value + 50; }
  return result;
}

extern "C" __declspec(dllexport) int ContinueReadFault(int value)
{
  int result = -1;
  __try { result = ReadFaultyAddress(MakeFaultyAddress(value * 8)) - Fixed + value + 60; }
  __except (FilterProcessorFault(GetExceptionInformation())) { result = -2; }
  return result;
}

__attribute__((noinline)) static int ReadUnderFinally(volatile int* address)
{
  int result = 0;
  __try { result = ReadFaultyAddress(address); }
  __finally { Trace(AbnormalTermination() ? 71 : 70); }
  return result;
}

extern "C" __declspec(dllexport) int UnwindReadFault(int value)
{
  int result = -1;
  __try { result = ReadUnderFinally(MakeFaultyAddress(value - 3)); }
  __except (FilterProcessorFault(GetExceptionInformation())) { result = value + 70; }
  return result;
}

extern "C" __declspec(dllexport) int EscapeFault(int value)
{
  Mark mark(value * 10 + 8);
  return ReadFaultyAddress(MakeFaultyAddress(value * 16));
}

#endif

#ifdef _MSC_VER

// Stdio and files of the static CRT of MSVC (the imports of msvcrt.dll of MinGW.dll come from a provider of what
// WineOracle.c calls, so MinGW.dll goes without them): a line on stdout of the host in text mode, then a file written
// in text mode (\n becomes \r\n) and read back in binary and in text mode, sought, told, appended, renamed onto an
// existing name (EEXIST in Windows, unlike POSIX), renamed and removed. Every step traces a value

extern "C" __declspec(dllexport) int PrintLine(int value)
{
  int length;

  length = std::printf("  printed %d by the CRT, %.2f\n", value, value / 4.0);
  std::fflush(stdout);
  return length;
}

extern "C" __declspec(dllexport) int UseFiles(int value)
{
  std::FILE* file;
  char line[64];
  char data[64];
  int count;

  std::remove("Files.txt");
  std::remove("Renamed.txt");

  if ((file = std::fopen("Files.txt", "w")) == NULL)
    return -1;
  Trace(std::fprintf(file, "line %d\nline %d\n", value, value + 1));
  Trace(std::fclose(file));

  if ((file = std::fopen("Files.txt", "rb")) == NULL)
    return -2;
  count = (int)std::fread(data, 1, sizeof(data), file);
  Trace(count);
  Trace((count == 16) && (std::memcmp(data, "line 3\r\nline 4\r\n", 16) == 0));
  Trace(std::fseek(file, -8, SEEK_END));
  Trace((int)std::ftell(file));
  std::fclose(file);

  if ((file = std::fopen("Files.txt", "a")) == NULL)
    return -3;
  std::fputs("tail\n", file);
  std::fclose(file);

  if ((file = std::fopen("Files.txt", "r")) == NULL)
    return -4;
  std::fgets(line, sizeof(line), file);
  Trace((int)std::ftell(file));
  for (count = 1; std::fgets(line, sizeof(line), file) != NULL; count ++);
  Trace(count);
  Trace((int)std::strlen(line));
  std::fclose(file);

  if ((file = std::fopen("Renamed.txt", "wb")) != NULL)
    std::fclose(file);
  Trace((std::rename("Files.txt", "Renamed.txt") != 0) ? errno : 0);
  Trace(std::remove("Renamed.txt"));
  Trace(std::rename("Files.txt", "Renamed.txt"));
  Trace(((file = std::fopen("Files.txt", "r")) == NULL) ? errno : -1);
  Trace(std::remove("Renamed.txt"));
  Trace((std::remove("Renamed.txt") != 0) ? errno : 0);
  return value + 7;
}

// Searches of KERNEL32 called directly: * and ? without case, a trailing .* that also matches no extension, the name
// as it is on the disk, the errors of a pattern that matches nothing and of a directory that is not there; the module
// of an address in the DLL

static int CountSearchMatches(const char* pattern, char* name, int* attributes)
{
  WIN32_FIND_DATAA data;
  HANDLE search;
  int count;

  if ((search = FindFirstFileExA(pattern, FindExInfoBasic, &data, FindExSearchNameMatch, NULL, 0)) == INVALID_HANDLE_VALUE)
    return -(int)GetLastError();

  std::strcpy(name, data.cFileName);
  *attributes = (int)data.dwFileAttributes;

  for (count = 1; FindNextFileA(search, &data); count ++);

  count = (GetLastError() == ERROR_NO_MORE_FILES) ? count : -1000;
  FindClose(search);
  return count;
}

extern "C" IMAGE_DOS_HEADER __ImageBase;

extern "C" __declspec(dllexport) int SearchFiles(int value)
{
  static const char* names[] = { "Search1.txt", "Search2.TXT", "Search3", NULL };

  char name[MAX_PATH];
  const char** file;
  HMODULE module;
  int attributes;
  std::FILE* stream;

  for (file = names; *file != NULL; file ++)
    if ((stream = std::fopen(*file, "wb")) != NULL)
      std::fclose(stream);

  Trace(CountSearchMatches("Search*.txt", name, &attributes));
  Trace(CountSearchMatches("Search*.*", name, &attributes));
  Trace(CountSearchMatches("search?.TXT", name, &attributes));
  Trace(CountSearchMatches("SEARCH3", name, &attributes));
  Trace((std::strcmp(name, "Search3") == 0) ? attributes : -1);
  Trace(CountSearchMatches("Search*.none", name, &attributes));
  Trace(CountSearchMatches("None\\*", name, &attributes));
  Trace(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCWSTR)&SearchFiles, &module) && (module == (HMODULE)&__ImageBase));

  for (file = names; *file != NULL; file ++)
    std::remove(*file);

  return value + 8;
}

// CreateFileA() and SetFilePointer() called directly: a move by a signed distance of 32 bits, a negative one, a move by
// two halves past 4 GB, the low half without them there, the low half 0xffffffff of a success, then a read; a closed
// handle and a second CREATE_NEW

extern "C" __declspec(dllexport) int UseAnsiFiles(int value)
{
  HANDLE file;
  DWORD count;
  LONG high;
  char data[8];

  std::remove("Ansi.bin");

  if ((file = CreateFileA("Ansi.bin", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL)) == INVALID_HANDLE_VALUE)
    return -(int)GetLastError();

  Trace(WriteFile(file, "abcdef", 6, &count, NULL) && (count == 6));
  Trace((int)SetFilePointer(file, -2, NULL, FILE_CURRENT));
  Trace((SetFilePointer(file, -5, NULL, FILE_CURRENT) == INVALID_SET_FILE_POINTER) ? (int)GetLastError() : 0);
  high = 1;
  Trace((int)SetFilePointer(file, 16, &high, FILE_BEGIN));
  Trace((int)high);
  Trace((int)SetFilePointer(file, 0, NULL, FILE_CURRENT));
  high = 0;
  SetLastError(ERROR_ACCESS_DENIED);
  Trace((SetFilePointer(file, -1, &high, FILE_BEGIN) == INVALID_SET_FILE_POINTER) ? (int)GetLastError() : -1);
  Trace((int)SetFilePointer(file, 1, NULL, FILE_BEGIN));
  Trace(ReadFile(file, data, 2, &count, NULL) && (count == 2) && (std::memcmp(data, "bc", 2) == 0));
  Trace(CloseHandle(file));
  Trace((SetFilePointer(file, 0, NULL, FILE_CURRENT) == INVALID_SET_FILE_POINTER) ? (int)GetLastError() : 0);
  Trace((CreateFileA("Ansi.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL) == INVALID_HANDLE_VALUE) ? (int)GetLastError() : 0);
  Trace(std::remove("Ansi.bin"));
  return value + 9;
}

#endif
