// C++ exceptions inside a DLL for WineOracle.c, built twice: MinGW.dll by g++ of MinGW (__gxx_personality_seh0 of
// libstdc++ and _GCC_specific_handler of libgcc, both linked statically) and MSVC.dll by clang-cl with the static CRT
// of MSVC (/MT, __CxxFrameHandler3 of libvcruntime), each with the startup of its CRT (a static constructor). Every
// scenario throws through two frames with destructors, which report to the host in the order they run
#include <cstring>
#include <stdexcept>
#include <string>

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

__attribute__((noinline)) static void Pass(int value)
{
  Mark mark(value * 10 + 2);
  Throw(value);
  Trace(-1);
}

extern "C" __declspec(dllexport) void SetTrace(TraceFunction function) { Trace = function; }
extern "C" __declspec(dllexport) int GetConstructed() { return Constructed; }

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
