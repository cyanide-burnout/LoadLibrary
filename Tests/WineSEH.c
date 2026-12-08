// SEH.dll for WineOracle.c: __try/__except/__finally compiled by clang for x64 Windows, with the scope tables and
// the filter and termination funclets the compiler makes, no CRT (RaiseException and __C_specific_handler imported)

typedef unsigned long DWORD;

__declspec(dllimport) void RaiseException(DWORD code, DWORD flags, DWORD count, const unsigned long long* arguments);

static volatile int Sink;

__attribute__((noinline)) static void Raise(DWORD code)
{
  RaiseException(code, 0, 0, 0);
  Sink ++;
}

__attribute__((noinline)) static int MatchCode(DWORD actual, DWORD wanted)
{
  return actual == wanted;
}

// GetExceptionCode() in the body of __except
__declspec(dllexport) int CatchCode(DWORD code)
{
  __try
  {
    Raise(code);
    return 0;
  }
  __except (1)
  {
    return _exception_code();
  }
}

// GetExceptionCode() in a filter
__declspec(dllexport) int FilterCode(DWORD code)
{
  __try
  {
    Raise(code);
    return 0;
  }
  __except (MatchCode(_exception_code(), code))
  {
    return 1;
  }
}

// A filter that does not take it: the exception goes on to the caller
__declspec(dllexport) int FilterOther(DWORD code)
{
  __try
  {
    Raise(code);
    return 0;
  }
  __except (MatchCode(_exception_code(), code + 1))
  {
    return 1;
  }
}

// EXCEPTION_CONTINUE_EXECUTION: RaiseException() returns
__declspec(dllexport) int ContinueCode(DWORD code)
{
  __try
  {
    Raise(code);
    return 5;
  }
  __except (-1)
  {
    return 6;
  }
}

// The order of __finally (abnormal) and __except
__declspec(dllexport) int TraceFinally(DWORD code, int* trace)
{
  volatile int step = 0;

  __try
  {
    __try
    {
      trace[step ++] = 1;
      Raise(code);
      trace[step ++] = 99;
    }
    __finally
    {
      trace[step ++] = _abnormal_termination() ? 2 : 3;
    }
  }
  __except (1)
  {
    trace[step ++] = 4 + (_exception_code() == code);
  }

  return step;
}

int DllMain(void* module, DWORD reason, void* reserved)
{
  return 1;
}
