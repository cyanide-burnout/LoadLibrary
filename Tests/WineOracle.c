// Exception.c against Wine: the scenarios of ExceptionTest.c on Y.dll, faults of the processor there too,
// RtlLookupFunctionEntry() and RtlVirtualUnwind() at every instruction of X.dll and Y.dll, RtlCaptureContext() and
// RtlRestoreContext(), the filter of SetUnhandledExceptionFilter(), a DLL with __try/__except/__finally built by clang
// (WineSEH.c) and a DLL with C++ exceptions (WineCxx.cpp) built by MinGW g++ (MinGW.dll, imports msvcrt.dll from a
// provider here) and by clang-cl with the static CRT of MSVC (MSVC.dll, which also runs stdio and files of its CRT,
// files and searches of KERNEL32), written as a protocol: addresses relative to the images, frames relative to the
// first frame of a scenario. The same source is built for Linux against LoadLibrary with Exception.c, and with mingw as
// TEST.dll for Wine, which Y.dll imports (WineRunner.c calls Run, WineGuard.S is the guard of the host there).
// WineOracle.py runs both and compares.
//
// Not in the protocol: the address of an exception raised by RaiseException() and the context its filters get. In
// Windows RaiseException() raises from a frame of its own, so both point inside KERNELBASE!RaiseException; here they
// are those of its caller after the return (see Design.md)
//
//   wine-oracle <directory> <mode>          (Linux)
//   wine runner.exe <directory> <mode>      (Wine, in the directory of TEST.dll)
//   mode: main | unhandled | search | continue | escape | clang | mingw | msvc

#ifndef ORACLE_WINDOWS
#define _GNU_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>

#ifdef ORACLE_WINDOWS
#define WIN32_LEAN_AND_MEAN
#define NOGDI
#include <windows.h>
#undef STATUS_UNWIND_CONSOLIDATE
#undef STATUS_LONGJUMP
#undef STATUS_ACCESS_VIOLATION
#undef STATUS_ILLEGAL_INSTRUCTION
#undef STATUS_INTEGER_DIVIDE_BY_ZERO
#undef STATUS_INTEGER_OVERFLOW
#define EXPORT  __declspec(dllexport)
#define SLASH   "\\"
#else
#include <pthread.h>
#include "LoadLibrary.h"
#define EXPORT
#define SLASH   "/"
#endif

#define ABI  __attribute__((ms_abi))

#define CODE_CAUGHT                       0xe0000001
#define CODE_CONTINUE                     0xe0000002
#define CODE_NONCONTINUABLE               0xe0000003
#define CODE_UNHANDLED                    0xe0000004
#define CODE_CONSOLIDATE                  0xe0000005
#define CODE_OUTER                        0xe0000007
#define CODE_COLLIDE                      0xe0000009
#define CODE_ESCAPE                       0xe000000a
#define CODE_GUARD                        0xe000000b
#define CODE_HOST                         0xe000000c

#define STATUS_ACCESS_VIOLATION           0xc0000005
#define STATUS_ILLEGAL_INSTRUCTION        0xc000001d
#define STATUS_INTEGER_DIVIDE_BY_ZERO     0xc0000094
#define STATUS_INTEGER_OVERFLOW           0xc0000095

#define FAULT_FIXABLE                     0x18        // Touch() reads it: Filter points RCX to Fixed and continues

#define FLAG_NONCONTINUABLE               0x01
#define FLAG_UNWINDING                    0x02
#define FLAG_EXIT_UNWIND                  0x04

#define STATUS_UNWIND_CONSOLIDATE         0x80000029
#define STATUS_LONGJUMP                   0x80000026

struct M128
{
  uint64_t Low;
  int64_t High;
} __attribute__((aligned(16)));

struct Context
{
  uint64_t P1Home, P2Home, P3Home, P4Home, P5Home, P6Home;
  uint32_t ContextFlags;
  uint32_t MxCsr;
  uint16_t SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
  uint32_t EFlags;
  uint64_t Dr0, Dr1, Dr2, Dr3, Dr6, Dr7;
  uint64_t Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi, R8, R9, R10, R11, R12, R13, R14, R15;
  uint64_t Rip;
  uint16_t ControlWord;
  uint8_t Legacy[158];
  struct M128 Xmm[16];
  uint8_t Reserved[96];
  struct M128 VectorRegister[26];
  uint64_t VectorControl, DebugControl, LastBranchToRip, LastBranchFromRip, LastExceptionToRip, LastExceptionFromRip;
} __attribute__((aligned(16)));

struct ContextPointers
{
  struct M128* Floating[16];
  uint64_t* Integer[16];
};

struct ExceptionRecord
{
  uint32_t ExceptionCode;
  uint32_t ExceptionFlags;
  struct ExceptionRecord* ExceptionRecord;
  void* ExceptionAddress;
  uint32_t NumberParameters;
  uint64_t ExceptionInformation[15];
};

struct ExceptionPointers
{
  struct ExceptionRecord* ExceptionRecord;
  struct Context* ContextRecord;
};

struct RuntimeFunction
{
  uint32_t BeginAddress;
  uint32_t EndAddress;
  uint32_t UnwindData;
};

struct DispatcherContext
{
  uint64_t ControlPc;
  uint64_t ImageBase;
  const struct RuntimeFunction* FunctionEntry;
  uint64_t EstablisherFrame;
  uint64_t TargetIp;
  struct Context* ContextRecord;
  void* LanguageHandler;
  void* HandlerData;
  void* HistoryTable;
  uint32_t ScopeIndex;
  uint32_t Fill0;
};

struct JumpBuffer
{
  uint64_t Frame, Rbx, Rsp, Rbp, Rsi, Rdi, R12, R13, R14, R15, Rip;
  uint32_t MxCsr;
  uint16_t FpCsr;
  uint16_t Spare;
  struct M128 Xmm[10];
};

typedef int64_t (ABI *TargetFunction)(int64_t value1, int64_t value2, int64_t value3);
typedef void (ABI *RaiseFunction)(uint32_t code, uint32_t flags, uint32_t count, const uint64_t* arguments);
typedef void (ABI *UnwindFunction)(uint64_t frame, uint64_t target, struct ExceptionRecord* record, uint64_t value, struct Context* context, void* history);
typedef void (ABI *CaptureFunction)(struct Context* context);
typedef void (ABI *RestoreFunction)(struct Context* context, struct ExceptionRecord* record);
typedef uint64_t (ABI *VirtualUnwindFunction)(uint32_t type, uint64_t base, uint64_t address, const struct RuntimeFunction* function, struct Context* context, void** data, uint64_t* frame, struct ContextPointers* pointers);
typedef const struct RuntimeFunction* (ABI *LookupFunction)(uint64_t address, uint64_t* base, void* history);
typedef int32_t (ABI *TopLevelFilter)(struct ExceptionPointers* pointers);
typedef void* (ABI *SetFilterFunction)(TopLevelFilter filter);

static uint8_t* YBase;
static size_t YSize;
static uint8_t* XBase;
static size_t XSize;

static TargetFunction Guarded;
static void* Middle;
static void* Catcher;
static void* Nested;
static void* Relay;
static void* CatchBlock;
static void* Touch;
static void* Poke;
static void* Divide;
static void* Stop;
static void* Overflow;
static void* Vector;

static const uint32_t Fixed = 0x5a5a5a5a;

static RaiseFunction XRaiseException;
static UnwindFunction XRtlUnwindEx;
static CaptureFunction XRtlCaptureContext;
static RestoreFunction XRtlRestoreContext;
static VirtualUnwindFunction XRtlVirtualUnwind;
static LookupFunction XRtlLookupFunctionEntry;
static SetFilterFunction XSetUnhandledExceptionFilter;

// The protocol, per thread; Direct writes it out at once (modes that end the process)

static int Direct = 0;

static __thread char Log[65536];
static __thread size_t LogLength;
static __thread char Names[16][40];
static __thread unsigned NameIndex;
static __thread uint64_t FrameBase;
static __thread int Rethrow;
static __thread int Collide;

static void Put(const char* format, ...)
{
  char line[1024];
  va_list arguments;
  size_t length;

  va_start(arguments, format);
  vsnprintf(line, sizeof(line), format, arguments);
  va_end(arguments);

  if (Direct)
  {
    fputs(line, stdout);
    fflush(stdout);
    return;
  }

  length = strlen(line);
  if ((LogLength + length) < sizeof(Log))
  {
    memcpy(Log + LogLength, line, length + 1);
    LogLength += length;
  }
}

static char* TakeName()
{
  return Names[NameIndex ++ & 15];
}

// An address: inside X.dll or Y.dll by RVA, 0, or "-" (the host, the system, anything else)

static const char* NameAddress(uint64_t address)
{
  char* name = TakeName();

  if (address == 0)
    strcpy(name, "0");
  else if ((address - (uint64_t)YBase) < YSize)
    sprintf(name, "Y+%llx", (unsigned long long)(address - (uint64_t)YBase));
  else if ((XBase != NULL) && ((address - (uint64_t)XBase) < XSize))
    sprintf(name, "X+%llx", (unsigned long long)(address - (uint64_t)XBase));
  else
    strcpy(name, "-");

  return name;
}

static const char* NameOffset(const char* prefix, int64_t value)
{
  char* name = TakeName();
  sprintf(name, "%s%c%llx", prefix, (value < 0) ? '-' : '+', (unsigned long long)((value < 0) ? -value : value));
  return name;
}

// A frame relative to the first one of the scenario (or of the guard it is in)

static const char* NameFrame(uint64_t frame)
{
  if (FrameBase == 0)
    FrameBase = frame;

  return NameOffset("F", (int64_t)(frame - FrameBase));
}

static const char* NameParameter(uint64_t value)
{
  char* name;

  if (((value - (uint64_t)YBase) < YSize) || ((XBase != NULL) && ((value - (uint64_t)XBase) < XSize)))
    return NameAddress(value);

  name = TakeName();
  sprintf(name, "%llx", (unsigned long long)value);
  return name;
}

static void PutRecord(const char* who, const struct ExceptionRecord* record)
{
  uint32_t index;

  Put("  %s code=%x flags=%x params=%u", who, record->ExceptionCode, record->ExceptionFlags, record->NumberParameters);

  for (index = 0; (index < record->NumberParameters) && (index < 4); index ++)
    Put(" p%u=%s", index, NameParameter(record->ExceptionInformation[index]));

  if (record->ExceptionRecord != NULL)
    Put(" chained=%x/%x", record->ExceptionRecord->ExceptionCode, record->ExceptionRecord->ExceptionFlags);

  Put("\n");
}

// Guards: __try/__except(EXCEPTION_EXECUTE_HANDLER) of the host

struct Caught
{
  int taken;
  uint32_t code;
  uint32_t flags;
  uint32_t count;
  void* address;
  uint64_t information[3];
  char type[128];             // Of the guard here (TryLibraryCall), empty under Wine
  char message[256];          //
  uint32_t size;              //
  uint8_t object[256];        //
};

// What a guard here tells of an exception it takes (RunCxxScenarios)

struct Description
{
  const char* type;
  const char* message;
  uint32_t size;
  int offset;
  int destroyed;
};

#ifdef ORACLE_WINDOWS

int64_t GuardCall(void* function, int64_t value1, int64_t value2, int64_t value3);

static __thread struct ExceptionRecord Taken;
static __thread int TakenSet;

// The filter of the scope of GuardCall (WineGuard.S), under __C_specific_handler

int32_t FilterGuardCall(struct ExceptionPointers* pointers, uint64_t frame)
{
  Taken    = *pointers->ExceptionRecord;
  TakenSet = 1;
  return 1;
}

static int64_t RunUnderGuard(void* function, int64_t value1, int64_t value2, int64_t value3, struct Caught* caught)
{
  struct ExceptionRecord saved = Taken;
  int set = TakenSet;
  int64_t result;

  TakenSet = 0;
  result   = GuardCall(function, value1, value2, value3);

  memset(caught, 0, sizeof(struct Caught));
  if (TakenSet)
  {
    caught->taken   = 1;
    caught->code    = Taken.ExceptionCode;
    caught->flags   = Taken.ExceptionFlags;
    caught->count   = Taken.NumberParameters;
    caught->address = Taken.ExceptionAddress;
    memcpy(caught->information, Taken.ExceptionInformation, sizeof(caught->information));
  }

  Taken    = saved;
  TakenSet = set;
  return result;
}

#else

static uintptr_t CallTarget(va_list arguments)
{
  TargetFunction function = va_arg(arguments, TargetFunction);
  int64_t value1          = va_arg(arguments, int64_t);
  int64_t value2          = va_arg(arguments, int64_t);
  int64_t value3          = va_arg(arguments, int64_t);

  return function(value1, value2, value3);
}

static int64_t RunUnderGuard(void* function, int64_t value1, int64_t value2, int64_t value3, struct Caught* caught)
{
  struct LibraryException exception;
  int64_t result;

  memset(&exception, 0, sizeof(exception));
  result = TryLibraryCall(&exception, CallTarget, function, value1, value2, value3);

  memset(caught, 0, sizeof(struct Caught));
  if (exception.code != 0)
  {
    caught->taken   = 1;
    caught->code    = exception.code;
    caught->flags   = exception.flags;
    caught->count   = exception.count;
    caught->address = exception.address;
    memcpy(caught->information, exception.information, sizeof(caught->information));
    memcpy(caught->type, exception.type, sizeof(caught->type));
    memcpy(caught->message, exception.message, sizeof(caught->message));
    memcpy(caught->object, exception.object, sizeof(caught->object));
    caught->size = exception.size;
  }

  return result;
}

#endif

static int64_t Guard(void* function, int64_t value1, int64_t value2, int64_t value3, const char* label)
{
  uint64_t outer = FrameBase;
  struct Caught caught;
  int64_t result;

  FrameBase = 0;
  result    = RunUnderGuard(function, value1, value2, value3, &caught);
  FrameBase = outer;

  Put("  %s result=%llx", label, (unsigned long long)result);
  if (caught.taken)
  {
    uint32_t index;

    Put(" taken code=%x flags=%x params=%u", caught.code, caught.flags, caught.count);
    for (index = 0; (index < caught.count) && (index < 3); index ++)
      Put(" p%u=%s", index, NameParameter(caught.information[index]));
  }
  Put("\n");

  return result;
}

// What Y.dll imports from TEST.dll

EXPORT void ABI Note(int who, int64_t value)
{
  Put("  note %d %llx\n", who, (unsigned long long)value);
}

EXPORT int32_t ABI Filter(struct ExceptionPointers* pointers, uint64_t frame)
{
  struct ExceptionRecord* record = pointers->ExceptionRecord;

  PutRecord("filter", record);
  Put("    frame=%s\n", NameFrame(frame));

  switch (record->ExceptionCode)
  {
    case CODE_CONTINUE:
    case CODE_NONCONTINUABLE:
      return -1;

    case CODE_UNHANDLED:
      return 0;

    case CODE_GUARD:
      Guard(Middle, CODE_UNHANDLED, 0, 0, "inner guard");
      return 1;

    // Faults: the address, the context of the fault, a read continued from Fixed
    case STATUS_ACCESS_VIOLATION:
    case STATUS_ILLEGAL_INSTRUCTION:
    case STATUS_INTEGER_DIVIDE_BY_ZERO:
    case STATUS_INTEGER_OVERFLOW:
      Put("  fault at=%s rip=%s rcx=%s rbx=%llx\n", NameAddress((uint64_t)record->ExceptionAddress),
          NameAddress(pointers->ContextRecord->Rip), NameParameter(pointers->ContextRecord->Rcx),
          (unsigned long long)pointers->ContextRecord->Rbx);

      if ((record->ExceptionCode == STATUS_ACCESS_VIOLATION) &&
          (record->ExceptionInformation[1] == FAULT_FIXABLE))
      {
        pointers->ContextRecord->Rcx = (uint64_t)&Fixed;

        // The upper halves of YMM go: the fault continues with its own
        if (__builtin_cpu_supports("avx"))
          __asm__ volatile ("vzeroupper");

        return -1;
      }

      return 1;
  }

  return 1;
}

EXPORT int32_t ABI RelayFilter(struct ExceptionPointers* pointers, uint64_t frame)
{
  PutRecord("relayfilter", pointers->ExceptionRecord);
  Put("    frame=%s\n", NameFrame(frame));
  return pointers->ExceptionRecord->ExceptionCode == CODE_COLLIDE;
}

EXPORT void ABI Finally(uint8_t abnormal, uint64_t frame)
{
  Put("  finally abnormal=%d frame=%s\n", abnormal, NameFrame(frame));

  if (abnormal && Collide)
  {
    Collide = 0;
    XRaiseException(CODE_ESCAPE, 0, 0, NULL);
    Put("  raise returned\n");
  }
}

EXPORT uint32_t ABI Handler(struct ExceptionRecord* record, uint64_t frame, struct Context* context, struct DispatcherContext* dispatch)
{
  struct ExceptionRecord consolidate;
  int unwinding = (record->ExceptionFlags & (FLAG_UNWINDING | FLAG_EXIT_UNWIND)) != 0;

  PutRecord("handler", record);
  // The context of the raise (arg.rip in phase 1) is not compared, the one RtlUnwindEx() got is
  Put("    frame=%s pc=%s base=%s entry=%x lang=%s data=%s scope=%u target=%s same=%d ctx.rip=%s ctx.rsp=%s arg.rip=%s\n",
      NameFrame(frame), NameAddress(dispatch->ControlPc), NameAddress(dispatch->ImageBase),
      (dispatch->FunctionEntry != NULL) ? dispatch->FunctionEntry->BeginAddress : 0,
      NameAddress((uint64_t)dispatch->LanguageHandler), NameAddress((uint64_t)dispatch->HandlerData), dispatch->ScopeIndex,
      unwinding ? NameAddress(dispatch->TargetIp) : "n/a", dispatch->EstablisherFrame == frame,
      NameAddress(dispatch->ContextRecord->Rip), NameOffset("frame", (int64_t)(dispatch->ContextRecord->Rsp - frame)),
      unwinding ? NameAddress(context->Rip) : "n/a");

  if (unwinding)
    return 1;

  if (record->ExceptionCode == CODE_CONSOLIDATE)
  {
    memset(&consolidate, 0, sizeof(consolidate));
    consolidate.ExceptionCode           = STATUS_UNWIND_CONSOLIDATE;
    consolidate.ExceptionFlags          = FLAG_NONCONTINUABLE;
    consolidate.NumberParameters        = 2;
    consolidate.ExceptionInformation[0] = (uint64_t)CatchBlock;
    consolidate.ExceptionInformation[1] = Rethrow;
    XRtlUnwindEx(frame, dispatch->ControlPc, &consolidate, 0, dispatch->ContextRecord, dispatch->HistoryTable);
    Put("  unwind returned\n");
  }

  return 1;
}

static int64_t ABI RaiseFromHost(int64_t value1, int64_t value2, int64_t value3)
{
  static const uint64_t parameters[2] = { 0x1234, 0x5678 };

  XRaiseException(CODE_HOST, FLAG_NONCONTINUABLE, 2, parameters);
  Put("  raise returned\n");
  return 1;
}

// Scenarios of ExceptionTest.c

static void BeginScenario(const char* name)
{
  Put("== %s\n", name);
  FrameBase = 0;
  Rethrow   = 0;
  Collide   = 0;
}

static void PutResult(int64_t value)
{
  Put("  result %llx\n", (unsigned long long)value);
}

static void RunScenarios()
{
  uint8_t pattern[32];
  uint8_t vector[64];
  size_t index;

  BeginScenario("caught");
  PutResult(Guarded((int64_t)Middle, CODE_CAUGHT, 0));

  BeginScenario("continue");
  PutResult(Guarded((int64_t)Middle, CODE_CONTINUE, 0));

  BeginScenario("noncontinuable");
  PutResult(Guarded((int64_t)Middle, CODE_NONCONTINUABLE, FLAG_NONCONTINUABLE));

  BeginScenario("relay");
  PutResult(Guarded((int64_t)Relay, CODE_COLLIDE, 0));

  BeginScenario("consolidate");
  PutResult(Guarded((int64_t)Catcher, CODE_CONSOLIDATE, 0));

  BeginScenario("rethrow");
  Rethrow = 1;
  PutResult(Guarded((int64_t)Catcher, CODE_CONSOLIDATE, 0));

  BeginScenario("nested");
  PutResult(Guarded((int64_t)Nested, CODE_OUTER, 0));

  BeginScenario("collided");
  Collide = 1;
  PutResult(Guarded((int64_t)Relay, CODE_COLLIDE, 0));

  BeginScenario("guard unhandled");
  Guard(Middle, CODE_UNHANDLED, 0, 0, "guard");

  BeginScenario("guard continue");
  Guard((void*)Guarded, (int64_t)Middle, CODE_CONTINUE, 0, "guard");

  BeginScenario("guard caught");
  Guard((void*)Guarded, (int64_t)Middle, CODE_CAUGHT, 0, "guard");

  BeginScenario("guard rethrow");
  Rethrow = 1;
  Guard(Catcher, CODE_CONSOLIDATE, 0, 0, "guard");

  BeginScenario("guard nested");
  Guard(Nested, CODE_OUTER, 0, 0, "guard");

  BeginScenario("guard collided");
  Collide = 1;
  Guard(Relay, CODE_COLLIDE, 0, 0, "guard");

  BeginScenario("guard in filter");
  Guard((void*)Guarded, (int64_t)Middle, CODE_GUARD, 0, "guard");

  BeginScenario("guard host");
  Guard((void*)RaiseFromHost, 0, 0, 0, "guard");

  // Faults of the processor in leaves of Y.dll: a read of NULL, a write, an execution of the headers, a division by
  // zero, ud2, a read continued, one under the guard of the host
  BeginScenario("fault read");
  PutResult(Guarded((int64_t)Touch, 0, 0));

  BeginScenario("fault write");
  PutResult(Guarded((int64_t)Poke, 0x10, 1));

  BeginScenario("fault execute");
  PutResult(Guarded((int64_t)(YBase + 0x10), 0, 0));

  BeginScenario("fault divide");
  PutResult(Guarded((int64_t)Divide, 7, 0));

  BeginScenario("fault overflow");
  PutResult(Guarded((int64_t)Divide, INT32_MIN, -1));

  BeginScenario("fault illegal");
  PutResult(Guarded((int64_t)Stop, 0, 0));

  BeginScenario("fault int 4");
  PutResult(Guarded((int64_t)Overflow, 0, 0));

  BeginScenario("fault continue");
  PutResult(Guarded((int64_t)Touch, FAULT_FIXABLE, 0));

  if (__builtin_cpu_supports("avx"))
  {
    for (index = 0; index < sizeof(pattern); index ++)
      pattern[index] = (uint8_t)((index * 7) + 1);

    memcpy(vector, pattern, sizeof(pattern));
    memset(vector + sizeof(pattern), 0, sizeof(pattern));
    BeginScenario("fault vector");
    PutResult(Guarded((int64_t)Vector, FAULT_FIXABLE, (int64_t)vector));
    Put("  ymm1 %s\n", (memcmp(vector + sizeof(pattern), pattern, sizeof(pattern)) == 0) ? "kept" : "lost");
  }

  BeginScenario("guard fault");
  Guard(Poke, 0x10, 1, 0, "guard");
}

// RtlCaptureContext() and RtlRestoreContext()

static void __attribute__((noinline)) CheckRestore()
{
  static struct Context context;
  static struct Context scratch;
  static struct JumpBuffer buffer;
  static struct ExceptionRecord record;
  static volatile int passes;

  Put("== restore\n");

  passes = 0;
  XRtlCaptureContext(&context);
  passes ++;

  if (passes == 1)
    XRtlRestoreContext(&context, NULL);

  Put("  plain passes=%d flags=%x mxcsr=%x\n", passes, context.ContextFlags, context.MxCsr);

  passes = 0;
  XRtlCaptureContext(&context);
  passes ++;

  if (passes == 1)
  {
    memset(&buffer, 0, sizeof(buffer));
    buffer.Rbx   = context.Rbx;
    buffer.Rsp   = context.Rsp;
    buffer.Rbp   = context.Rbp;
    buffer.Rsi   = context.Rsi;
    buffer.Rdi   = context.Rdi;
    buffer.R12   = context.R12;
    buffer.R13   = context.R13;
    buffer.R14   = context.R14;
    buffer.R15   = context.R15;
    buffer.Rip   = context.Rip;
    buffer.MxCsr = context.MxCsr;
    buffer.FpCsr = context.ControlWord;
    memcpy(buffer.Xmm, context.Xmm + 6, sizeof(buffer.Xmm));

    memset(&record, 0, sizeof(record));
    record.ExceptionCode           = STATUS_LONGJUMP;
    record.NumberParameters        = 1;
    record.ExceptionInformation[0] = (uint64_t)&buffer;

    scratch = context;
    scratch.Rip = 0;
    scratch.Rsp = 0;
    XRtlRestoreContext(&scratch, &record);
  }

  Put("  longjump passes=%d\n", passes);
}

// RtlLookupFunctionEntry() and RtlVirtualUnwind() at every instruction of X.dll and Y.dll (boundaries.txt, from
// objdump), over a made-up stack

static uint64_t Stack[1024] __attribute__((aligned(16)));

static const char* NameSlot(uint64_t value)
{
  char* name;

  if ((value - (uint64_t)Stack) < sizeof(Stack))
    return NameOffset("S", (int64_t)(value - (uint64_t)Stack));

  name = TakeName();
  sprintf(name, "%llx", (unsigned long long)value);
  return name;
}

static void Prepare(struct Context* context)
{
  int index;

  for (index = 0; index < 1024; index ++)
    Stack[index] = 0x1000 + index;

  memset(context, 0, sizeof(struct Context));
  context->Rsp = (uint64_t)(Stack + 256);
  context->Rbp = (uint64_t)(Stack + 512);
  context->Rbx = 0xb0b0;
  context->Rsi = 0x5151;
  context->Rdi = 0xd1d1;
  context->R12 = 0xc12;
  context->R13 = 0xc13;
  context->R14 = 0xc14;
  context->R15 = 0xc15;

  for (index = 6; index < 16; index ++)
  {
    context->Xmm[index].Low  = 0x600 + index;
    context->Xmm[index].High = 0x700 + index;
  }
}

static void Sweep(const char* directory)
{
  const struct RuntimeFunction* function;
  struct ContextPointers pointers;
  struct Context context;
  uint64_t image, address, frame, handler, other;
  char path[4096], module[8];
  unsigned long rva;
  void* data;
  FILE* file;
  int index;

  snprintf(path, sizeof(path), "%s" SLASH "boundaries.txt", directory);
  if ((file = fopen(path, "r")) == NULL)
  {
    Put("no %s\n", path);
    return;
  }

  Put("== lookup\n");

  image    = 1;
  function = XRtlLookupFunctionEntry((uint64_t)(YBase + 0x10), &image, NULL);
  Put("  header: entry=%d base=%s\n", function != NULL, NameAddress(image));

  image    = 1;
  data     = malloc(64);
  function = XRtlLookupFunctionEntry((uint64_t)data, &image, NULL);
  free(data);
  Put("  data of the host: entry=%d base=%llx\n", function != NULL, (unsigned long long)image);

  Put("== virtual unwind\n");

  while (fscanf(file, "%7s %lx", module, &rva) == 2)
  {
    address  = (uint64_t)((module[0] == 'X') ? XBase : YBase) + rva;
    image    = 1;
    function = XRtlLookupFunctionEntry(address, &image, NULL);

    if (function == NULL)
    {
      Put("  %s none base=%s\n", NameAddress(address), NameAddress(image));
      continue;
    }

    Prepare(&context);
    memset(&pointers, 0, sizeof(pointers));
    data    = (void*)1;
    frame   = 1;
    handler = XRtlVirtualUnwind(1, image, address, function, &context, &data, &frame, &pointers);

    Put("  %s fn=%x..%x eh=%s data=%s frame=%s rip=%s rsp=%s rbp=%s rbx=%llx rsi=%llx rdi=%llx r12=%llx r13=%llx r14=%llx r15=%llx",
        NameAddress(address), function->BeginAddress, function->EndAddress, NameAddress(handler), (handler != 0) ? NameAddress((uint64_t)data) : "n/a",
        NameSlot(frame), NameSlot(context.Rip), NameSlot(context.Rsp), NameSlot(context.Rbp),
        (unsigned long long)context.Rbx, (unsigned long long)context.Rsi, (unsigned long long)context.Rdi,
        (unsigned long long)context.R12, (unsigned long long)context.R13, (unsigned long long)context.R14,
        (unsigned long long)context.R15);

    for (index = 6; index < 16; index ++)
      if ((context.Xmm[index].Low != (uint64_t)(0x600 + index)) || (context.Xmm[index].High != (0x700 + index)))
        Put(" xmm%d=%llx:%llx", index, (unsigned long long)context.Xmm[index].Low, (unsigned long long)context.Xmm[index].High);

    for (index = 0; index < 16; index ++)
      if (pointers.Integer[index] != NULL)
        Put(" i%d=%s", index, NameSlot((uint64_t)pointers.Integer[index]));

    for (index = 0; index < 16; index ++)
      if (pointers.Floating[index] != NULL)
        Put(" f%d=%s", index, NameSlot((uint64_t)pointers.Floating[index]));

    Prepare(&context);
    data  = (void*)1;
    other = XRtlVirtualUnwind(2, image, address, function, &context, &data, &frame, NULL);
    Put(" uh=%s", NameAddress(other));

    Prepare(&context);
    other = XRtlVirtualUnwind(0, image, address, function, &context, &data, &frame, NULL);
    Put(" nh=%s\n", NameAddress(other));
  }

  fclose(file);
}

// Exceptions nothing handles: the filter of SetUnhandledExceptionFilter()

static int TopLevelCalls = 0;
static void* EscapeBuffer[5];

static int32_t ABI FilterToContinue(struct ExceptionPointers* pointers)
{
  TopLevelCalls ++;
  PutRecord("toplevel", pointers->ExceptionRecord);
  return (pointers->ExceptionRecord->ExceptionCode == CODE_UNHANDLED) ? -1 : 0;
}

static int32_t ABI FilterToSearch(struct ExceptionPointers* pointers)
{
  TopLevelCalls ++;
  PutRecord("toplevel", pointers->ExceptionRecord);
  return 0;
}

static int32_t ABI FilterToEscape(struct ExceptionPointers* pointers)
{
  TopLevelCalls ++;
  PutRecord("toplevel", pointers->ExceptionRecord);
  __builtin_longjmp(EscapeBuffer, 1);
  return 0;
}

// Threads: the scenarios again and again, each protocol the same as the reference of the first thread

static char Reference[65536];
static volatile int Differences = 0;
static volatile int Runs = 0;

static int CompareRuns(int count)
{
  int index, different = 0;

  for (index = 0; index < count; index ++)
  {
    LogLength = 0;
    Log[0]    = '\0';
    RunScenarios();

    if (strcmp(Log, Reference) != 0)
    {
      if (different == 0)
        fprintf(stderr, "a run differs:\n%s\n", Log);
      different ++;
    }
  }

  __atomic_add_fetch(&Differences, different, __ATOMIC_RELAXED);
  __atomic_add_fetch(&Runs, count, __ATOMIC_RELAXED);
  return different;
}

#ifdef ORACLE_WINDOWS

static DWORD WINAPI RunThread(void* argument)
{
  CompareRuns(50);
  return 0;
}

static int RunThreads()
{
  HANDLE thread = CreateThread(NULL, 0, RunThread, NULL, 0, NULL);

  CompareRuns(50);
  WaitForSingleObject(thread, INFINITE);
  CloseHandle(thread);
  return 0;
}

static int LoadImages(const char* directory)
{
  char path[4096];
  HMODULE ntdll    = GetModuleHandleA("ntdll.dll");
  HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
  HMODULE module;

  XRaiseException              = (RaiseFunction)GetProcAddress(kernel32, "RaiseException");
  XSetUnhandledExceptionFilter = (SetFilterFunction)GetProcAddress(kernel32, "SetUnhandledExceptionFilter");
  XRtlUnwindEx                 = (UnwindFunction)GetProcAddress(ntdll, "RtlUnwindEx");
  XRtlCaptureContext           = (CaptureFunction)GetProcAddress(ntdll, "RtlCaptureContext");
  XRtlRestoreContext           = (RestoreFunction)GetProcAddress(ntdll, "RtlRestoreContext");
  XRtlVirtualUnwind            = (VirtualUnwindFunction)GetProcAddress(ntdll, "RtlVirtualUnwind");
  XRtlLookupFunctionEntry      = (LookupFunction)GetProcAddress(ntdll, "RtlLookupFunctionEntry");

  snprintf(path, sizeof(path), "%s\\Y.dll", directory);
  if ((module = LoadLibraryA(path)) == NULL)
  {
    printf("cannot load %s: %lu\n", path, GetLastError());
    return -1;
  }

  YBase = (uint8_t*)module;
  YSize = *(uint32_t*)(YBase + *(uint32_t*)(YBase + 0x3c) + 0x50);

  Guarded    = (TargetFunction)GetProcAddress(module, "Guarded");
  Middle     = GetProcAddress(module, "Middle");
  Catcher    = GetProcAddress(module, "Catcher");
  Nested     = GetProcAddress(module, "Nested");
  Relay      = GetProcAddress(module, "Relay");
  CatchBlock = GetProcAddress(module, "CatchBlock");
  Touch      = GetProcAddress(module, "Touch");
  Poke       = GetProcAddress(module, "Poke");
  Divide     = GetProcAddress(module, "Divide");
  Stop       = GetProcAddress(module, "Stop");
  Overflow   = GetProcAddress(module, "Overflow");
  Vector     = GetProcAddress(module, "Vector");

  snprintf(path, sizeof(path), "%s\\X.dll", directory);
  if ((module = LoadLibraryA(path)) != NULL)
  {
    XBase = (uint8_t*)module;
    XSize = *(uint32_t*)(XBase + *(uint32_t*)(XBase + 0x3c) + 0x50);
  }

  return 0;
}

#else

static void* RunThread(void* argument)
{
  PrepareLibraryStack();
  CompareRuns(50);
  return NULL;
}

static uintptr_t RunOnLibraryStack(va_list arguments)
{
  return CompareRuns(1);
}

static int RunThreads()
{
  pthread_t thread;

  pthread_create(&thread, NULL, RunThread, NULL);
  CompareRuns(50);
  pthread_join(thread, NULL);
  return 0;
}

static void* Bind(const char* module, const char* name)
{
  const struct LibraryImport* entry = FindLibraryImport(module, name);
  return (entry != NULL) ? entry->function : NULL;
}

static int LoadImages(const char* directory)
{
  static struct LibraryImport imports[] =
  {
    { "Note",        (void*)Note        },
    { "Filter",      (void*)Filter      },
    { "RelayFilter", (void*)RelayFilter },
    { "Finally",     (void*)Finally     },
    { "Handler",     (void*)Handler     },
    { NULL,          NULL               }
  };

  static struct LibraryProvider providers[2] =
  {
    { "TEST.dll", imports, NULL },
    { NULL,       NULL,    NULL }
  };

  struct Module* image;
  char path[4096];

  XRaiseException              = (RaiseFunction)Bind("KERNEL32.dll", "RaiseException");
  XSetUnhandledExceptionFilter = (SetFilterFunction)Bind("KERNEL32.dll", "SetUnhandledExceptionFilter");
  XRtlUnwindEx                 = (UnwindFunction)Bind("KERNEL32.dll", "RtlUnwindEx");
  XRtlCaptureContext           = (CaptureFunction)Bind("KERNEL32.dll", "RtlCaptureContext");
  XRtlRestoreContext           = (RestoreFunction)Bind("KERNEL32.dll", "RtlRestoreContext");
  XRtlVirtualUnwind            = (VirtualUnwindFunction)Bind("ntdll.dll", "RtlVirtualUnwind");
  XRtlLookupFunctionEntry      = (LookupFunction)Bind("ntdll.dll", "RtlLookupFunctionEntry");

  snprintf(path, sizeof(path), "%s/Y.dll", directory);
  if ((image = LoadLibrary(path, providers)) == NULL)
  {
    printf("cannot load %s\n", path);
    return -1;
  }

  YBase = image->base;
  YSize = image->size;

  Guarded    = (TargetFunction)GetProcAddress(image, "Guarded");
  Middle     = GetProcAddress(image, "Middle");
  Catcher    = GetProcAddress(image, "Catcher");
  Nested     = GetProcAddress(image, "Nested");
  Relay      = GetProcAddress(image, "Relay");
  CatchBlock = GetProcAddress(image, "CatchBlock");
  Touch      = GetProcAddress(image, "Touch");
  Poke       = GetProcAddress(image, "Poke");
  Divide     = GetProcAddress(image, "Divide");
  Stop       = GetProcAddress(image, "Stop");
  Overflow   = GetProcAddress(image, "Overflow");
  Vector     = GetProcAddress(image, "Vector");

  snprintf(path, sizeof(path), "%s/X.dll", directory);
  if ((image = LoadLibrary(path, providers)) != NULL)
  {
    XBase = image->base;
    XSize = image->size;
  }

  PrepareLibraryStack();
  return 0;
}

#endif

// C++ exceptions of WineCxx.cpp: MinGW.dll of g++ with libgcc and libstdc++, MSVC.dll of clang-cl with the static CRT
// of MSVC (__CxxFrameHandler3). Here the imports of msvcrt.dll of MinGW.dll come from a provider of the functions it
// calls, MSVC.dll imports KERNEL32.dll alone

#ifdef ORACLE_WINDOWS

static void* OpenCxxLibrary(const char* path)
{
  return (void*)LoadLibraryA(path);
}

static void* FindCxxSymbol(void* module, const char* name)
{
  return (void*)GetProcAddress((HMODULE)module, name);
}

#else

typedef void (ABI *Initializer)();

static pthread_mutex_t CrtLock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
static __thread int CrtError;

static void* ABI AllocateMemory(size_t size)                                             { return malloc(size);                     }
static void* ABI AllocateZeroedMemory(size_t count, size_t size)                               { return calloc(count, size);              }
static void* ABI ReallocateMemory(void* pointer, size_t size)                            { return realloc(pointer, size);           }
static void ABI ReleaseMemory(void* pointer)                                             { free(pointer);                           }
static void* ABI CopyBytes(void* target, const void* source, size_t size)                { return memcpy(target, source, size);     }
static void* ABI MoveBytes(void* target, const void* source, size_t size)                { return memmove(target, source, size);    }
static void* ABI FillBytes(void* target, int value, size_t size)                         { return memset(target, value, size);      }
static int ABI CompareBytes(const void* first, const void* second, size_t size)          { return memcmp(first, second, size);      }
static void* ABI FindByte(const void* data, int value, size_t size)                      { return (void*)memchr(data, value, size); }
static size_t ABI MeasureString(const char* text)                                        { return strlen(text);                     }
static int ABI CompareStrings(const char* first, const char* second)                     { return strcmp(first, second);            }
static int ABI CompareStringPrefixes(const char* first, const char* second, size_t size) { return strncmp(first, second, size);     }
static char* ABI FindCharacter(const char* text, int value)                              { return (char*)strchr(text, value);       }
static char* ABI GetVariable(const char* name)                                           { return NULL;                             }
static int* ABI GetErrorNumber()                                                         { return &CrtError;                        }
static void ABI AbortProcess()                                                           { abort();                                 }
static void ABI LockRuntime(int number)                                                  { pthread_mutex_lock(&CrtLock);            }
static void ABI UnlockRuntime(int number)                                                { pthread_mutex_unlock(&CrtLock);          }

static void ABI ExitWithMessage(int code)
{
  fprintf(stderr, "_amsg_exit(%d)\n", code);
  abort();
}

static void ABI CallInitializers(Initializer* first, Initializer* last)
{
  for ( ; first < last; first ++)
    if (*first != NULL)
      (*first)();
}

static const struct LibraryImport CrtImports[] =
{
  { "malloc",     (void*)AllocateMemory     },
  { "calloc",     (void*)AllocateZeroedMemory     },
  { "realloc",    (void*)ReallocateMemory    },
  { "free",       (void*)ReleaseMemory       },
  { "memcpy",     (void*)CopyBytes     },
  { "memmove",    (void*)MoveBytes    },
  { "memset",     (void*)FillBytes     },
  { "memcmp",     (void*)CompareBytes     },
  { "memchr",     (void*)FindByte     },
  { "strlen",     (void*)MeasureString     },
  { "strcmp",     (void*)CompareStrings     },
  { "strncmp",    (void*)CompareStringPrefixes    },
  { "strchr",     (void*)FindCharacter     },
  { "getenv",     (void*)GetVariable     },
  { "_errno",     (void*)GetErrorNumber      },
  { "abort",      (void*)AbortProcess      },
  { "_lock",      (void*)LockRuntime      },
  { "_unlock",    (void*)UnlockRuntime      },
  { "_amsg_exit", (void*)ExitWithMessage       },
  { "_initterm",  (void*)CallInitializers },
  { NULL,         NULL                 }
};

static struct LibraryProvider CrtProviders[] =
{
  { "msvcrt.dll", CrtImports, NULL },
  { NULL,         NULL,       NULL }
};

static void* OpenCxxLibrary(const char* path)
{
  struct Module* image = LoadLibrary(path, CrtProviders);

  if ((image != NULL) && (AttachLibrary(image) != 0))
  {
    FreeLibrary(image);
    return NULL;
  }

  return image;
}

static void* FindCxxSymbol(void* module, const char* name)
{
  return GetProcAddress((struct Module*)module, name);
}

#endif

static __thread int Notes[16];
static __thread int NoteCount;

static void ABI NoteValue(int value)
{
  if (NoteCount < 16)
    Notes[NoteCount ++] = value;
}

static void PutNotes()
{
  int index;

  Put(" trace");
  for (index = 0; index < NoteCount; index ++)
    Put(" %d", Notes[index]);
  Put("\n");

  NoteCount = 0;
}

typedef int (ABI *ValueFunction)(int value);

static const char* CxxCalls[] = { "Catch", "SkipMismatch", "Rethrow", "Replace", "CatchInDestructor", "CatchOutOfRange", NULL };

// Faults of the processor under __try of C, in MSVC.dll alone
static const char* FaultCalls[] = { "CatchReadFault", "CatchWriteFault", "CatchDivisionFault", "CatchFloatFault",
                                    "CatchIllegalInstruction", "ContinueReadFault", "UnwindReadFault", NULL };

static void* CxxModule;
static char CxxReference[1024];
static int CxxRuns;
static int CxxDifferences;

// The results and destructors (or traces) of calls in one line, to compare runs in threads and on a stack of the
// loader; a call the DLL does not export is left out

static void DescribeCxxCalls(const char** names, char* text, size_t size)
{
  ValueFunction function;
  const char** name;
  size_t length = 0;
  int index;

  text[0] = '\0';

  for (name = names; (*name != NULL) && (length < size); name ++)
  {
    if ((function = (ValueFunction)FindCxxSymbol(CxxModule, *name)) == NULL)
      continue;

    length += snprintf(text + length, size - length, "%d", function(3));
    for (index = 0; (index < NoteCount) && (length < size); index ++)
      length += snprintf(text + length, size - length, " %d", Notes[index]);
    if (length < size)
      length += snprintf(text + length, size - length, ";");
    NoteCount = 0;
  }
}

static int CompareCxxRuns(int count)
{
  char text[1024];
  int index;

  for (index = 0; index < count; index ++)
  {
    DescribeCxxCalls(CxxCalls, text, sizeof(text));
    __atomic_fetch_add(&CxxRuns, 1, __ATOMIC_RELAXED);
    if (strcmp(text, CxxReference) != 0)
      __atomic_fetch_add(&CxxDifferences, 1, __ATOMIC_RELAXED);
  }

  return 0;
}

#ifdef ORACLE_WINDOWS

static DWORD WINAPI CompareCxxRunsInThread(void* argument)
{
  CompareCxxRuns(100);
  return 0;
}

static void CompareCxxRunsInThreads()
{
  HANDLE thread = CreateThread(NULL, 0, CompareCxxRunsInThread, NULL, 0, NULL);

  CompareCxxRuns(100);
  WaitForSingleObject(thread, INFINITE);
  CloseHandle(thread);
}

#else

static void* CompareCxxRunsInThread(void* argument)
{
  PrepareLibraryStack();
  CompareCxxRuns(100);
  return NULL;
}

static void CompareCxxRunsInThreads()
{
  pthread_t thread;

  pthread_create(&thread, NULL, CompareCxxRunsInThread, NULL);
  CompareCxxRuns(100);
  pthread_join(thread, NULL);
}

// Files too, in one thread: the runs in threads would share the names of their files

static const char* FileCalls[] = { "UseFiles", "SearchFiles", "UseAnsiFiles", NULL };
static char FileReference[1024];
static char FaultReference[1024];

static uintptr_t CompareCxxRunsOnLibraryStack(va_list arguments)
{
  char text[1024];

  CompareCxxRuns(10);
  DescribeCxxCalls(FileCalls, text, sizeof(text));

  if (strcmp(text, FileReference) != 0)
    __atomic_fetch_add(&CxxDifferences, 1, __ATOMIC_RELAXED);

  DescribeCxxCalls(FaultCalls, text, sizeof(text));

  if (strcmp(text, FaultReference) != 0)
    __atomic_fetch_add(&CxxDifferences, 1, __ATOMIC_RELAXED);

  return 0;
}

#endif

// The exports of a list a DLL lacks, each put as missing: one left out would drop its lines here and under Wine alike

static int CountMissingExports(void* module, const char** names)
{
  const char** name;
  int count = 0;

  for (name = names; *name != NULL; name ++)
  {
    if (FindCxxSymbol(module, *name) == NULL)
    {
      Put("  missing %s\n", *name);
      count ++;
    }
  }

  return count;
}

static int RunCxxScenarios(const char* directory, const char* file)
{
  // EscapeError before Escape, whose exit unwind of g++ Wine does not land; EscapeRaising, EscapeThrowing and
  // EscapeFault are in MSVC.dll alone
  static const char* escapes[] = { "EscapePlain", "EscapeError", "EscapeRaising", "EscapeThrowing", "EscapeFault", "Escape",
                                   NULL };

  // What both DLLs export, what MSVC.dll alone does besides FaultCalls
  static const char* common[]   = { "SetTrace", "GetConstructed", "GetDestroyed", "EscapePlain", "EscapeError", "Escape", NULL };
  static const char* specific[] = { "EscapeRaising", "EscapeThrowing", "EscapeFault", "PrintLine", "UseFiles", "SearchFiles",
                                    "UseAnsiFiles", NULL };

  typedef int (ABI *ConstructedFunction)();
  typedef void (ABI *SetTraceFunction)(void (ABI *function)(int value));

  struct Caught caught;
  ValueFunction print;
  const char** name;
  char path[4096];
  int64_t result;
  void* module;
  int missing;

#ifndef ORACLE_WINDOWS
  // What the guard copies of each in MSVC.dll and how many destructors it runs: the type, what(), the size of the object,
  // where 3 is in it (int, Failure.code), the count of GetDestroyed() (Raising adds 10 when destroyed after the unwind,
  // Throwing 100 for its first destructor alone). Nothing of g++ (MinGW.dll)
  static const struct Description descriptions[] =
  {
    { ".H",       "",          4,  0,  0   },
    { "Failure",  "escaped 3", 32, 24, 1   },
    { "Raising",  "",          1,  -1, 10  },
    { "Throwing", "",          4,  -1, 100 },
    { "",         "",          0,  -1, 0   },
    { ".H",       "",          4,  0,  0   }
  };

  static const struct Description nothing = { "", "", 0, -1, 0 };

  const struct Description* description;
  ConstructedFunction counter;
  int described = 0;
  int destroyed;
  int32_t value;
  int msvc;
#endif

  snprintf(path, sizeof(path), "%s" SLASH "%s", directory, file);
  if ((module = OpenCxxLibrary(path)) == NULL)
  {
    Put("  cannot load %s\n", path);
    return 1;
  }

  CxxModule = module;

  // The calls below leave out what the DLL does not export: what it is built to export is required
  missing = CountMissingExports(module, CxxCalls) + CountMissingExports(module, common);
  if (strcmp(file, "MSVC.dll") == 0)
    missing += CountMissingExports(module, FaultCalls) + CountMissingExports(module, specific);

  if (missing > 0)
    return 3;

  Put("  constructed %d\n", ((ConstructedFunction)FindCxxSymbol(module, "GetConstructed"))());
  ((SetTraceFunction)FindCxxSymbol(module, "SetTrace"))(NoteValue);

  for (name = CxxCalls; *name != NULL; name ++)
  {
    Put("  %s %d", *name, ((ValueFunction)FindCxxSymbol(module, *name))(3));
    PutNotes();
  }

  DescribeCxxCalls(CxxCalls, CxxReference, sizeof(CxxReference));

#ifndef ORACLE_WINDOWS
  DescribeCxxCalls(FileCalls, FileReference, sizeof(FileReference));
  DescribeCxxCalls(FaultCalls, FaultReference, sizeof(FaultReference));
  MakeLibraryCall(CompareCxxRunsOnLibraryStack);
  Put("== library stack: %s\n", (CxxDifferences == 0) ? "the same" : "different");
  CxxRuns        = 0;
  CxxDifferences = 0;
#endif

  CompareCxxRunsInThreads();
  Put("  threads: %d runs, %d different\n", CxxRuns, CxxDifferences);

  Put("  CatchOutOfRange %d", ((ValueFunction)FindCxxSymbol(module, "CatchOutOfRange"))(1));
  PutNotes();

  for (name = FaultCalls; *name != NULL; name ++)
  {
    if (FindCxxSymbol(module, *name) == NULL)
      continue;

    Put("  fault %s %d", *name, ((ValueFunction)FindCxxSymbol(module, *name))(3));
    PutNotes();
  }

#ifndef ORACLE_WINDOWS
  msvc    = (FindCxxSymbol(module, "PrintLine") != NULL);
  counter = (ConstructedFunction)FindCxxSymbol(module, "GetDestroyed");
#endif

  for (name = escapes; *name != NULL; name ++)
  {
    if (FindCxxSymbol(module, *name) == NULL)
      continue;

#ifndef ORACLE_WINDOWS
    destroyed = counter();
#endif

    result = RunUnderGuard(FindCxxSymbol(module, *name), 3, 0, 0, &caught);
    Put("  %s under a guard result=%d", *name, (int)result);
    if (caught.taken)
      Put(" taken code=%x flags=%x params=%u", caught.code, caught.flags, caught.count);
    PutNotes();

#ifndef ORACLE_WINDOWS
    description = msvc ? &descriptions[name - escapes] : &nothing;
    destroyed   = counter() - destroyed;
    value       = 0;

    if (description->offset >= 0)
      memcpy(&value, caught.object + description->offset, sizeof(value));

    if ((strcmp(caught.type, description->type) != 0) ||
        (strcmp(caught.message, description->message) != 0) ||
        (caught.size != description->size) ||
        ((description->offset >= 0) && (value != 3)) ||
        (destroyed != description->destroyed))
    {
      Put("== described: %s type=%s message=%s size=%u value=%d destroyed=%d\n", *name, caught.type, caught.message, caught.size, (int)value, destroyed);
      described ++;
    }
#endif
  }

#ifndef ORACLE_WINDOWS
  if (described == 0)
    Put("== described: as thrown\n");
#endif

  // Stdio and files of the CRT, files and searches of KERNEL32, in MSVC.dll alone: the line it prints comes before the
  // length printf() returns
  if ((print = (ValueFunction)FindCxxSymbol(module, "PrintLine")) != NULL)
  {
    Put("  PrintLine %d\n", print(3));
    Put("  UseFiles %d", ((ValueFunction)FindCxxSymbol(module, "UseFiles"))(3));
    PutNotes();
    Put("  SearchFiles %d", ((ValueFunction)FindCxxSymbol(module, "SearchFiles"))(3));
    PutNotes();
    Put("  UseAnsiFiles %d", ((ValueFunction)FindCxxSymbol(module, "UseAnsiFiles"))(3));
    PutNotes();
  }

  return 0;
}

EXPORT int Run(int argc, char** argv)
{
  const char* mode = (argc > 2) ? argv[2] : "main";

  setvbuf(stdout, NULL, _IOFBF, 1 << 16);

#ifndef ORACLE_WINDOWS
  // Faults of the processor in DLLs as exceptions, as in Windows
  if (RegisterLibrarySignalHandler() != 0)
    return 2;
#endif

  if ((argc < 2) || (LoadImages(argv[1]) != 0))
    return 2;

  if (strcmp(mode, "main") == 0)
  {
    Direct = 1;
    Sweep(argv[1]);
    CheckRestore();
    Direct = 0;

    LogLength = 0;
    Log[0]    = '\0';
    RunScenarios();
    fputs(Log, stdout);
    strcpy(Reference, Log);

#ifndef ORACLE_WINDOWS
    MakeLibraryCall(RunOnLibraryStack);
    printf("== library stack: %s\n", (Differences == 0) ? "the same" : "different");
    Differences = 0;
    Runs        = 0;
#endif

    RunThreads();
    printf("== threads: %d runs, %d different\n", Runs, Differences);
    fflush(stdout);
    return 0;
  }

  Direct = 1;
  Put("== %s\n", mode);

  if (strcmp(mode, "clang") == 0)
  {
    typedef int (ABI *CodeFunction)(uint32_t code);
    typedef int (ABI *TraceFunction)(uint32_t code, int* trace);
    CodeFunction catch_code, filter_code, continue_code;
    TraceFunction finally_order;
    void* filter_other;
    char path[4096];
    int trace[8], count, index;

#ifdef ORACLE_WINDOWS
    HMODULE module;
    snprintf(path, sizeof(path), "%s\\SEH.dll", argv[1]);
    if ((module = LoadLibraryA(path)) == NULL)
#define SYMBOL(name)  (void*)GetProcAddress(module, name)
#else
    struct Module* module;
    snprintf(path, sizeof(path), "%s/SEH.dll", argv[1]);
    if ((module = LoadLibrary(path, NULL)) == NULL)
#define SYMBOL(name)  GetProcAddress(module, name)
#endif
    {
      Put("  cannot load %s\n", path);
      return 1;
    }

    catch_code    = (CodeFunction)SYMBOL("CatchCode");
    filter_code   = (CodeFunction)SYMBOL("FilterCode");
    filter_other  = SYMBOL("FilterOther");
    continue_code = (CodeFunction)SYMBOL("ContinueCode");
    finally_order = (TraceFunction)SYMBOL("TraceFinally");

    Put("  CatchCode %x\n", catch_code(0xe0000101));
    Put("  FilterCode %x\n", filter_code(0xe0000102));
    Put("  ContinueCode %x\n", continue_code(0xe0000103));
    memset(trace, 0, sizeof(trace));
    count = finally_order(0xe0000104, trace);
    Put("  TraceFinally %d:", count);
    for (index = 0; (index < count) && (index < 8); index ++)
      Put(" %d", trace[index]);
    Put("\n");
    Guard(filter_other, 0xe0000105, 0, 0, "FilterOther under a guard");
    return 0;
  }

  if (strcmp(mode, "mingw") == 0)
    return RunCxxScenarios(argv[1], "MinGW.dll");

  if (strcmp(mode, "msvc") == 0)
    return RunCxxScenarios(argv[1], "MSVC.dll");

  if (strcmp(mode, "search") == 0)
    XSetUnhandledExceptionFilter(FilterToSearch);

  if (strcmp(mode, "continue") == 0)
    XSetUnhandledExceptionFilter(FilterToContinue);

  if (strcmp(mode, "escape") == 0)
  {
    XSetUnhandledExceptionFilter(FilterToEscape);

    if (__builtin_setjmp(EscapeBuffer) == 0)
      PutResult(Guarded((int64_t)Middle, CODE_UNHANDLED, 0));

    Put("  escaped once\n");

    if (__builtin_setjmp(EscapeBuffer) == 0)
      PutResult(Guarded((int64_t)Middle, CODE_UNHANDLED, 0));

    Put("  escaped twice, top level calls %d\n", TopLevelCalls);
    return 0;
  }

  PutResult(Guarded((int64_t)Middle, CODE_UNHANDLED, 0));
  Put("  top level calls %d\n", TopLevelCalls);
  return 0;
}

#ifndef ORACLE_WINDOWS

int main(int argc, char** argv)
{
  return Run(argc, argv);
}

#endif
