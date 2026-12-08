// Exception.c against Wine: the scenarios of ExceptionTest.c on Y.dll, RtlLookupFunctionEntry() and RtlVirtualUnwind()
// at every instruction of X.dll and Y.dll, RtlCaptureContext() and RtlRestoreContext(), the filter of
// SetUnhandledExceptionFilter() and a DLL with __try/__except/__finally built by clang (WineSEH.c), written as a
// protocol: addresses relative to the images, frames relative to the first frame of a scenario. The same source is
// built for Linux against LoadLibrary with Exception.c, and with mingw as TEST.dll for Wine, which Y.dll imports
// (WineRunner.c calls Run, WineGuard.S is the guard of the host there). WineOracle.py runs both and compares.
//
// Not in the protocol: the address of an exception raised by RaiseException() and the context its filters get. In
// Windows RaiseException() raises from a frame of its own, so both point inside KERNELBASE!RaiseException; here they
// are those of its caller after the return (see Design.md)
//
//   wine-oracle <directory> <mode>          (Linux)
//   wine runner.exe <directory> <mode>      (Wine, in the directory of TEST.dll)
//   mode: main | unhandled | search | continue | escape | clang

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
  if (LogLength + length < sizeof(Log))
  {
    memcpy(Log + LogLength, line, length + 1);
    LogLength += length;
  }
}

static char* Name()
{
  return Names[NameIndex ++ & 15];
}

// An address: inside X.dll or Y.dll by RVA, 0, or "-" (the host, the system, anything else)

static const char* Where(uint64_t address)
{
  char* name = Name();

  if (address == 0)
    strcpy(name, "0");
  else if (address - (uint64_t)YBase < YSize)
    sprintf(name, "Y+%llx", (unsigned long long)(address - (uint64_t)YBase));
  else if ((XBase != NULL) && (address - (uint64_t)XBase < XSize))
    sprintf(name, "X+%llx", (unsigned long long)(address - (uint64_t)XBase));
  else
    strcpy(name, "-");

  return name;
}

static const char* Signed(const char* prefix, int64_t value)
{
  char* name = Name();
  sprintf(name, "%s%c%llx", prefix, (value < 0) ? '-' : '+', (unsigned long long)((value < 0) ? -value : value));
  return name;
}

// A frame relative to the first one of the scenario (or of the guard it is in)

static const char* Frame(uint64_t frame)
{
  if (FrameBase == 0)
    FrameBase = frame;

  return Signed("F", (int64_t)(frame - FrameBase));
}

static const char* Parameter(uint64_t value)
{
  char* name;

  if ((value - (uint64_t)YBase < YSize) || ((XBase != NULL) && (value - (uint64_t)XBase < XSize)))
    return Where(value);

  name = Name();
  sprintf(name, "%llx", (unsigned long long)value);
  return name;
}

static void PutRecord(const char* who, const struct ExceptionRecord* record)
{
  uint32_t index;

  Put("  %s code=%x flags=%x params=%u", who, record->ExceptionCode, record->ExceptionFlags, record->NumberParameters);

  for (index = 0; (index < record->NumberParameters) && (index < 4); index ++)
    Put(" p%u=%s", index, Parameter(record->ExceptionInformation[index]));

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
};

#ifdef ORACLE_WINDOWS

int64_t GuardCall(void* function, int64_t value1, int64_t value2, int64_t value3);

static __thread struct ExceptionRecord Taken;
static __thread int TakenSet;

// The filter of the scope of GuardCall (WineGuard.S), under __C_specific_handler

int32_t GuardFilter(struct ExceptionPointers* pointers, uint64_t frame)
{
  Taken    = *pointers->ExceptionRecord;
  TakenSet = 1;
  return 1;
}

static int64_t PlatformGuard(void* function, int64_t value1, int64_t value2, int64_t value3, struct Caught* caught)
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

static int64_t PlatformGuard(void* function, int64_t value1, int64_t value2, int64_t value3, struct Caught* caught)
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
  result    = PlatformGuard(function, value1, value2, value3, &caught);
  FrameBase = outer;

  Put("  %s result=%llx", label, (unsigned long long)result);
  if (caught.taken)
  {
    uint32_t index;

    Put(" taken code=%x flags=%x params=%u", caught.code, caught.flags, caught.count);
    for (index = 0; (index < caught.count) && (index < 3); index ++)
      Put(" p%u=%s", index, Parameter(caught.information[index]));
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
  Put("    frame=%s\n", Frame(frame));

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
  }

  return 1;
}

EXPORT int32_t ABI RelayFilter(struct ExceptionPointers* pointers, uint64_t frame)
{
  PutRecord("relayfilter", pointers->ExceptionRecord);
  Put("    frame=%s\n", Frame(frame));
  return pointers->ExceptionRecord->ExceptionCode == CODE_COLLIDE;
}

EXPORT void ABI Finally(uint8_t abnormal, uint64_t frame)
{
  Put("  finally abnormal=%d frame=%s\n", abnormal, Frame(frame));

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
      Frame(frame), Where(dispatch->ControlPc), Where(dispatch->ImageBase),
      (dispatch->FunctionEntry != NULL) ? dispatch->FunctionEntry->BeginAddress : 0,
      Where((uint64_t)dispatch->LanguageHandler), Where((uint64_t)dispatch->HandlerData), dispatch->ScopeIndex,
      unwinding ? Where(dispatch->TargetIp) : "n/a", dispatch->EstablisherFrame == frame,
      Where(dispatch->ContextRecord->Rip), Signed("frame", (int64_t)(dispatch->ContextRecord->Rsp - frame)),
      unwinding ? Where(context->Rip) : "n/a");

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

static int64_t ABI HostRaise(int64_t value1, int64_t value2, int64_t value3)
{
  static const uint64_t parameters[2] = { 0x1234, 0x5678 };

  XRaiseException(CODE_HOST, FLAG_NONCONTINUABLE, 2, parameters);
  Put("  raise returned\n");
  return 1;
}

// Scenarios of ExceptionTest.c

static void Scenario(const char* name)
{
  Put("== %s\n", name);
  FrameBase = 0;
  Rethrow   = 0;
  Collide   = 0;
}

static void Result(int64_t value)
{
  Put("  result %llx\n", (unsigned long long)value);
}

static void RunScenarios()
{
  Scenario("caught");
  Result(Guarded((int64_t)Middle, CODE_CAUGHT, 0));

  Scenario("continue");
  Result(Guarded((int64_t)Middle, CODE_CONTINUE, 0));

  Scenario("noncontinuable");
  Result(Guarded((int64_t)Middle, CODE_NONCONTINUABLE, FLAG_NONCONTINUABLE));

  Scenario("relay");
  Result(Guarded((int64_t)Relay, CODE_COLLIDE, 0));

  Scenario("consolidate");
  Result(Guarded((int64_t)Catcher, CODE_CONSOLIDATE, 0));

  Scenario("rethrow");
  Rethrow = 1;
  Result(Guarded((int64_t)Catcher, CODE_CONSOLIDATE, 0));

  Scenario("nested");
  Result(Guarded((int64_t)Nested, CODE_OUTER, 0));

  Scenario("collided");
  Collide = 1;
  Result(Guarded((int64_t)Relay, CODE_COLLIDE, 0));

  Scenario("guard unhandled");
  Guard(Middle, CODE_UNHANDLED, 0, 0, "guard");

  Scenario("guard continue");
  Guard((void*)Guarded, (int64_t)Middle, CODE_CONTINUE, 0, "guard");

  Scenario("guard caught");
  Guard((void*)Guarded, (int64_t)Middle, CODE_CAUGHT, 0, "guard");

  Scenario("guard rethrow");
  Rethrow = 1;
  Guard(Catcher, CODE_CONSOLIDATE, 0, 0, "guard");

  Scenario("guard nested");
  Guard(Nested, CODE_OUTER, 0, 0, "guard");

  Scenario("guard collided");
  Collide = 1;
  Guard(Relay, CODE_COLLIDE, 0, 0, "guard");

  Scenario("guard in filter");
  Guard((void*)Guarded, (int64_t)Middle, CODE_GUARD, 0, "guard");

  Scenario("guard host");
  Guard((void*)HostRaise, 0, 0, 0, "guard");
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

static const char* Slot(uint64_t value)
{
  char* name;

  if (value - (uint64_t)Stack < sizeof(Stack))
    return Signed("S", (int64_t)(value - (uint64_t)Stack));

  name = Name();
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
  Put("  header: entry=%d base=%s\n", function != NULL, Where(image));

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
      Put("  %s none base=%s\n", Where(address), Where(image));
      continue;
    }

    Prepare(&context);
    memset(&pointers, 0, sizeof(pointers));
    data    = (void*)1;
    frame   = 1;
    handler = XRtlVirtualUnwind(1, image, address, function, &context, &data, &frame, &pointers);

    Put("  %s fn=%x..%x eh=%s data=%s frame=%s rip=%s rsp=%s rbp=%s rbx=%llx rsi=%llx rdi=%llx r12=%llx r13=%llx r14=%llx r15=%llx",
        Where(address), function->BeginAddress, function->EndAddress, Where(handler), (handler != 0) ? Where((uint64_t)data) : "n/a",
        Slot(frame), Slot(context.Rip), Slot(context.Rsp), Slot(context.Rbp),
        (unsigned long long)context.Rbx, (unsigned long long)context.Rsi, (unsigned long long)context.Rdi,
        (unsigned long long)context.R12, (unsigned long long)context.R13, (unsigned long long)context.R14,
        (unsigned long long)context.R15);

    for (index = 6; index < 16; index ++)
      if ((context.Xmm[index].Low != (uint64_t)(0x600 + index)) || (context.Xmm[index].High != 0x700 + index))
        Put(" xmm%d=%llx:%llx", index, (unsigned long long)context.Xmm[index].Low, (unsigned long long)context.Xmm[index].High);

    for (index = 0; index < 16; index ++)
      if (pointers.Integer[index] != NULL)
        Put(" i%d=%s", index, Slot((uint64_t)pointers.Integer[index]));

    for (index = 0; index < 16; index ++)
      if (pointers.Floating[index] != NULL)
        Put(" f%d=%s", index, Slot((uint64_t)pointers.Floating[index]));

    Prepare(&context);
    data  = (void*)1;
    other = XRtlVirtualUnwind(2, image, address, function, &context, &data, &frame, NULL);
    Put(" uh=%s", Where(other));

    Prepare(&context);
    other = XRtlVirtualUnwind(0, image, address, function, &context, &data, &frame, NULL);
    Put(" nh=%s\n", Where(other));
  }

  fclose(file);
}

// Exceptions nothing handles: the filter of SetUnhandledExceptionFilter()

static int TopLevelCalls = 0;
static void* EscapeBuffer[5];

static int32_t ABI ContinueFilter(struct ExceptionPointers* pointers)
{
  TopLevelCalls ++;
  PutRecord("toplevel", pointers->ExceptionRecord);
  return (pointers->ExceptionRecord->ExceptionCode == CODE_UNHANDLED) ? -1 : 0;
}

static int32_t ABI SearchFilter(struct ExceptionPointers* pointers)
{
  TopLevelCalls ++;
  PutRecord("toplevel", pointers->ExceptionRecord);
  return 0;
}

static int32_t ABI EscapeFilter(struct ExceptionPointers* pointers)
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

EXPORT int Run(int argc, char** argv)
{
  const char* mode = (argc > 2) ? argv[2] : "main";

  setvbuf(stdout, NULL, _IOFBF, 1 << 16);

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
    finally_order = (TraceFunction)SYMBOL("FinallyOrder");

    Put("  CatchCode %x\n", catch_code(0xe0000101));
    Put("  FilterCode %x\n", filter_code(0xe0000102));
    Put("  ContinueCode %x\n", continue_code(0xe0000103));
    memset(trace, 0, sizeof(trace));
    count = finally_order(0xe0000104, trace);
    Put("  FinallyOrder %d:", count);
    for (index = 0; (index < count) && (index < 8); index ++)
      Put(" %d", trace[index]);
    Put("\n");
    Guard(filter_other, 0xe0000105, 0, 0, "FilterOther under a guard");
    return 0;
  }

  if (strcmp(mode, "search") == 0)
    XSetUnhandledExceptionFilter(SearchFilter);

  if (strcmp(mode, "continue") == 0)
    XSetUnhandledExceptionFilter(ContinueFilter);

  if (strcmp(mode, "escape") == 0)
  {
    XSetUnhandledExceptionFilter(EscapeFilter);

    if (__builtin_setjmp(EscapeBuffer) == 0)
      Result(Guarded((int64_t)Middle, CODE_UNHANDLED, 0));

    Put("  escaped once\n");

    if (__builtin_setjmp(EscapeBuffer) == 0)
      Result(Guarded((int64_t)Middle, CODE_UNHANDLED, 0));

    Put("  escaped twice, top level calls %d\n", TopLevelCalls);
    return 0;
  }

  Result(Guarded((int64_t)Middle, CODE_UNHANDLED, 0));
  Put("  top level calls %d\n", TopLevelCalls);
  return 0;
}

#ifndef ORACLE_WINDOWS

int main(int argc, char** argv)
{
  return Run(argc, argv);
}

#endif
