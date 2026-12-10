// Exception: structured exception handling of Windows x64 (SEH) inside DLLs
//
// A provider of KERNEL32.dll and ntdll.dll (LIBRARY_PROVIDER), nothing refers to it: link the object and it works, as
// Kernel32.c. It gives DLLs what the CRT they are linked with needs to raise and handle exceptions: RaiseException(),
// RtlRaiseException(), RtlUnwindEx(), RtlUnwind(), RtlCaptureContext(), RtlRestoreContext(), RtlVirtualUnwind(),
// RtlLookupFunctionEntry(), RtlPcToFileHeader() and __C_specific_handler. Language handlers of the DLL do the rest:
// __C_specific_handler (__try, __except, __finally of C) and __CxxFrameHandler3/4 (C++ of MSVC) of its static CRT,
// _GCC_specific_handler of MinGW. Exceptions raised and handled inside DLLs work as in Windows: two phases, filters,
// termination handlers, consolidated unwinds (catch blocks of C++, rethrow from them), nested exceptions, collided
// unwinds, longjmp() of MSVC (STATUS_LONGJUMP).
//
// The walk goes over frames of PE images by their .pdata and UNWIND_INFO, as RtlVirtualUnwind() of Windows: epilogues
// are recognized by code with the same rules, a gap without .pdata is a leaf. It ends at the first frame of the host.
// There a guard of the host (TryLibraryCall) takes the exception as __except does: the frames of DLLs are unwound up to
// it and it returns with the record. Without a guard the exception goes to UnhandledExceptionFilter() of the
// registered KERNEL32.dll (the filter of SetUnhandledExceptionFilter() decides) and then is reported and aborts the
// process. DLL code cannot catch what the host raises, the host knows nothing of SEH. An unwind that would cross a
// frame of the host (but the guard it goes to) aborts as well. An exit unwind (no target frame) ends at the first
// guard, where the walk of Windows code ends: _Unwind_Resume() of libgcc (MinGW) unwinds so after a cleanup when its
// own phase 1 found no handler, which is the case of an exception of g++ that a guard takes.
//
// Frames of the host are crossed in one case: a handler that runs for the dispatcher. Language handlers are called
// through a stub whose frame tells the walk which dispatch called it (as the frames of RtlpExecuteHandlerForException
// and RtlpExecuteHandlerForUnwind do in Windows): an exception raised inside a handler is nested and goes on from where
// the first one was raised, an unwind that reaches a handler of another unwind collides with it. A handler in the host
// (__C_specific_handler of this file) calls filters, termination handlers and RtlUnwindEx() from a frame of the host:
// the walk goes from such a frame to the innermost handler running above it. A consolidation
// (STATUS_UNWIND_CONSOLIDATE, a catch block of C++) runs below a frame that unwinds to its target, so a rethrow skips
// the frames already unwound.
//
// Faults of the processor become exceptions once the host calls RegisterLibrarySignalHandler(): a fault inside a PE
// image (an access violation, a division by zero, an illegal instruction, a floating point exception that is unmasked)
// is raised there as Windows raises it, other faults and signals go to the handlers that were there before, and so
// does a fault nothing handles, delivered to them as the kernel would. A fault continued keeps the extended state of
// XSAVE it had (upper halves of YMM, AVX-512).
//
// Limits: without RegisterLibrarySignalHandler() faults stay signals; with it an overflow of the stack, a fault close
// to the end of the stack, __fastfail and breakpoints (SIGTRAP) do too. A shadow stack of CET is not followed: unwinds,
// continues and longjmp() of Windows code move RSP without it, so they fail in a thread that has one (its faults stay
// signals). Dynamic function tables (RtlAddFunctionTable) and vectored handlers are not there. A handler or filter left
// by longjmp() of the host stays registered as running until an unwind restores a context above it. The walk stays on
// the stack the TEB describes: an exception of a call of MakeLibraryCall() made by a handler of an exception on the
// stack of the thread, not handled inside that call, is unhandled with EXCEPTION_STACK_INVALID (unless the handler
// calls through a guard)

#define _GNU_SOURCE
#define LIBRARY_PRIVATE

#include "LoadLibrary.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <signal.h>
#include <pthread.h>
#include <ucontext.h>
#include <stdatomic.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <asm/prctl.h>

#define READ16(pointer)  (*(const uint16_t*)(pointer))
#define READ32(pointer)  (*(const uint32_t*)(pointer))
#define READ64(pointer)  (*(const uint64_t*)(pointer))

#define EXCEPTION_NONCONTINUABLE          0x01
#define EXCEPTION_UNWINDING               0x02
#define EXCEPTION_EXIT_UNWIND             0x04
#define EXCEPTION_STACK_INVALID           0x08
#define EXCEPTION_NESTED_CALL             0x10
#define EXCEPTION_TARGET_UNWIND           0x20
#define EXCEPTION_COLLIDED_UNWIND         0x40
#define EXCEPTION_UNWIND                  (EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND)
#define EXCEPTION_MAXIMUM_PARAMETERS      15

#define STATUS_LONGJUMP                   0x80000026
#define STATUS_UNWIND_CONSOLIDATE         0x80000029
#define STATUS_NONCONTINUABLE_EXCEPTION   0xc0000025
#define STATUS_INVALID_DISPOSITION        0xc0000026
#define STATUS_UNWIND                     0xc0000027

#define STATUS_DATATYPE_MISALIGNMENT      0x80000002
#define STATUS_ACCESS_VIOLATION           0xc0000005
#define STATUS_ILLEGAL_INSTRUCTION        0xc000001d
#define STATUS_FLOAT_DIVIDE_BY_ZERO       0xc000008e
#define STATUS_FLOAT_INEXACT_RESULT       0xc000008f
#define STATUS_FLOAT_INVALID_OPERATION    0xc0000090
#define STATUS_FLOAT_OVERFLOW             0xc0000091
#define STATUS_FLOAT_STACK_CHECK          0xc0000092
#define STATUS_FLOAT_UNDERFLOW            0xc0000093
#define STATUS_INTEGER_DIVIDE_BY_ZERO     0xc0000094
#define STATUS_INTEGER_OVERFLOW           0xc0000095

#define EXCEPTION_EXECUTE_HANDLER         1
#define EXCEPTION_CONTINUE_SEARCH         0
#define EXCEPTION_CONTINUE_EXECUTION      (-1)

#define ExceptionContinueExecution        0
#define ExceptionContinueSearch           1
#define ExceptionNestedException          2
#define ExceptionCollidedUnwind           3

#define UNW_FLAG_NHANDLER                 0
#define UNW_FLAG_EHANDLER                 1
#define UNW_FLAG_UHANDLER                 2
#define UNW_FLAG_CHAININFO                4

#define UWOP_PUSH_NONVOL                  0
#define UWOP_ALLOC_LARGE                  1
#define UWOP_ALLOC_SMALL                  2
#define UWOP_SET_FPREG                    3
#define UWOP_SAVE_NONVOL                  4
#define UWOP_SAVE_NONVOL_FAR              5
#define UWOP_EPILOG                       6
#define UWOP_SPARE_CODE                   7
#define UWOP_SAVE_XMM128                  8
#define UWOP_SAVE_XMM128_FAR              9
#define UWOP_PUSH_MACHFRAME               10

#define RUNTIME_FUNCTION_INDIRECT         1
#define CHAIN_DEPTH                       32

// Win32 structures of x64, as the DLL sees them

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
  union
  {
    struct
    {
      uint64_t Rax, Rcx, Rdx, Rbx, Rsp, Rbp, Rsi, Rdi, R8, R9, R10, R11, R12, R13, R14, R15;
    };
    uint64_t Integer[16];                   // In the order of the encoding of registers, as UNWIND_INFO numbers them
  };
  uint64_t Rip;
  union
  {
    uint8_t FltSave[512];                   // XMM_SAVE_AREA32, the image of FXSAVE
    struct
    {
      uint16_t ControlWord;
      uint8_t Legacy[158];
      struct M128 Xmm[16];
      uint8_t Reserved[96];
    };
  };
  struct M128 VectorRegister[26];
  uint64_t VectorControl, DebugControl, LastBranchToRip, LastBranchFromRip, LastExceptionToRip, LastExceptionFromRip;
} __attribute__((aligned(16)));

_Static_assert(offsetof(struct Context, MxCsr)  == 0x034, "CONTEXT");
_Static_assert(offsetof(struct Context, EFlags) == 0x044, "CONTEXT");
_Static_assert(offsetof(struct Context, Rax)    == 0x078, "CONTEXT");
_Static_assert(offsetof(struct Context, Rsp)    == 0x098, "CONTEXT");
_Static_assert(offsetof(struct Context, Rip)    == 0x0f8, "CONTEXT");
_Static_assert(offsetof(struct Context, Xmm)    == 0x1a0, "CONTEXT");
_Static_assert(sizeof(struct Context)           == 0x4d0, "CONTEXT");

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
  uint64_t ExceptionInformation[EXCEPTION_MAXIMUM_PARAMETERS];
};

_Static_assert(sizeof(struct ExceptionRecord) == 0x98, "EXCEPTION_RECORD");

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

struct DispatcherContext;

typedef uint32_t (LIBRARY_ABI *ExceptionRoutine)(struct ExceptionRecord* record, uint64_t frame, struct Context* context, struct DispatcherContext* dispatch);

struct DispatcherContext
{
  uint64_t ControlPc;
  uint64_t ImageBase;
  const struct RuntimeFunction* FunctionEntry;
  uint64_t EstablisherFrame;
  uint64_t TargetIp;
  struct Context* ContextRecord;
  ExceptionRoutine LanguageHandler;
  void* HandlerData;
  void* HistoryTable;
  uint32_t ScopeIndex;
  uint32_t Fill0;
};

_Static_assert(sizeof(struct DispatcherContext) == 0x50, "DISPATCHER_CONTEXT");

struct ScopeTable
{
  uint32_t Count;
  struct
  {
    uint32_t BeginAddress;
    uint32_t EndAddress;
    uint32_t HandlerAddress;                // A filter, EXCEPTION_EXECUTE_HANDLER or a termination handler
    uint32_t JumpTarget;                    // The __except block, 0 for a termination handler
  } ScopeRecord[];
};

// _JUMP_BUFFER of MSVC, the parameter of STATUS_LONGJUMP

struct JumpBuffer
{
  uint64_t Frame, Rbx, Rsp, Rbp, Rsi, Rdi, R12, R13, R14, R15, Rip;
  uint32_t MxCsr;
  uint16_t FpCsr;
  uint16_t Spare;
  struct M128 Xmm[10];                      // XMM6..XMM15
};

_Static_assert(offsetof(struct JumpBuffer, Xmm) == 0x60, "_JUMP_BUFFER");

typedef int32_t (LIBRARY_ABI *ExceptionFilter)(struct ExceptionPointers* pointers, uint64_t frame);
typedef void (LIBRARY_ABI *TerminationHandler)(uint8_t abnormal, uint64_t frame);
typedef uint64_t (LIBRARY_ABI *ConsolidateCallback)(struct ExceptionRecord* record);
typedef int32_t (LIBRARY_ABI *TopLevelFilter)(struct ExceptionPointers* pointers);
typedef void (LIBRARY_ABI *UnwindFunction)(uint64_t frame, uint64_t target, struct ExceptionRecord* record, uint64_t value, struct Context* context, void* history);

// A dispatch (phase 1, origin is the context of the raise) or an unwind (phase 2, origin is NULL) while it calls a
// handler: the stub of the call keeps it in its frame, Active lists them innermost first

struct Dispatch
{
  struct DispatcherContext context;         // Given to the handler
  struct Context* origin;                   //
  struct Dispatch* outer;                   // The next one up the stack
};

static __thread struct Dispatch* Active = NULL;

// A guard of TryLibraryCall(): the context of its entry, where an exception that reaches it lands. Guards lists them
// innermost first

struct Guard
{
  struct Context context;                   // Captured at the entry
  struct LibraryException* exception;       // Gets the record
  uint8_t* block;                           // TEB and its stack at the entry, given back at the landing
  uint64_t base;                            //
  uint64_t limit;                           //
  struct Guard* outer;                      // The next one up the stack
  int destruction;                          // 1: the object of a C++ exception of MSVC it takes is destroyed
};

static __thread struct Guard* Guards = NULL;

// The frame of FilterUnhandledException() while it calls the filter of SetUnhandledExceptionFilter(), 0 when none. A
// position, not a flag: a filter left by longjmp() of the host is over once an exception is raised or a context is
// restored above it

static __thread uint64_t Unhandling = 0;

// Stubs, CONTEXT is captured at the entry: the context of the caller, as it is after the return.
// RaiseException(), RtlRaiseException(), RtlUnwindEx() and RtlUnwind() leave the frame of the caller to the dispatcher
// (they never return, ExceptionContinueExecution restores the context), RtlCaptureContext() returns to it

void RaiseLibraryException() __attribute__((visibility("hidden")));
void RaiseLibraryRecord() __attribute__((visibility("hidden")));
void LIBRARY_ABI UnwindLibraryFrames(uint64_t frame, uint64_t target, struct ExceptionRecord* record, uint64_t value, struct Context* context, void* history) __attribute__((visibility("hidden")));
void UnwindShortLibraryFrames() __attribute__((visibility("hidden")));
void CaptureLibraryContext() __attribute__((visibility("hidden")));
int CaptureLibraryGuard(struct Context* context) __attribute__((visibility("hidden"), returns_twice));
void RestoreLibraryContext(struct Context* context) __attribute__((visibility("hidden"), noreturn));
uint32_t CallLibraryHandler(struct ExceptionRecord* record, uint64_t frame, struct Context* context, struct DispatcherContext* dispatch, ExceptionRoutine handler, struct Dispatch* owner) __attribute__((visibility("hidden")));
uint64_t CallLibraryConsolidation(struct Context* context, ConsolidateCallback callback, struct ExceptionRecord* record) __attribute__((visibility("hidden")));
void RaiseLibraryFault() __attribute__((visibility("hidden")));
void RestoreLibraryFrame(ucontext_t* frame) __attribute__((visibility("hidden"), noreturn));
void CallForeignHandler(uintptr_t function, int number, siginfo_t* information, ucontext_t* frame, uint64_t stack) __attribute__((visibility("hidden")));
extern const uint8_t ReturnFromLibraryHandler[] __attribute__((visibility("hidden")));
extern const uint8_t ReturnFromLibraryConsolidation[] __attribute__((visibility("hidden")));

#define CAPTURE(base)                                                                                              \
  "  movq %rax, 0x78(" base ")\n"                                                                                  \
  "  movq %rcx, 0x80(" base ")\n"                                                                                  \
  "  movq %rdx, 0x88(" base ")\n"                                                                                  \
  "  movq %rbx, 0x90(" base ")\n"                                                                                  \
  "  movq %rbp, 0xa0(" base ")\n"                                                                                  \
  "  movq %rsi, 0xa8(" base ")\n"                                                                                  \
  "  movq %rdi, 0xb0(" base ")\n"                                                                                  \
  "  movq %r8, 0xb8(" base ")\n"                                                                                   \
  "  movq %r9, 0xc0(" base ")\n"                                                                                   \
  "  movq %r10, 0xc8(" base ")\n"                                                                                  \
  "  movq %r11, 0xd0(" base ")\n"                                                                                  \
  "  movq %r12, 0xd8(" base ")\n"                                                                                  \
  "  movq %r13, 0xe0(" base ")\n"                                                                                  \
  "  movq %r14, 0xe8(" base ")\n"                                                                                  \
  "  movq %r15, 0xf0(" base ")\n"                                                                                  \
  "  movw %cs, 0x38(" base ")\n"                                                                                   \
  "  movw %ds, 0x3a(" base ")\n"                                                                                   \
  "  movw %es, 0x3c(" base ")\n"                                                                                   \
  "  movw %fs, 0x3e(" base ")\n"                                                                                   \
  "  movw %gs, 0x40(" base ")\n"                                                                                   \
  "  movw %ss, 0x42(" base ")\n"                                                                                   \
  "  stmxcsr 0x34(" base ")\n"                                                                                     \
  "  fxsave 0x100(" base ")\n"                                                                                     \
  "  movl $0x10000f, 0x30(" base ")\n"   /* CONTEXT_FULL | CONTEXT_SEGMENTS */

// An entry of Windows code (ms_abi) that keeps CONTEXT in its frame (0x4d8 bytes, the CONTEXT at RSP is aligned) and
// calls function(context, rcx, rdx, r8, r9, [stack + 0x28]) of System V, which never returns

#define ENTRY(name, function)                                                                                      \
  ".p2align 4\n"                                                                                                   \
  ".globl " name "\n"                                                                                              \
  ".hidden " name "\n"                                                                                             \
  ".type " name ", @function\n"                                                                                    \
  name ":\n"                                                                                                       \
  ".cfi_startproc\n"                                                                                               \
  "  subq $0x4d8, %rsp\n"                                                                                          \
  ".cfi_adjust_cfa_offset 0x4d8\n"                                                                                 \
  CAPTURE("%rsp")                                                                                                  \
  "  pushfq\n"                                                                                                     \
  ".cfi_adjust_cfa_offset 8\n"                                                                                     \
  "  popq %rax\n"                                                                                                  \
  ".cfi_adjust_cfa_offset -8\n"                                                                                    \
  "  movl %eax, 0x44(%rsp)\n"                                                                                      \
  "  leaq 0x4e0(%rsp), %rax\n"                                                                                     \
  "  movq %rax, 0x98(%rsp)\n"                                                                                      \
  "  movq 0x4d8(%rsp), %rax\n"                                                                                     \
  "  movq %rax, 0xf8(%rsp)\n"                                                                                      \
  "  movq %rsp, %rdi\n"                                                                                            \
  "  movq %rcx, %rsi\n"                                                                                            \
  "  movq %r8, %rcx\n"                                                                                             \
  "  movq %r9, %r8\n"                                                                                              \
  "  movq 0x508(%rsp), %r9\n"                                                                                      \
  "  callq " function "\n"                                                                                         \
  "  ud2\n"                                                                                                        \
  ".cfi_endproc\n"                                                                                                 \
  ".size " name ", . - " name "\n"

static void RaiseFromContext(struct Context* context, uint64_t code, uint64_t flags, uint64_t count, const uint64_t* arguments) __attribute__((used, noinline, noreturn));
static void RaiseRecordFromContext(struct Context* context, struct ExceptionRecord* record) __attribute__((used, noinline, noreturn));
static void UnwindFromContext(struct Context* context, uint64_t frame, uint64_t target, struct ExceptionRecord* record, uint64_t value, void* history) __attribute__((used, noinline, noreturn));
static void UnwindShortFromContext(struct Context* context, uint64_t frame, uint64_t target, struct ExceptionRecord* record, uint64_t value) __attribute__((used, noinline, noreturn));

__asm__
(
  ".pushsection .text\n"

  ENTRY("RaiseLibraryException", "RaiseFromContext")
  ENTRY("RaiseLibraryRecord", "RaiseRecordFromContext")
  ENTRY("UnwindLibraryFrames", "UnwindFromContext")
  ENTRY("UnwindShortLibraryFrames", "UnwindShortFromContext")

  // RtlCaptureContext(rcx), the CONTEXT has to be aligned (FXSAVE)

  ".p2align 4\n"
  ".globl CaptureLibraryContext\n"
  ".hidden CaptureLibraryContext\n"
  ".type CaptureLibraryContext, @function\n"
  "CaptureLibraryContext:\n"
  ".cfi_startproc\n"
  CAPTURE("%rcx")
  "  pushfq\n"
  ".cfi_adjust_cfa_offset 8\n"
  "  popq %rax\n"
  ".cfi_adjust_cfa_offset -8\n"
  "  movl %eax, 0x44(%rcx)\n"
  "  leaq 8(%rsp), %rax\n"
  "  movq %rax, 0x98(%rcx)\n"
  "  movq (%rsp), %rax\n"
  "  movq %rax, 0xf8(%rcx)\n"
  "  retq\n"
  ".cfi_endproc\n"
  ".size CaptureLibraryContext, . - CaptureLibraryContext\n"

  // CaptureLibraryGuard(rdi) of System V, for TryLibraryCall(): the context of the caller as after the return and 0,
  // an exception lands there again with 1 in RAX

  ".p2align 4\n"
  ".globl CaptureLibraryGuard\n"
  ".hidden CaptureLibraryGuard\n"
  ".type CaptureLibraryGuard, @function\n"
  "CaptureLibraryGuard:\n"
  ".cfi_startproc\n"
  CAPTURE("%rdi")
  "  pushfq\n"
  ".cfi_adjust_cfa_offset 8\n"
  "  popq %rax\n"
  ".cfi_adjust_cfa_offset -8\n"
  "  movl %eax, 0x44(%rdi)\n"
  "  leaq 8(%rsp), %rax\n"
  "  movq %rax, 0x98(%rdi)\n"
  "  movq (%rsp), %rax\n"
  "  movq %rax, 0xf8(%rdi)\n"
  "  xorl %eax, %eax\n"
  "  retq\n"
  ".cfi_endproc\n"
  ".size CaptureLibraryGuard, . - CaptureLibraryGuard\n"

  // RaiseLibraryFault(rdi, rsi): where HandleLibrarySignal() sends the thread that faulted, on its stack below the
  // frame of the signal (rdi, its ucontext) and the siginfo (rsi): the x87 unit and MXCSR are cleared for the dispatch
  // (the frame has them), RaiseCapturedFault() raises the exception. Unwinders stop here

  ".p2align 4\n"
  ".globl RaiseLibraryFault\n"
  ".hidden RaiseLibraryFault\n"
  ".type RaiseLibraryFault, @function\n"
  "RaiseLibraryFault:\n"
  ".cfi_startproc\n"
  ".cfi_undefined %rip\n"
  "  fninit\n"
  "  pushq $0x1f80\n"
  "  ldmxcsr (%rsp)\n"
  "  popq %rax\n"
  "  callq RaiseCapturedFault\n"
  "  ud2\n"
  ".cfi_endproc\n"
  ".size RaiseLibraryFault, . - RaiseLibraryFault\n"

  // RestoreLibraryFrame(rdi): rt_sigreturn on the frame of a signal (rdi, its ucontext), the kernel restores all the
  // frame holds: the registers, the x87, SSE and extended state of XSAVE, the mask of signals, the alternate stack

  ".p2align 4\n"
  ".globl RestoreLibraryFrame\n"
  ".hidden RestoreLibraryFrame\n"
  ".type RestoreLibraryFrame, @function\n"
  "RestoreLibraryFrame:\n"
  ".cfi_startproc\n"
  ".cfi_undefined %rip\n"
  "  movq %rdi, %rsp\n"
  "  movl $15, %eax\n"
  "  syscall\n"
  "  ud2\n"
  ".cfi_endproc\n"
  ".size RestoreLibraryFrame, . - RestoreLibraryFrame\n"

  // CallForeignHandler(function, number, information, frame, stack): function(number, information, frame) as the kernel
  // calls a handler of a signal, with three arguments whatever SA_SIGINFO says, on stack (its top) unless it is 0

  ".p2align 4\n"
  ".globl CallForeignHandler\n"
  ".hidden CallForeignHandler\n"
  ".type CallForeignHandler, @function\n"
  "CallForeignHandler:\n"
  ".cfi_startproc\n"
  "  pushq %rbp\n"
  ".cfi_adjust_cfa_offset 8\n"
  ".cfi_rel_offset %rbp, 0\n"
  "  movq %rsp, %rbp\n"
  ".cfi_def_cfa_register %rbp\n"
  "  testq %r8, %r8\n"
  "  cmovzq %rsp, %r8\n"
  "  andq $-16, %r8\n"
  "  movq %r8, %rsp\n"
  "  movq %rdi, %rax\n"
  "  movl %esi, %edi\n"
  "  movq %rdx, %rsi\n"
  "  movq %rcx, %rdx\n"
  "  callq *%rax\n"
  "  leave\n"
  ".cfi_def_cfa %rsp, 8\n"
  "  retq\n"
  ".cfi_endproc\n"
  ".size CallForeignHandler, . - CallForeignHandler\n"

  // RestoreLibraryContext(rdi): the registers of the CONTEXT and a jump to its RIP. RIP, RDI and EFLAGS go below the
  // target RSP first, in its red zone, the frames there are gone (no red zone in Windows code, none in a caller of
  // RaiseException() in the host). The CONTEXT is read before RSP moves: below the new RSP a signal may overwrite it

  ".p2align 4\n"
  ".globl RestoreLibraryContext\n"
  ".hidden RestoreLibraryContext\n"
  ".type RestoreLibraryContext, @function\n"
  "RestoreLibraryContext:\n"
  ".cfi_startproc\n"
  ".cfi_undefined %rip\n"
  "  fxrstor 0x100(%rdi)\n"
  "  ldmxcsr 0x34(%rdi)\n"
  "  movq 0x98(%rdi), %rax\n"
  "  movl 0x44(%rdi), %ecx\n"
  "  movq %rcx, -8(%rax)\n"
  "  movq 0xb0(%rdi), %rcx\n"
  "  movq %rcx, -16(%rax)\n"
  "  movq 0xf8(%rdi), %rcx\n"
  "  movq %rcx, -24(%rax)\n"
  "  movq 0x78(%rdi), %rax\n"
  "  movq 0x80(%rdi), %rcx\n"
  "  movq 0x88(%rdi), %rdx\n"
  "  movq 0x90(%rdi), %rbx\n"
  "  movq 0xa0(%rdi), %rbp\n"
  "  movq 0xa8(%rdi), %rsi\n"
  "  movq 0xb8(%rdi), %r8\n"
  "  movq 0xc0(%rdi), %r9\n"
  "  movq 0xc8(%rdi), %r10\n"
  "  movq 0xd0(%rdi), %r11\n"
  "  movq 0xd8(%rdi), %r12\n"
  "  movq 0xe0(%rdi), %r13\n"
  "  movq 0xe8(%rdi), %r14\n"
  "  movq 0xf0(%rdi), %r15\n"
  "  movq 0x98(%rdi), %rsp\n"
  "  movq -16(%rsp), %rdi\n"
  "  leaq -8(%rsp), %rsp\n"
  "  popfq\n"
  "  jmpq *-24(%rsp)\n"
  ".cfi_endproc\n"
  ".size RestoreLibraryContext, . - RestoreLibraryContext\n"

  // CallLibraryHandler(record, frame, context, dispatch, handler, owner): handler(record, frame, context, dispatch) of
  // Windows, the owner (struct Dispatch) is at [rsp + 0x28] when the handler returns to ReturnFromLibraryHandler

  ".p2align 4\n"
  ".globl CallLibraryHandler\n"
  ".hidden CallLibraryHandler\n"
  ".type CallLibraryHandler, @function\n"
  "CallLibraryHandler:\n"
  ".cfi_startproc\n"
  "  pushq %rbp\n"
  ".cfi_adjust_cfa_offset 8\n"
  ".cfi_rel_offset %rbp, 0\n"
  "  movq %rsp, %rbp\n"
  ".cfi_def_cfa_register %rbp\n"
  "  pushq %r9\n"
  "  subq $0x28, %rsp\n"
  "  movq %r8, %rax\n"
  "  movq %rcx, %r9\n"
  "  movq %rdx, %r8\n"
  "  movq %rsi, %rdx\n"
  "  movq %rdi, %rcx\n"
  "  callq *%rax\n"
  ".globl ReturnFromLibraryHandler\n"
  ".hidden ReturnFromLibraryHandler\n"
  "ReturnFromLibraryHandler:\n"
  "  movq %rbp, %rsp\n"
  ".cfi_def_cfa_register %rsp\n"
  "  popq %rbp\n"
  ".cfi_adjust_cfa_offset -8\n"
  ".cfi_restore %rbp\n"
  "  retq\n"
  ".cfi_endproc\n"
  ".size CallLibraryHandler, . - CallLibraryHandler\n"

  // CallLibraryConsolidation(context, callback, record): callback(record) of Windows, the target CONTEXT of the unwind
  // is at [rsp + 0x28] when the callback returns to ReturnFromLibraryConsolidation

  ".p2align 4\n"
  ".globl CallLibraryConsolidation\n"
  ".hidden CallLibraryConsolidation\n"
  ".type CallLibraryConsolidation, @function\n"
  "CallLibraryConsolidation:\n"
  ".cfi_startproc\n"
  "  pushq %rbp\n"
  ".cfi_adjust_cfa_offset 8\n"
  ".cfi_rel_offset %rbp, 0\n"
  "  movq %rsp, %rbp\n"
  ".cfi_def_cfa_register %rbp\n"
  "  pushq %rdi\n"
  "  subq $0x28, %rsp\n"
  "  movq %rdx, %rcx\n"
  "  callq *%rsi\n"
  ".globl ReturnFromLibraryConsolidation\n"
  ".hidden ReturnFromLibraryConsolidation\n"
  "ReturnFromLibraryConsolidation:\n"
  "  movq %rbp, %rsp\n"
  ".cfi_def_cfa_register %rsp\n"
  "  popq %rbp\n"
  ".cfi_adjust_cfa_offset -8\n"
  ".cfi_restore %rbp\n"
  "  retq\n"
  ".cfi_endproc\n"
  ".size CallLibraryConsolidation, . - CallLibraryConsolidation\n"

  ".popsection\n"
);

#undef CAPTURE
#undef ENTRY

// Unwind information

static const uint8_t SlotCounts[] =
{
  1,  // UWOP_PUSH_NONVOL
  2,  // UWOP_ALLOC_LARGE, 3 with OpInfo 1
  1,  // UWOP_ALLOC_SMALL
  1,  // UWOP_SET_FPREG
  2,  // UWOP_SAVE_NONVOL
  3,  // UWOP_SAVE_NONVOL_FAR
  2,  // UWOP_EPILOG (version 2), UWOP_SAVE_XMM of version 1
  3,  // UWOP_SPARE_CODE, UWOP_SAVE_XMM_FAR of version 1
  2,  // UWOP_SAVE_XMM128
  3,  // UWOP_SAVE_XMM128_FAR
  1   // UWOP_PUSH_MACHFRAME
};

// Slots of the code at index, 0 when the code is unknown or runs past the array

static int GetCodeSize(const uint8_t* codes, uint32_t index, uint32_t count)
{
  uint8_t code = codes[2 * index + 1] & 15;
  uint8_t info = codes[2 * index + 1] >> 4;
  int size;

  if (code > UWOP_PUSH_MACHFRAME)
    return 0;

  size = SlotCounts[code] + ((code == UWOP_ALLOC_LARGE) && (info != 0));
  return ((index + size) <= count) ? size : 0;
}

// The exception directory of a mapped image, sorted by BeginAddress

static const struct RuntimeFunction* GetFunctionTable(uint64_t base, uint32_t* count)
{
  const uint8_t* optional = (const uint8_t*)base + READ32(base + 0x3c) + 24;
  uint32_t size    = READ32(optional + 56);
  uint32_t address = READ32(optional + 112 + 3 * 8);
  uint32_t length  = READ32(optional + 112 + 3 * 8 + 4);

  *count = 0;

  if ((READ32(optional + 108) <= 3) ||
      (address == 0) ||
      (address > size) ||
      (length > (size - address)))
    return NULL;

  *count = length / sizeof(struct RuntimeFunction);
  return (const struct RuntimeFunction*)(base + address);
}

static const struct RuntimeFunction* LookupFunction(uint64_t base, uint64_t address)
{
  const struct RuntimeFunction* table;
  const struct RuntimeFunction* function;
  uint32_t count, low, high, middle;
  uint64_t offset;

  table  = GetFunctionTable(base, &count);
  offset = address - base;
  low    = 0;
  high   = count;

  while (low < high)
  {
    middle = low + (high - low) / 2;

    if (offset < table[middle].BeginAddress)
    {
      high = middle;
      continue;
    }

    if (offset >= table[middle].EndAddress)
    {
      low = middle + 1;
      continue;
    }

    // An indirect entry refers to the one that describes the code
    function = table + middle;
    if (function->UnwindData & RUNTIME_FUNCTION_INDIRECT)
      function = (const struct RuntimeFunction*)(base + function->UnwindData - 1);

    return function;
  }

  return NULL;
}

// The entry at the end of the chain: the function a fragment belongs to

static const struct RuntimeFunction* GetPrimaryFunction(uint64_t base, const struct RuntimeFunction* function)
{
  const uint8_t* information;
  int depth;

  for (depth = 0; (function != NULL) && (depth < CHAIN_DEPTH); depth ++)
  {
    information = (const uint8_t*)(base + function->UnwindData);

    if (((information[0] >> 3) & UNW_FLAG_CHAININFO) == 0)
      return function;

    function = (const struct RuntimeFunction*)(information + 4 + 2 * ((information[2] + 1) & ~1));
  }

  return NULL;
}

// add rsp, imm8 | add rsp, imm32 | lea rsp, [frame register + disp8 | disp32], the first instruction of an epilogue:
// its length, 0 when there is none

static int MatchRelease(const uint8_t* code, uint8_t frame)
{
  int index;

  if ((code[0] == 0x48) && (code[1] == 0x83) && (code[2] == 0xc4))
    return 4;

  if ((code[0] == 0x48) && (code[1] == 0x81) && (code[2] == 0xc4))
    return 7;

  if (((code[0] & 0xfe) == 0x48) && (code[1] == 0x8d) &&
      (frame != 0) && ((((code[0] & 1) << 3) | (code[2] & 7)) == frame))
  {
    index = ((code[2] & 7) == 4);  // R12 needs a SIB byte

    if ((code[2] & 0xf8) == 0x60)
      return 4 + index;
    if ((code[2] & 0xf8) == 0xa0)
      return 7 + index;
  }

  return 0;
}

// The rules of RtlVirtualUnwind(): a release of the frame, pops, then ret, a jump out of the function (to another
// function or to its own start: a tail call), jmp [rip + disp32] or rex.w jmp indirect (a tail call through a pointer)

static int IsEpilogue(uint64_t base, uint64_t address, const struct RuntimeFunction* function, const uint8_t* information)
{
  const struct RuntimeFunction* primary;
  const uint8_t* code;
  int64_t target;

  code  = (const uint8_t*)address;
  code += MatchRelease(code, information[3] & 15);

  for (;;)
  {
    if ((code[0] & 0xf8) == 0x58)
    {
      code += 1;
      continue;
    }

    if (((code[0] & 0xf0) == 0x40) && ((code[1] & 0xf8) == 0x58))
    {
      code += 2;
      continue;
    }

    break;
  }

  if ((code[0] == 0xc3) ||
      (code[0] == 0xc2) ||
      ((code[0] == 0xf3) && (code[1] == 0xc3)))
    return 1;

  if ((code[0] == 0xeb) || (code[0] == 0xe9))
  {
    target  = (int64_t)((uint64_t)code - base);
    target += (code[0] == 0xeb) ? 2 + (int8_t)code[1] : 5 + (int32_t)READ32(code + 1);

    if ((target < function->BeginAddress) || (target >= function->EndAddress))
    {
      // Another fragment of the same function is not a tail call, unless it is its start
      primary = GetPrimaryFunction(base, function);
      return (primary == NULL) ||
             (GetPrimaryFunction(base, LookupFunction(base, base + target)) != primary) ||
             (target == primary->BeginAddress);
    }

    return (target == function->BeginAddress) && (((information[0] >> 3) & UNW_FLAG_CHAININFO) == 0);
  }

  return ((code[0] == 0xff) && (code[1] == 0x25)) ||
         (((code[0] & 0xf8) == 0x48) && (code[1] == 0xff) && ((code[2] & 0x38) == 0x20));
}

static void RestoreInteger(struct Context* context, struct ContextPointers* pointers, uint8_t number, uint64_t address)
{
  context->Integer[number] = READ64(address);

  if (pointers != NULL)
    pointers->Integer[number] = (uint64_t*)address;
}

static void RestoreFloating(struct Context* context, struct ContextPointers* pointers, uint8_t number, uint64_t address)
{
  memcpy(context->Xmm + number, (const void*)address, sizeof(struct M128));

  if (pointers != NULL)
    pointers->Floating[number] = (struct M128*)address;
}

// Runs the rest of the epilogue that starts at address

static void UnwindEpilogue(uint64_t address, struct Context* context, struct ContextPointers* pointers, uint8_t frame)
{
  const uint8_t* code = (const uint8_t*)address;
  int length = MatchRelease(code, frame);
  int index;

  if ((length != 0) && (code[1] == 0x8d))
  {
    index = ((code[2] & 7) == 4);
    context->Rsp = context->Integer[frame] + (((code[2] & 0xf8) == 0x60) ? (int8_t)code[3 + index] : (int32_t)READ32(code + 3 + index));
  }
  else if (length == 4)
    context->Rsp += (int8_t)code[3];
  else if (length == 7)
    context->Rsp += (int32_t)READ32(code + 3);

  code += length;

  for (;;)
  {
    if ((code[0] & 0xf8) == 0x58)
    {
      RestoreInteger(context, pointers, code[0] & 7, context->Rsp);
      context->Rsp += 8;
      code += 1;
      continue;
    }

    if (((code[0] & 0xf0) == 0x40) && ((code[1] & 0xf8) == 0x58))
    {
      RestoreInteger(context, pointers, ((code[0] & 1) << 3) | (code[1] & 7), context->Rsp);
      context->Rsp += 8;
      code += 2;
      continue;
    }

    break;
  }

  // ret, or a jump that ends the function: a return as well
  context->Rip  = READ64(context->Rsp);
  context->Rsp += 8;
}

// Undoes the operations of the prolog done before address, through the chain. Saves are relative to frame, the
// establisher frame. Returns the primary entry, NULL when the information is broken

static const struct RuntimeFunction* UnwindPrologue(uint64_t base, uint64_t address, uint64_t frame, const struct RuntimeFunction* function, struct Context* context, struct ContextPointers* pointers)
{
  const uint8_t* information;
  const uint8_t* codes;
  uint32_t offset, index, count;
  uint64_t location;
  uint8_t code, info;
  int depth, size, machine;

  machine = 0;

  for (depth = 0; depth < CHAIN_DEPTH; depth ++)
  {
    information = (const uint8_t*)(base + function->UnwindData);
    codes       = information + 4;
    count       = information[2];
    offset      = (uint32_t)(address - base - function->BeginAddress);

    if (((information[0] & 7) != 1) && ((information[0] & 7) != 2))
      return NULL;

    for (index = 0; index < count; index += size)
    {
      if ((size = GetCodeSize(codes, index, count)) == 0)
        return NULL;

      code = codes[2 * index + 1] & 15;
      info = codes[2 * index + 1] >> 4;

      // Not done yet at address, or a description of epilogues (version 2)
      if ((offset < codes[2 * index]) ||
          (code == UWOP_EPILOG) ||
          (code == UWOP_SPARE_CODE))
        continue;

      switch (code)
      {
        case UWOP_PUSH_NONVOL:
          RestoreInteger(context, pointers, info, context->Rsp);
          context->Rsp += 8;
          break;

        case UWOP_ALLOC_LARGE:
          context->Rsp += (info == 0) ? READ16(codes + 2 * index + 2) * 8 : READ32(codes + 2 * index + 2);
          break;

        case UWOP_ALLOC_SMALL:
          context->Rsp += info * 8 + 8;
          break;

        case UWOP_SET_FPREG:
          context->Rsp = context->Integer[information[3] & 15] - (information[3] >> 4) * 16;
          break;

        case UWOP_SAVE_NONVOL:
          RestoreInteger(context, pointers, info, frame + READ16(codes + 2 * index + 2) * 8);
          break;

        case UWOP_SAVE_NONVOL_FAR:
          RestoreInteger(context, pointers, info, frame + READ32(codes + 2 * index + 2));
          break;

        case UWOP_SAVE_XMM128:
          RestoreFloating(context, pointers, info, frame + READ16(codes + 2 * index + 2) * 16);
          break;

        case UWOP_SAVE_XMM128_FAR:
          RestoreFloating(context, pointers, info, frame + READ32(codes + 2 * index + 2));
          break;

        case UWOP_PUSH_MACHFRAME:
          // An interrupt frame: RIP, CS, EFLAGS, RSP, SS, after an error code when OpInfo is 1
          location     = context->Rsp + 8 * (info != 0);
          context->Rip = READ64(location);
          context->Rsp = READ64(location + 24);
          machine      = 1;
          break;
      }
    }

    if (((information[0] >> 3) & UNW_FLAG_CHAININFO) == 0)
      break;

    function = (const struct RuntimeFunction*)(codes + 2 * ((count + 1) & ~1));
  }

  if (depth == CHAIN_DEPTH)
    return NULL;

  if (machine == 0)
  {
    context->Rip  = READ64(context->Rsp);
    context->Rsp += 8;
  }

  return function;
}

// RtlVirtualUnwind(): the frame of address in function is unwound in context, handler is the language handler of
// the given type (UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER) when address is past the prolog and not in an epilogue.
// Returns 0, -1 when the unwind information is broken

static int UnwindFrame(uint32_t type, uint64_t base, uint64_t address, const struct RuntimeFunction* function, struct Context* context, void** data, uint64_t* frame, struct ContextPointers* pointers, ExceptionRoutine* handler)
{
  const uint8_t* information;
  const uint8_t* codes;
  uint32_t offset, index;
  uint8_t number;
  int size, set;

  information = (const uint8_t*)(base + function->UnwindData);
  codes       = information + 4;
  offset      = (uint32_t)(address - base - function->BeginAddress);
  number   = information[3] & 15;
  *handler    = NULL;

  if (((information[0] & 7) != 1) && ((information[0] & 7) != 2))
    return -1;

  // The establisher frame: RSP after the prolog, or the frame register less its offset, once the prolog set it

  *frame = context->Rsp;

  if (number != 0)
  {
    set = (offset >= information[1]) || ((information[0] >> 3) & UNW_FLAG_CHAININFO);

    for (index = 0; (set == 0) && (index < information[2]); index += size)
    {
      if ((size = GetCodeSize(codes, index, information[2])) == 0)
        return -1;

      if ((codes[2 * index + 1] & 15) == UWOP_SET_FPREG)
      {
        set = (offset >= codes[2 * index]);
        break;
      }
    }

    if (set != 0)
      *frame = context->Integer[number] - (information[3] >> 4) * 16;
  }

  if (IsEpilogue(base, address, function, information))
  {
    UnwindEpilogue(address, context, pointers, number);
    return 0;
  }

  if ((function = UnwindPrologue(base, address, *frame, function, context, pointers)) == NULL)
    return -1;

  information = (const uint8_t*)(base + function->UnwindData);
  offset      = (uint32_t)(address - base - function->BeginAddress);

  if ((offset >= information[1]) &&
      ((information[0] >> 3) & type))
  {
    codes    = information + 4 + 2 * ((information[2] + 1) & ~1);
    *data    = (void*)(codes + 4);
    *handler = (ExceptionRoutine)(base + READ32(codes));
  }

  return 0;
}

// The walk

#define STEP_FRAME        0   // A frame of a PE image, unwound
#define STEP_DISPATCH     1   // The stub that calls a handler of a dispatch or an unwind, reference is its struct Dispatch
#define STEP_CONSOLIDATE  2   // The stub of a consolidation, reference is the CONTEXT of the target frame
#define STEP_HOST         3   // A frame of the host outside of handlers: the end of the stack of Windows code
#define STEP_BROKEN       4   // The stack pointer is out of the stack of the thread, or unwind information is broken
#define STEP_GUARD        5   // A frame of the host under TryLibraryCall(), reference is its struct Guard

static int IsOnStack(uint64_t address)
{
  uint8_t* block = GetLibraryTEB();

  return ((address & 7) == 0) &&
         ((block == NULL) ||
          ((address >= READ64(block + LIBRARY_TEB_STACK_LIMIT)) &&
           (address <  READ64(block + LIBRARY_TEB_STACK_BASE))));
}

// The innermost handler running above position, in a frame of the host the walk goes on from there

static struct Dispatch* FindDispatch(uint64_t position)
{
  struct Dispatch* dispatch;

  for (dispatch = Active; (dispatch != NULL) && ((uint64_t)dispatch <= position); dispatch = dispatch->outer);

  return dispatch;
}

// The innermost guard above position

static struct Guard* FindGuard(uint64_t position)
{
  struct Guard* guard;

  for (guard = Guards; (guard != NULL) && ((uint64_t)guard <= position); guard = guard->outer);

  return guard;
}

// Unwinds the frame of context into the context of its caller and describes it in dispatch

static int Step(uint32_t type, struct Context* context, struct DispatcherContext* dispatch, void** reference)
{
  const struct RuntimeFunction* function;
  struct Dispatch* running;
  ExceptionRoutine handler;
  struct Guard* guard;
  struct Module* image;
  uint64_t address;

  address = context->Rip;

  dispatch->ControlPc        = address;
  dispatch->ImageBase        = 0;
  dispatch->FunctionEntry    = NULL;
  dispatch->EstablisherFrame = context->Rsp;
  dispatch->LanguageHandler  = NULL;
  dispatch->HandlerData      = NULL;
  dispatch->ScopeIndex       = 0;

  if (!IsOnStack(context->Rsp))
    return STEP_BROKEN;

  if (address == (uint64_t)ReturnFromLibraryHandler)
  {
    *reference = (void*)READ64(context->Rsp + 0x28);
    return STEP_DISPATCH;
  }

  if (address == (uint64_t)ReturnFromLibraryConsolidation)
  {
    *reference = (void*)READ64(context->Rsp + 0x28);
    return STEP_CONSOLIDATE;
  }

  if ((image = GetLibraryByAddress((void*)address)) == NULL)
  {
    // The innermost of the handlers running and the guards above the frame (stacks of the loader lie below the stack
    // of the thread, deeper is lower there too)
    running = FindDispatch(context->Rsp);
    guard   = FindGuard(context->Rsp);

    if ((guard != NULL) &&
        ((running == NULL) || ((uint64_t)guard < (uint64_t)running)))
    {
      *reference = guard;
      return STEP_GUARD;
    }

    *reference = running;
    return (running != NULL) ? STEP_DISPATCH : STEP_HOST;
  }

  dispatch->ImageBase = (uint64_t)image->base;

  if ((function = LookupFunction(dispatch->ImageBase, address)) == NULL)
  {
    // A leaf, the return address is at the top of the stack
    context->Rip  = READ64(context->Rsp);
    context->Rsp += 8;
    return STEP_FRAME;
  }

  dispatch->FunctionEntry = function;

  if (UnwindFrame(type, dispatch->ImageBase, address, function, context, &dispatch->HandlerData, &dispatch->EstablisherFrame, NULL, &handler) < 0)
    return STEP_BROKEN;

  dispatch->LanguageHandler = handler;
  return IsOnStack(dispatch->EstablisherFrame) ? STEP_FRAME : STEP_BROKEN;
}

// Takes over the frame whose handler outer was calling: dispatch describes it (but TargetIp), own (when given) gets its
// context, caller the context of its caller. A collided unwind, as Windows does

static void Collide(struct DispatcherContext* dispatch, const struct DispatcherContext* outer, struct Context* own, struct Context* caller)
{
  struct DispatcherContext copy;
  ExceptionRoutine handler;
  uint64_t frame;
  void* data;

  copy          = *outer;
  copy.TargetIp = dispatch->TargetIp;
  *caller       = *outer->ContextRecord;
  *dispatch     = copy;

  if (own != NULL)
    *own = *caller;

  if ((copy.FunctionEntry == NULL) ||
      (UnwindFrame(UNW_FLAG_NHANDLER, copy.ImageBase, copy.ControlPc, copy.FunctionEntry, caller, &data, &frame, NULL, &handler) < 0))
  {
    caller->Rip  = READ64(caller->Rsp);
    caller->Rsp += 8;
  }
}

static uint32_t CallHandler(struct ExceptionRecord* record, struct Context* context, struct Dispatch* dispatch)
{
  uint32_t disposition;

  dispatch->outer = Active;
  Active          = dispatch;
  disposition     = CallLibraryHandler(record, dispatch->context.EstablisherFrame, context, &dispatch->context, dispatch->context.LanguageHandler, dispatch);
  Active          = dispatch->outer;

  return disposition;
}

static void ReportLibraryException(const struct ExceptionRecord* record, const char* reason)
{
  char name[256];

  if (GetLibraryAddressName(record->ExceptionAddress, name, sizeof(name)) < 0)
    snprintf(name, sizeof(name), "%p", record->ExceptionAddress);

  LibraryReport(LOG_CRIT, "PE image: exception 0x%08x at %s %s\n", record->ExceptionCode, name, reason);
}

static void __attribute__((noreturn)) Fail(const struct ExceptionRecord* record, const char* reason)
{
  char text[256];

  snprintf(text, sizeof(text), "%s, aborting", reason);
  ReportLibraryException(record, text);
  abort();
}

// Handlers and guards below the stack the thread goes on with are gone

static void DropLibraryFrames(uint64_t stack)
{
  while ((Active != NULL) &&
         ((uint64_t)Active < stack))
    Active = Active->outer;

  while ((Guards != NULL) &&
         ((uint64_t)Guards < stack))
    Guards = Guards->outer;

  if (Unhandling < stack)
    Unhandling = 0;
}

// RtlRestoreContext(): STATUS_LONGJUMP takes the registers from the jump buffer, STATUS_UNWIND_CONSOLIDATE calls the
// callback below the frames of the unwind for the address to continue at

static void __attribute__((noreturn)) Restore(struct Context* context, struct ExceptionRecord* record)
{
  struct JumpBuffer* buffer;

  if ((record != NULL) &&
      (record->ExceptionCode == STATUS_LONGJUMP) &&
      (record->NumberParameters >= 1))
  {
    buffer       = (struct JumpBuffer*)record->ExceptionInformation[0];
    context->Rbx = buffer->Rbx;
    context->Rsp = buffer->Rsp;
    context->Rbp = buffer->Rbp;
    context->Rsi = buffer->Rsi;
    context->Rdi = buffer->Rdi;
    context->R12 = buffer->R12;
    context->R13 = buffer->R13;
    context->R14 = buffer->R14;
    context->R15 = buffer->R15;
    context->Rip = buffer->Rip;

    memcpy(context->Xmm + 6, buffer->Xmm, 10 * sizeof(struct M128));
    memcpy(context->FltSave + 24, &buffer->MxCsr, sizeof(uint32_t));
    context->MxCsr       = buffer->MxCsr;
    context->ControlWord = buffer->FpCsr;
  }

  DropLibraryFrames(context->Rsp);

  if ((record != NULL) &&
      (record->ExceptionCode == STATUS_UNWIND_CONSOLIDATE) &&
      (record->NumberParameters >= 1))
    context->Rip = CallLibraryConsolidation(context, (ConsolidateCallback)record->ExceptionInformation[0], record);

  RestoreLibraryContext(context);
}

// Phase 1: handlers of the frames from the raise up, as RtlDispatchException() does

#define DISPATCH_CONTINUE         0
#define DISPATCH_UNHANDLED        1
#define DISPATCH_NONCONTINUABLE   2
#define DISPATCH_INVALID          3
#define DISPATCH_GUARDED          4

static int DispatchException(struct ExceptionRecord* record, struct Context* origin, struct Guard** guard)
{
  struct Dispatch dispatch;
  struct Context context;
  uint32_t disposition, flags;
  uint64_t nested;
  void* reference;
  int repeat;

  memset(&dispatch, 0, sizeof(struct Dispatch));

  dispatch.origin = origin;
  context         = *origin;
  flags           = record->ExceptionFlags & EXCEPTION_NONCONTINUABLE;
  nested          = 0;
  repeat          = 0;

  for (;;)
  {
    switch (repeat ? STEP_FRAME : Step(UNW_FLAG_EHANDLER, &context, &dispatch.context, &reference))
    {
      case STEP_HOST:
        record->ExceptionFlags = flags;
        return DISPATCH_UNHANDLED;

      case STEP_GUARD:
        // TryLibraryCall() of the host takes it
        record->ExceptionFlags = flags;
        *guard = (struct Guard*)reference;
        return DISPATCH_GUARDED;

      case STEP_BROKEN:
        record->ExceptionFlags = flags | EXCEPTION_STACK_INVALID;
        return DISPATCH_UNHANDLED;

      case STEP_CONSOLIDATE:
        context = *(struct Context*)reference;
        continue;

      case STEP_DISPATCH:
        if (((struct Dispatch*)reference)->origin != NULL)
        {
          // Raised by a handler of another exception: the search goes on from where that one was raised, frames up to
          // the one whose handler raised it see EXCEPTION_NESTED_CALL
          flags  |= EXCEPTION_NESTED_CALL;
          nested  = (nested > ((struct Dispatch*)reference)->context.EstablisherFrame) ? nested : ((struct Dispatch*)reference)->context.EstablisherFrame;
          context = *((struct Dispatch*)reference)->origin;
          continue;
        }

        // Raised by a handler of an unwind: the frames it unwound are gone, the search goes on from the frame whose
        // handler runs
        Collide(&dispatch.context, &((struct Dispatch*)reference)->context, NULL, &context);
        break;
    }

    repeat = 0;

    if (dispatch.context.LanguageHandler == NULL)
      continue;

    record->ExceptionFlags         = flags;
    dispatch.context.ContextRecord = &context;
    disposition                    = CallHandler(record, origin, &dispatch);
    flags                         |= record->ExceptionFlags & EXCEPTION_NONCONTINUABLE;
    record->ExceptionFlags         = flags;

    if (nested == dispatch.context.EstablisherFrame)
    {
      flags  &= ~EXCEPTION_NESTED_CALL;
      nested  = 0;
    }

    switch (disposition)
    {
      case ExceptionContinueExecution:
        return (flags & EXCEPTION_NONCONTINUABLE) ? DISPATCH_NONCONTINUABLE : DISPATCH_CONTINUE;

      case ExceptionContinueSearch:
        break;

      case ExceptionNestedException:
        flags  |= EXCEPTION_NESTED_CALL;
        nested  = (nested > dispatch.context.EstablisherFrame) ? nested : dispatch.context.EstablisherFrame;
        break;

      case ExceptionCollidedUnwind:
        // The handler put the dispatcher context of an unwind into ours
        Collide(&dispatch.context, &dispatch.context, NULL, &context);
        repeat = 1;
        break;

      default:
        return DISPATCH_INVALID;
    }
  }
}

struct Fault;

static void __attribute__((noreturn)) ResumeLibraryFault(struct Context* context, const struct Fault* fault);
static void __attribute__((noreturn)) ResendLibrarySignal(struct ExceptionRecord* record, const struct Fault* fault);

static void FilterUnhandledException(struct ExceptionRecord* record, struct Context* context, const struct Fault* fault)
{
  const struct LibraryImport* entry;
  struct ExceptionPointers pointers;
  int32_t result;

  // UnhandledExceptionFilter() of Kernel32.c calls the filter of SetUnhandledExceptionFilter()

  if ((Unhandling < (uint64_t)&pointers) &&
      ((record->ExceptionFlags & EXCEPTION_STACK_INVALID) == 0) &&
      ((entry = FindLibraryImport("KERNEL32.dll", "UnhandledExceptionFilter")) != NULL) &&
      (entry->function != NULL))
  {
    pointers.ExceptionRecord = record;
    pointers.ContextRecord   = context;

    Unhandling = (uint64_t)&pointers;
    result     = ((TopLevelFilter)entry->function)(&pointers);
    Unhandling = 0;

    if ((result == EXCEPTION_CONTINUE_EXECUTION) &&
        ((record->ExceptionFlags & EXCEPTION_NONCONTINUABLE) == 0))
    {
      if (fault != NULL)
        ResumeLibraryFault(context, fault);

      Restore(context, NULL);
    }
  }
}

// A guard of the host takes the exception: it gets the record, the frames from the raise are unwound up to it, and
// UnwindFromContext() lands there (STEP_GUARD) with 1 in RAX

static void TakeExceptionRecord(struct LibraryException* exception, const struct ExceptionRecord* record)
{
  exception->code    = record->ExceptionCode;
  exception->flags   = record->ExceptionFlags & EXCEPTION_NONCONTINUABLE;
  exception->address = record->ExceptionAddress;
  exception->count   = (record->NumberParameters < EXCEPTION_MAXIMUM_PARAMETERS) ? record->NumberParameters : EXCEPTION_MAXIMUM_PARAMETERS;

  memcpy(exception->information, record->ExceptionInformation, exception->count * sizeof(uint64_t));
}

// A C++ exception of MSVC, as _CxxThrowException() of vcruntime raises it: the magic number, the object thrown, its
// _ThrowInfo and the base of the image whose RVAs _ThrowInfo holds. The same for __CxxFrameHandler3 and 4

#define CXX_EXCEPTION_CODE       0xe06d7363
#define CXX_MAGIC_FIRST          0x19930520
#define CXX_MAGIC_LAST           0x19930522

struct CxxThrowInfo
{
  uint32_t attributes;
  int32_t destructor;       // RVAs
  int32_t forward;          //
  int32_t types;            // CatchableTypeArray: a count, then RVAs of CatchableType, the type thrown first
};

struct CxxCatchableType
{
  uint32_t properties;
  int32_t descriptor;       // RVA of the TypeDescriptor
  int32_t member;           // PMD: the displacement of the base in the object,
  int32_t table;            // the offset of the pointer to the table of virtual bases (-1 without one),
  int32_t entry;            // the offset of the displacement of the base in that table
  int32_t size;
  int32_t copy;
};

struct CxxTypeDescriptor
{
  const void* table;
  void* spare;
  char name[];              // Decorated: .?AVout_of_range@std@@
};

// Address of size bytes at an RVA inside the image, NULL outside of it

static const uint8_t* GetImageAddress(const struct Module* image, int64_t offset, size_t size)
{
  if ((offset >= 0) &&
      ((uint64_t)offset <= image->size) &&
      (size <= (image->size - (uint64_t)offset)))
    return image->base + offset;

  return NULL;
}

// A class or a structure outside templates as C++ writes it: .?AVout_of_range@std@@ is std::out_of_range. Other names
// stay decorated (.H is int)

static void UndecorateTypeName(const char* name, char* buffer, size_t size)
{
  static const char* const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_";

  const char* parts[16];
  const char* cursor;
  size_t position;
  size_t length;
  size_t count;
  int written;

  count = 0;

  if ((strncmp(name, ".?AV", 4) == 0) ||
      (strncmp(name, ".?AU", 4) == 0))
  {
    // The name, then the scopes it is in, each ended by @, all ended by @; a digit is a reference to an earlier name
    for (cursor = name + 4; (*cursor != '@') && (*cursor != '\0'); cursor += length + 1)
    {
      length = strspn(cursor, letters);

      if ((length == 0) ||
          (cursor[length] != '@') ||
          ((*cursor >= '0') && (*cursor <= '9')) ||
          (count == (sizeof(parts) / sizeof(parts[0]))))
      {
        count = 0;
        break;
      }

      parts[count ++] = cursor;
    }

    if ((count > 0) &&
        ((cursor[0] != '@') || (cursor[1] != '\0')))
      count = 0;
  }

  if (count == 0)
  {
    snprintf(buffer, size, "%s", name);
    return;
  }

  buffer[0] = '\0';
  position  = 0;

  while (count > 0)
  {
    count --;
    length  = strcspn(parts[count], "@");
    written = snprintf(buffer + position, size - position, "%s%.*s", (position == 0) ? "" : "::", (int)length, parts[count]);

    if ((written < 0) ||
        ((size_t)written >= (size - position)))
      break;

    position += (size_t)written;
  }
}

// The _ThrowInfo of a C++ exception of MSVC with an object, inside the image of the record, and that image; NULL for a
// rethrow (throw;), whose record has no object, and for exceptions that are not of C++ of MSVC

static const struct CxxThrowInfo* GetCxxThrowInfo(const struct ExceptionRecord* record, struct Module** image)
{
  const struct CxxThrowInfo* information;

  if ((record->ExceptionCode != CXX_EXCEPTION_CODE) ||
      (record->NumberParameters != 4) ||
      (record->ExceptionInformation[0] < CXX_MAGIC_FIRST) ||
      (record->ExceptionInformation[0] > CXX_MAGIC_LAST) ||
      (record->ExceptionInformation[1] == 0) ||
      ((*image = GetLibraryByAddress((void*)record->ExceptionInformation[2])) == NULL) ||
      ((uint64_t)(*image)->base != record->ExceptionInformation[3]))
    return NULL;

  information = (const struct CxxThrowInfo*)record->ExceptionInformation[2];

  if (GetImageAddress(*image, (const uint8_t*)information - (*image)->base, sizeof(struct CxxThrowInfo)) == NULL)
    return NULL;

  return information;
}

// The type, what() and the bytes of the object of a C++ exception of MSVC taken by a guard, read before the unwind: the
// object lies in the frame that threw it and is gone at the landing. Nothing is called in the DLL: what() of
// std::exception of the STL of MSVC is its _What (the pointer after the table of virtual functions), "Unknown
// exception" when NULL. Other exceptions leave them empty

static void DescribeCxxException(struct LibraryException* exception, const struct ExceptionRecord* record)
{
  const struct CxxTypeDescriptor* descriptor;
  const struct CxxCatchableType* type;
  const struct CxxThrowInfo* information;
  const uint8_t* object;
  const uint8_t* base;
  const int32_t* types;
  const char* text;
  struct Module* image;
  int32_t count;

  exception->type[0]    = '\0';
  exception->message[0] = '\0';
  exception->size       = 0;

  if (((information = GetCxxThrowInfo(record, &image)) == NULL) ||
      ((types = (const int32_t*)GetImageAddress(image, information->types, sizeof(int32_t))) == NULL) ||
      ((count = types[0]) <= 0) ||
      (GetImageAddress(image, information->types, ((size_t)count + 1) * sizeof(int32_t)) == NULL))
    return;

  object = (const uint8_t*)record->ExceptionInformation[1];

  for (int32_t index = 0; index < count; index ++)
  {
    if (((type = (const struct CxxCatchableType*)GetImageAddress(image, types[index + 1], sizeof(struct CxxCatchableType))) == NULL) ||
        ((descriptor = (const struct CxxTypeDescriptor*)GetImageAddress(image, type->descriptor, sizeof(struct CxxTypeDescriptor) + 1)) == NULL) ||
        (memchr(descriptor->name, '\0', (image->base + image->size) - (const uint8_t*)descriptor->name) == NULL))
      return;

    if (index == 0)
    {
      // The type thrown: its name and its body as it is before the destructor runs
      UndecorateTypeName(descriptor->name, exception->type, sizeof(exception->type));
      exception->size = (type->size > 0) ? (uint32_t)type->size : 0;
      memcpy(exception->object, object, (exception->size < sizeof(exception->object)) ? exception->size : sizeof(exception->object));
    }

    if (strcmp(descriptor->name, ".?AVexception@std@@") == 0)
    {
      // std::exception in the object: its displacement, through the table of virtual bases for a virtual one
      base = object + type->member;

      if (type->table >= 0)
        base += *(const int32_t*)(*(const uint8_t* const*)(object + type->table) + type->entry) + type->table;

      text = *(const char* const*)(base + sizeof(void*));
      snprintf(exception->message, sizeof(exception->message), "%s", (text != NULL) ? text : "Unknown exception");
      return;
    }
  }
}

typedef void (LIBRARY_ABI *CxxDestructor)(void* object);

static uintptr_t DestroyCxxObject(va_list arguments)
{
  CxxDestructor destructor = va_arg(arguments, CxxDestructor);
  void* object             = va_arg(arguments, void*);

  // The guard of this call, the innermost, keeps the object of an exception it takes: one the destructor throws of its
  // own type would otherwise be destroyed in turn, with no end
  Guards->destruction = 0;

  destructor(object);
  return 0;
}

// The object of a C++ exception of MSVC taken by a guard is destroyed as at the end of catch (...): once the frames
// are unwound, from below them (UnwindFromContext() at the guard), where the object is still in the frame that threw
// it. Nothing else would (__except of Windows leaves it), and what its destructor frees, as the copy of what() in
// std::exception, would leak with every exception. The destructor runs under a guard of its own: an exception it raises
// would otherwise land at the guard of the first one, which is landing. There it ends with the frames of the destructor
// unwound and is reported, and the first one goes on. A rethrow (throw;) has no object here

static void DestroyCxxException(const struct ExceptionRecord* record)
{
  const struct CxxThrowInfo* information;
  struct LibraryException failure;
  const uint8_t* destructor;
  struct Module* image;
  char name[256];

  if (((information = GetCxxThrowInfo(record, &image)) == NULL) ||
      (information->destructor == 0) ||
      ((destructor = GetImageAddress(image, information->destructor, 1)) == NULL))
    return;

  TryLibraryCall(&failure, DestroyCxxObject, (CxxDestructor)destructor, (void*)record->ExceptionInformation[1]);

  if (failure.code != 0)
  {
    if (GetLibraryAddressName(failure.address, name, sizeof(name)) < 0)
      snprintf(name, sizeof(name), "%p", failure.address);

    LibraryReport(LOG_WARNING, "PE image: exception 0x%08x at %s in the destructor of the object of a C++ exception taken by a guard, left\n", failure.code, name);
  }
}

static void __attribute__((noreturn)) Catch(struct ExceptionRecord* record, struct Context* origin, struct Guard* guard)
{
  TakeExceptionRecord(guard->exception, record);
  DescribeCxxException(guard->exception, record);
  UnwindFromContext(origin, (uint64_t)guard, guard->context.Rip, record, 1, NULL);
}

// fault is the frame of a fault of the processor (RaiseCapturedFault), NULL for an exception raised by code

static void __attribute__((noreturn)) Raise(struct ExceptionRecord* record, struct Context* origin, const struct Fault* fault)
{
  struct ExceptionRecord status;
  struct Context frames;
  struct Guard* guard;
  int result;

  // A filter of SetUnhandledExceptionFilter() below the raise is gone
  if (Unhandling < origin->Rsp)
    Unhandling = 0;

  // A handler may change the context to continue elsewhere, the frames stay as raised
  frames = *origin;
  result = DispatchException(record, origin, &guard);

  if ((result == DISPATCH_CONTINUE) &&
      (fault != NULL))
    ResumeLibraryFault(origin, fault);

  if (result == DISPATCH_CONTINUE)
    Restore(origin, NULL);

  if (result == DISPATCH_GUARDED)
    Catch(record, &frames, guard);

  if (result == DISPATCH_UNHANDLED)
  {
    FilterUnhandledException(record, origin, fault);

    if (fault != NULL)
      ResendLibrarySignal(record, fault);

    Fail(record, (record->ExceptionFlags & EXCEPTION_STACK_INVALID) ? "is not handled, the stack of Windows code is broken" : "is not handled");
  }

  // A noncontinuable exception continued or a handler that returned something else: Windows raises a new exception
  // from the dispatcher, its search goes through the frames of this one

  memset(&status, 0, sizeof(struct ExceptionRecord));

  status.ExceptionCode    = (result == DISPATCH_NONCONTINUABLE) ? STATUS_NONCONTINUABLE_EXCEPTION : STATUS_INVALID_DISPOSITION;
  status.ExceptionFlags   = EXCEPTION_NONCONTINUABLE;
  status.ExceptionRecord  = record;
  status.ExceptionAddress = record->ExceptionAddress;

  *origin = frames;
  Raise(&status, origin, fault);
}

static void RaiseFromContext(struct Context* context, uint64_t code, uint64_t flags, uint64_t count, const uint64_t* arguments)
{
  struct ExceptionRecord record;

  memset(&record, 0, sizeof(struct ExceptionRecord));

  record.ExceptionCode    = (uint32_t)code;
  record.ExceptionFlags   = (uint32_t)flags & EXCEPTION_NONCONTINUABLE;
  record.ExceptionAddress = (void*)context->Rip;

  if (arguments != NULL)
  {
    record.NumberParameters = ((uint32_t)count < EXCEPTION_MAXIMUM_PARAMETERS) ? (uint32_t)count : EXCEPTION_MAXIMUM_PARAMETERS;
    memcpy(record.ExceptionInformation, arguments, record.NumberParameters * sizeof(uint64_t));
  }

  Raise(&record, context, NULL);
}

static void RaiseRecordFromContext(struct Context* context, struct ExceptionRecord* record)
{
  record->ExceptionAddress = (void*)context->Rip;
  Raise(record, context, NULL);
}

// Faults of the processor (RegisterLibrarySignalHandler)
//
// HandleLibrarySignal() takes a fault inside a PE image and returns into RaiseLibraryFault() below the frame of the
// signal, which stays the state of the fault: the registers changed to get there are kept in its __reserved1 (the
// kernel neither writes nor reads it), a frame on the alternate stack is copied below the fault first, where no later
// signal overwrites it. So the handler touches no TLS (the first access after a dlopen() may allocate a block of
// dynamic TLS) and RaiseCapturedFault() builds the CONTEXT and the record out of the handler. A fault continued goes
// on by rt_sigreturn on its frame with the CONTEXT in it: the kernel restores the extended state of XSAVE (upper
// halves of YMM, AVX-512) the dispatch does not preserve. Faults outside of images, signals sent, machine checks of
// memory, signals of the kernel no fault raised and faults on a stack without room for the dispatch go to the action
// that was there before, as the kernel would deliver them; so does a fault nothing handles, from its frame after the
// dispatch. So do faults of a thread with a shadow stack of CET: the second rt_sigreturn and the unwinds would fail
// under it

#define FAULT_REDZONE      128          // Below the RSP of the fault, the frame of the signal is past it
#define FAULT_RESERVE      0x8000       // Room the dispatch needs below the frame: less, and the fault stays a signal
#define FAULT_FRAME        0x10000      // A larger frame on the alternate stack is not copied, the fault stays a signal
#define IMAGE_RANGES       256

#define TEB_SELF           0x0030       // NT_TIB.Self, the TEB at gs:[0x30]

#define FXSAVE_REGISTERS   416          // x87 and SSE in the FXSAVE area, the bytes past XMM15 are not registers
#define FXSAVE_MXCSR       24
#define FXSAVE_MXCSR_MASK  28
#define FXSAVE_MAGIC       464          // struct _fpx_sw_bytes of the kernel in the FXSAVE area: magic1, extended_size
#define FXSAVE_SIZE        468          //
#define XSAVE_MAGIC        0x46505853   // FP_XSTATE_MAGIC1: the extended state of XSAVE follows FXSAVE in the frame

#define TRAP_OVERFLOW      4            // Interrupt vectors of x86 (REG_TRAPNO), 4 by int 4
#define TRAP_SEGMENT       11           //
#define TRAP_STACK         12
#define TRAP_PROTECTION    13
#define TRAP_PAGE          14
#define TRAP_FLOAT         16
#define TRAP_ALIGNMENT     17
#define TRAP_SIMD          19
#define TRAP_VIRTUAL       20           // #VE, an exception of virtualization of a guest of TDX

#define FAST_FAIL_GATE     ((0x29 << 3) | 2)  // The error code of a protection fault at int 0x29 (__fastfail)

#ifndef SS_AUTODISARM
#define SS_AUTODISARM      (1U << 31)   // Linux 4.7, sigaltstack(2)
#endif

// A fault in dispatch: the frame of the signal, with the registers and the state of the fault, its siginfo, and errno
// as it was, which the dispatch changes

struct Fault
{
  ucontext_t* frame;
  siginfo_t* information;
  int error;
};

struct SignalHandler
{
  int number;
  int flags;                            // sa_flags and sa_mask of the action before HandleLibrarySignal()
  sigset_t mask;                        //
  _Atomic(uintptr_t) function;          // Its handler, SIG_DFL once SA_RESETHAND has taken it
};

static struct SignalHandler SignalHandlers[] = { { SIGSEGV }, { SIGBUS }, { SIGILL }, { SIGFPE } };

#define SIGNAL_HANDLERS    (sizeof(SignalHandlers) / sizeof(SignalHandlers[0]))

// Ranges of the loaded images for HandleLibrarySignal(), which cannot take the lock of the loader. TrackLibraryImage()
// writes a slot under that lock inside its sequence, odd while the slot changes; a reader takes a range only under an
// even sequence that is the same after it (a seqlock: a slot that another image took meanwhile is never mixed up). A
// slot in change is skipped, its image does not run yet or any more; a fault inside an image keeps it loaded

struct ImageRange
{
  _Atomic(uint64_t) sequence;
  _Atomic(uint64_t) base;
  _Atomic(uint64_t) limit;              // 0: the slot is free
};

static struct ImageRange ImageRanges[IMAGE_RANGES];

static void SetLibraryRange(struct ImageRange* range, uint64_t base, uint64_t limit)
{
  uint64_t sequence = atomic_load_explicit(&range->sequence, memory_order_relaxed);

  atomic_store_explicit(&range->sequence, sequence + 1, memory_order_relaxed);
  atomic_thread_fence(memory_order_release);
  atomic_store_explicit(&range->base, base, memory_order_relaxed);
  atomic_store_explicit(&range->limit, limit, memory_order_relaxed);
  atomic_store_explicit(&range->sequence, sequence + 2, memory_order_release);
}

static void TrackLibraryImage(int event, struct Module* image)
{
  uint64_t base = (uint64_t)image->base;
  int index;

  if (event == LIBRARY_EVENT_LOADED)
  {
    for (index = 0; index < IMAGE_RANGES; index ++)
      if (atomic_load_explicit(&ImageRanges[index].limit, memory_order_relaxed) == 0)
      {
        SetLibraryRange(&ImageRanges[index], base, base + image->size);
        return;
      }

    LibraryReport(LOG_WARNING, "PE image %s: more than %d images are loaded, its faults stay signals\n", image->name, IMAGE_RANGES);
  }

  if (event == LIBRARY_EVENT_UNLOADING)
  {
    for (index = 0; index < IMAGE_RANGES; index ++)
      if ((atomic_load_explicit(&ImageRanges[index].limit, memory_order_relaxed) != 0) &&
          (atomic_load_explicit(&ImageRanges[index].base, memory_order_relaxed) == base))
      {
        SetLibraryRange(&ImageRanges[index], 0, 0);
        return;
      }
  }
}

static struct LibraryObserver ImageTracker = { NULL, TrackLibraryImage };

static int FindLibraryRange(uint64_t address)
{
  uint64_t sequence;
  uint64_t limit;
  uint64_t base;
  int index;

  for (index = 0; index < IMAGE_RANGES; index ++)
  {
    sequence = atomic_load_explicit(&ImageRanges[index].sequence, memory_order_acquire);
    base     = atomic_load_explicit(&ImageRanges[index].base, memory_order_relaxed);
    limit    = atomic_load_explicit(&ImageRanges[index].limit, memory_order_relaxed);

    atomic_thread_fence(memory_order_acquire);

    if (((sequence & 1) == 0) &&
        (atomic_load_explicit(&ImageRanges[index].sequence, memory_order_relaxed) == sequence) &&
        (base <= address) &&
        (address < limit))
      return 1;
  }

  return 0;
}

static struct SignalHandler* GetPreviousAction(int number)
{
  size_t index;

  for (index = 0; index < SIGNAL_HANDLERS; index ++)
    if (SignalHandlers[index].number == number)
      return &SignalHandlers[index];

  return NULL;
}

// The pointer of the shadow stack of CET of the thread, 0 when it has none: rdssp leaves its register as it was then,
// as it does on processors without CET

static uint64_t GetShadowStack()
{
  uint64_t pointer = 0;

  __asm__ volatile ("rdsspq %0" : "+r" (pointer));
  return pointer;
}

// The kernel delivers a signal of its own (si_code above 0) whatever the action, even an ignored or blocked one, but
// BUS_MCEERR_AO: a page of the process found poisoned, sent as any other signal. One the process sends itself with
// such a code (it alone may) passes for one of the kernel

static int CheckForcedSignal(int number, const siginfo_t* information)
{
  return ((information->si_code > 0) &&
          ((number != SIGBUS) ||
           (information->si_code != BUS_MCEERR_AO)));
}

// A fault of the processor comes again when its instruction runs again. A machine check at an access (BUS_MCEERR_AR)
// is not taken for one: the kernel delivers it also when another thread has mapped the page meanwhile. Nor is
// BUS_ADRALN without the vector of an alignment check: the detection of a bus lock sends it by #DB, after its
// instruction. A signal of the kernel (SI_KERNEL) is a fault only with the vector that raises it, a fault of a segment
// or of the stack for SIGBUS, a protection fault or #VE for SIGSEGV: it also comes for a frame of a signal the kernel
// could not build and for a broken area of rseq. These carry the vector of the last fault of the thread

static int CheckProcessorFault(int number, const siginfo_t* information, const ucontext_t* frame)
{
  greg_t trap = frame->uc_mcontext.gregs[REG_TRAPNO];

  if ((CheckForcedSignal(number, information) == 0) ||
      ((number == SIGBUS) &&
       (information->si_code == BUS_MCEERR_AR)))
    return 0;

  if ((number == SIGBUS) &&
      (information->si_code == BUS_ADRALN))
    return (trap == TRAP_ALIGNMENT);

  if (information->si_code != SI_KERNEL)
    return 1;

  return (((number == SIGBUS) &&
           ((trap == TRAP_SEGMENT) ||
            (trap == TRAP_STACK))) ||
          ((number == SIGSEGV) &&
           ((trap == TRAP_PROTECTION) ||
            (trap == TRAP_VIRTUAL))));
}

// An exception of the processor: a fault, or the trap of int 4 (SIGSEGV of the kernel with the vector of an overflow),
// which leaves RIP past the instruction and does not come again

static int CheckProcessorException(int number, const siginfo_t* information, const ucontext_t* frame)
{
  return ((CheckProcessorFault(number, information, frame) != 0) ||
          ((number == SIGSEGV) &&
           (information->si_code == SI_KERNEL) &&
           (frame->uc_mcontext.gregs[REG_TRAPNO] == TRAP_OVERFLOW)));
}

// A signal that is not a fault of Windows code goes to the action before ours as the kernel would deliver it: its
// handler with the mask of that action (the kernel sets it for ours, ResendLibrarySignal() after the dispatch) and
// errno of the code it interrupts, on the alternate stack for SA_ONSTACK, the alternate stack disarmed for
// SS_AUTODISARM until the frame comes back (on any stack), once for SA_RESETHAND; the frame comes back when it returns,
// with errno as the handler leaves it. A signal sent to be ignored is dropped. Under the default action, which the
// kernel also sets for a signal of its own to be ignored, a fault comes again; any other signal is sent again and
// opened in the mask, since it came while the thread had it open (in sigsuspend() too)

static void PassForeignSignal(int number, siginfo_t* information, ucontext_t* frame, int error)
{
  struct SignalHandler* handler = GetPreviousAction(number);
  uintptr_t function            = atomic_load(&handler->function);
  int forced                    = CheckForcedSignal(number, information);
  int fault                     = CheckProcessorFault(number, information, frame);
  struct sigaction action;
  stack_t alternate;
  uint64_t stack;
  sigset_t mask;

  if ((function != (uintptr_t)SIG_DFL) &&
      (function != (uintptr_t)SIG_IGN) &&
      ((handler->flags & SA_RESETHAND) != 0))
    function = atomic_exchange(&handler->function, (uintptr_t)SIG_DFL);

  if ((function == (uintptr_t)SIG_IGN) &&
      (forced == 0))
  {
    errno = error;
    return;
  }

  if ((function == (uintptr_t)SIG_DFL) ||
      (function == (uintptr_t)SIG_IGN))
  {
    memset(&action, 0, sizeof(struct sigaction));
    action.sa_handler = SIG_DFL;
    sigaction(number, &action, NULL);

    if (fault == 0)
    {
      if (syscall(SYS_rt_tgsigqueueinfo, getpid(), syscall(SYS_gettid), number, information) < 0)
        raise(number);

      sigemptyset(&mask);
      sigaddset(&mask, number);
      pthread_sigmask(SIG_UNBLOCK, &mask, NULL);
    }

    errno = error;
    return;
  }

  stack = 0;
  if ((sigaltstack(NULL, &alternate) == 0) &&
      ((alternate.ss_flags & (SS_DISABLE | SS_ONSTACK)) == 0))
  {
    if ((handler->flags & SA_ONSTACK) != 0)
      stack = (uint64_t)alternate.ss_sp + alternate.ss_size;

    if ((alternate.ss_flags & SS_AUTODISARM) != 0)
    {
      alternate.ss_flags = SS_DISABLE;
      sigaltstack(&alternate, NULL);
    }
  }

  errno = error;
  CallForeignHandler(function, number, information, frame, stack);
}

// The registers of the fault: the general ones and FXSAVE of the frame of the signal, the segments as they are

static void CopyFaultContext(const ucontext_t* frame, struct Context* context)
{
  const greg_t* registers = frame->uc_mcontext.gregs;

  memset(context, 0, sizeof(struct Context));

  context->ContextFlags = 0x10000f;  // CONTEXT_FULL | CONTEXT_SEGMENTS
  context->Rax          = registers[REG_RAX];
  context->Rcx          = registers[REG_RCX];
  context->Rdx          = registers[REG_RDX];
  context->Rbx          = registers[REG_RBX];
  context->Rsp          = registers[REG_RSP];
  context->Rbp          = registers[REG_RBP];
  context->Rsi          = registers[REG_RSI];
  context->Rdi          = registers[REG_RDI];
  context->R8           = registers[REG_R8];
  context->R9           = registers[REG_R9];
  context->R10          = registers[REG_R10];
  context->R11          = registers[REG_R11];
  context->R12          = registers[REG_R12];
  context->R13          = registers[REG_R13];
  context->R14          = registers[REG_R14];
  context->R15          = registers[REG_R15];
  context->Rip          = registers[REG_RIP];
  context->EFlags       = (uint32_t)registers[REG_EFL];
  context->SegCs        = (uint16_t)registers[REG_CSGSFS];

  __asm__ ("movw %%ds, %0" : "=m" (context->SegDs));
  __asm__ ("movw %%es, %0" : "=m" (context->SegEs));
  __asm__ ("movw %%fs, %0" : "=m" (context->SegFs));
  __asm__ ("movw %%gs, %0" : "=m" (context->SegGs));
  __asm__ ("movw %%ss, %0" : "=m" (context->SegSs));

  memcpy(context->FltSave, frame->uc_mcontext.fpregs, sizeof(context->FltSave));
  context->MxCsr = frame->uc_mcontext.fpregs->mxcsr;
}

// The record Windows raises for the fault, by the vector of the processor and the code of Linux, as Wine does:
// a page fault is an access violation with the access (0 read, 1 write, 8 execute, from the error code) and the
// address, a protection fault one at the address ~0; an exception of SSE has MXCSR in ExceptionInformation[1]

static void DescribeLibraryFault(int number, const siginfo_t* information, const ucontext_t* frame, const struct Context* context, struct ExceptionRecord* record)
{
  uint64_t trap  = (uint64_t)frame->uc_mcontext.gregs[REG_TRAPNO];
  uint64_t error = (uint64_t)frame->uc_mcontext.gregs[REG_ERR];

  memset(record, 0, sizeof(struct ExceptionRecord));

  record->ExceptionAddress = (void*)context->Rip;

  if (number == SIGFPE)
  {
    switch (information->si_code)
    {
      case FPE_INTDIV: record->ExceptionCode = STATUS_INTEGER_DIVIDE_BY_ZERO;  break;
      case FPE_INTOVF: record->ExceptionCode = STATUS_INTEGER_OVERFLOW;        break;
      case FPE_FLTDIV: record->ExceptionCode = STATUS_FLOAT_DIVIDE_BY_ZERO;    break;
      case FPE_FLTOVF: record->ExceptionCode = STATUS_FLOAT_OVERFLOW;          break;
      case FPE_FLTUND: record->ExceptionCode = STATUS_FLOAT_UNDERFLOW;         break;
      case FPE_FLTRES: record->ExceptionCode = STATUS_FLOAT_INEXACT_RESULT;    break;
      default:
        // The stack fault flag of the x87 status word tells an overflow or underflow of its stack
        record->ExceptionCode = STATUS_FLOAT_INVALID_OPERATION;
        if ((trap == TRAP_FLOAT) &&
            ((READ16(context->FltSave + 2) & 0x40) != 0))
          record->ExceptionCode = STATUS_FLOAT_STACK_CHECK;
        break;
    }

    if (trap == TRAP_SIMD)
    {
      record->NumberParameters        = 2;
      record->ExceptionInformation[1] = context->MxCsr;
    }

    return;
  }

  // #VC the kernel of a guest of SEV does not handle comes without its vector, an illegal instruction as #VE is
  if ((number == SIGBUS) &&
      (information->si_code == BUS_OBJERR))
  {
    record->ExceptionCode = STATUS_ILLEGAL_INSTRUCTION;
    return;
  }

  switch (trap)
  {
    case TRAP_PAGE:
      record->ExceptionCode           = STATUS_ACCESS_VIOLATION;
      record->NumberParameters        = 2;
      record->ExceptionInformation[0] = (error >> 1) & 0x09;
      record->ExceptionInformation[1] = (uint64_t)information->si_addr;
      break;

    case TRAP_PROTECTION:
    case TRAP_STACK:
    case TRAP_SEGMENT:
      record->ExceptionCode           = STATUS_ACCESS_VIOLATION;
      record->NumberParameters        = 2;
      record->ExceptionInformation[1] = UINT64_MAX;
      break;

    case TRAP_ALIGNMENT:
      record->ExceptionCode = STATUS_DATATYPE_MISALIGNMENT;
      break;

    case TRAP_OVERFLOW:
      record->ExceptionCode = STATUS_INTEGER_OVERFLOW;
      break;

    default:
      record->ExceptionCode = STATUS_ILLEGAL_INSTRUCTION;
      break;
  }
}

// An exception of the processor (not a signal sent, not a machine check) inside an image, not __fastfail (which no
// handler sees in Windows), in a thread without a shadow stack, on the stack the TEB describes with room below the
// frame: the thread leaves the handler into RaiseLibraryFault() with the state of the fault, the frame or its copy off
// the alternate stack. The TEB comes by GS, not by TLS

static int RedirectLibraryFault(int number, siginfo_t* information, ucontext_t* frame)
{
  greg_t* registers = frame->uc_mcontext.gregs;
  uint8_t* area     = (uint8_t*)frame->uc_mcontext.fpregs;
  uint64_t stack    = (uint64_t)registers[REG_RSP];
  uint64_t low      = (uint64_t)frame - sizeof(uint64_t);  // The return address of the handler, the frame is above
  unsigned long long* saved;
  ucontext_t* state = frame;
  uint64_t block    = 0;
  uint64_t limit;
  uint64_t size;
  uint64_t copy;

  if ((CheckProcessorException(number, information, frame) == 0) ||
      (GetShadowStack() != 0) ||
      (area == NULL) ||
      (FindLibraryRange((uint64_t)registers[REG_RIP]) == 0) ||
      ((number == SIGSEGV) &&
       (registers[REG_TRAPNO] == TRAP_PROTECTION) &&
       (registers[REG_ERR] == FAST_FAIL_GATE)) ||
      (syscall(SYS_arch_prctl, ARCH_GET_GS, &block) < 0) ||
      (block == 0) ||
      (READ64(block + TEB_SELF) != block))
    return 0;

  limit = READ64(block + LIBRARY_TEB_STACK_LIMIT);
  size  = (READ32(area + FXSAVE_MAGIC) == XSAVE_MAGIC) ? READ32(area + FXSAVE_SIZE) : 512;

  if ((stack < limit) ||
      (stack > READ64(block + LIBRARY_TEB_STACK_BASE)))
    return 0;

  // A frame on the alternate stack goes below the red zone of the fault, its XSAVE area aligned to 64 as it was
  if ((low < limit) ||
      (low >= stack))
  {
    if (((uint64_t)information < low) ||
        ((uint64_t)area < (uint64_t)information) ||
        (((uint64_t)area + size - low) > FAULT_FRAME))
      return 0;

    copy = ((stack - FAULT_REDZONE - size) & ~(uint64_t)63) - ((uint64_t)area - low);

    if (copy < (limit + FAULT_RESERVE))
      return 0;

    memcpy((void*)copy, (void*)low, (uint64_t)area + size - low);

    state                     = (ucontext_t*)(copy + sizeof(uint64_t));
    state->uc_mcontext.fpregs = (fpregset_t)(copy + ((uint64_t)area - low));
    information               = (siginfo_t*)(copy + ((uint64_t)information - low));
    low                       = copy;
  }

  if (low < (limit + FAULT_RESERVE))
    return 0;

  // The registers of the fault RaiseCapturedFault() takes back
  saved    = state->uc_mcontext.__reserved1;
  saved[0] = (unsigned long long)registers[REG_RIP];
  saved[1] = (unsigned long long)registers[REG_RSP];
  saved[2] = (unsigned long long)registers[REG_EFL];
  saved[3] = (unsigned long long)registers[REG_RDI];
  saved[4] = (unsigned long long)registers[REG_RSI];

  // Out of the handler into RaiseLibraryFault(), without the trap, direction and alignment check flags
  registers[REG_RSP]  = (greg_t)(low & ~(uint64_t)15);
  registers[REG_RIP]  = (greg_t)RaiseLibraryFault;
  registers[REG_RDI]  = (greg_t)state;
  registers[REG_RSI]  = (greg_t)information;
  registers[REG_EFL] &= ~(greg_t)(0x100 | 0x400 | 0x40000);

  return 1;
}

static void HandleLibrarySignal(int number, siginfo_t* information, void* context)
{
  int error = errno;

  if (RedirectLibraryFault(number, information, (ucontext_t*)context) == 0)
  {
    PassForeignSignal(number, information, (ucontext_t*)context, error);
    return;
  }

  errno = error;
}

static void __attribute__((used, noreturn)) RaiseCapturedFault(ucontext_t* frame, siginfo_t* information)
{
  const unsigned long long* saved = frame->uc_mcontext.__reserved1;
  greg_t* registers               = frame->uc_mcontext.gregs;
  struct ExceptionRecord record;
  struct Context context;
  struct Fault fault;

  registers[REG_RIP] = (greg_t)saved[0];
  registers[REG_RSP] = (greg_t)saved[1];
  registers[REG_EFL] = (greg_t)saved[2];
  registers[REG_RDI] = (greg_t)saved[3];
  registers[REG_RSI] = (greg_t)saved[4];

  CopyFaultContext(frame, &context);
  DescribeLibraryFault(information->si_signo, information, frame, &context, &record);

  fault.frame       = frame;
  fault.information = information;
  fault.error       = errno;

  Raise(&record, &context, &fault);
}

// A fault continued goes on from its frame: the registers of the CONTEXT go there, its x87 and SSE into the FXSAVE area
// with MXCSR sanitized as Windows does; the rest (the extended state of XSAVE) stays as it was at the fault

static void __attribute__((noreturn)) ResumeLibraryFault(struct Context* context, const struct Fault* fault)
{
  greg_t* registers = fault->frame->uc_mcontext.gregs;
  uint8_t* area     = (uint8_t*)fault->frame->uc_mcontext.fpregs;
  uint32_t mask     = READ32(area + FXSAVE_MXCSR_MASK);
  uint32_t control  = context->MxCsr & ((mask != 0) ? mask : 0xffbf);

  registers[REG_RAX] = (greg_t)context->Rax;
  registers[REG_RCX] = (greg_t)context->Rcx;
  registers[REG_RDX] = (greg_t)context->Rdx;
  registers[REG_RBX] = (greg_t)context->Rbx;
  registers[REG_RSP] = (greg_t)context->Rsp;
  registers[REG_RBP] = (greg_t)context->Rbp;
  registers[REG_RSI] = (greg_t)context->Rsi;
  registers[REG_RDI] = (greg_t)context->Rdi;
  registers[REG_R8]  = (greg_t)context->R8;
  registers[REG_R9]  = (greg_t)context->R9;
  registers[REG_R10] = (greg_t)context->R10;
  registers[REG_R11] = (greg_t)context->R11;
  registers[REG_R12] = (greg_t)context->R12;
  registers[REG_R13] = (greg_t)context->R13;
  registers[REG_R14] = (greg_t)context->R14;
  registers[REG_R15] = (greg_t)context->R15;
  registers[REG_RIP] = (greg_t)context->Rip;
  registers[REG_EFL] = (greg_t)context->EFlags;

  memcpy(area, context->FltSave, FXSAVE_REGISTERS);
  memcpy(area + FXSAVE_MXCSR, &control, sizeof(uint32_t));
  memcpy(area + FXSAVE_MXCSR_MASK, &mask, sizeof(uint32_t));

  DropLibraryFrames(context->Rsp);
  errno = fault->error;
  RestoreLibraryFrame(fault->frame);
}

// A fault nothing handles goes from its frame to the action before ours, as the kernel would have delivered it: with
// the mask of the fault, sa_mask and the signal (without SA_NODEFER) blocked. The frame, with what a handler made of
// it, comes back when the handler returns; the handlers and guards below where it goes on are gone

static void __attribute__((noreturn)) ResendLibrarySignal(struct ExceptionRecord* record, const struct Fault* fault)
{
  int number                    = fault->information->si_signo;
  struct SignalHandler* handler = GetPreviousAction(number);
  char text[96];
  sigset_t mask;

  snprintf(text, sizeof(text), "is not handled, signal %d goes to the action before the loader", number);
  ReportLibraryException(record, text);

  sigemptyset(&mask);
  memcpy(&mask, &fault->frame->uc_sigmask, sizeof(uint64_t));
  sigorset(&mask, &mask, &handler->mask);
  if ((handler->flags & SA_NODEFER) == 0)
    sigaddset(&mask, number);

  DropLibraryFrames((uint64_t)fault->frame->uc_mcontext.gregs[REG_RSP]);
  pthread_sigmask(SIG_SETMASK, &mask, NULL);
  PassForeignSignal(number, fault->information, fault->frame, fault->error);

  DropLibraryFrames((uint64_t)fault->frame->uc_mcontext.gregs[REG_RSP]);
  RestoreLibraryFrame(fault->frame);
}

static pthread_once_t SignalOnce = PTHREAD_ONCE_INIT;
static int SignalResult = 0;

static void InstallLibrarySignalHandler()
{
  struct SignalHandler* handler;
  struct sigaction previous;
  struct sigaction action;
  size_t index;

  if (GetShadowStack() != 0)
  {
    LibraryReport(LOG_WARNING, "PE images: the thread has a shadow stack of CET, faults of the processor stay signals\n");
    SignalResult = -1;
    return;
  }

  RegisterLibraryObserver(&ImageTracker);

  // The previous action is known before ours can run. Ours has its mask, SA_ONSTACK, SA_RESTART and SA_NODEFER: the
  // kernel delivers a signal to it as to the previous handler, which PassForeignSignal() calls in its place. A signal
  // sent to an ignored action comes to ours, which drops it: SA_RESTART restarts the calls it interrupts that can be
  // restarted
  for (index = 0; index < SIGNAL_HANDLERS; index ++)
  {
    handler = &SignalHandlers[index];

    if (sigaction(handler->number, NULL, &previous) < 0)
    {
      SignalResult = -1;
      return;
    }

    handler->flags = previous.sa_flags;
    handler->mask  = previous.sa_mask;
    atomic_store(&handler->function, ((previous.sa_flags & SA_SIGINFO) != 0) ? (uintptr_t)previous.sa_sigaction : (uintptr_t)previous.sa_handler);

    memset(&action, 0, sizeof(struct sigaction));
    action.sa_sigaction = HandleLibrarySignal;
    action.sa_flags     = SA_SIGINFO | (previous.sa_flags & (SA_ONSTACK | SA_RESTART | SA_NODEFER)) |
                          ((previous.sa_handler == SIG_IGN) ? SA_RESTART : 0);
    action.sa_mask      = previous.sa_mask;

    if (sigaction(handler->number, &action, NULL) < 0)
    {
      SignalResult = -1;
      return;
    }
  }
}

int RegisterLibrarySignalHandler()
{
  pthread_once(&SignalOnce, InstallLibrarySignalHandler);
  return SignalResult;
}

// Phase 2: RtlUnwindEx(), handlers of the frames from the caller up to the target frame, then the target frame
// continues at target with value in RAX

static void UnwindFromContext(struct Context* context, uint64_t frame, uint64_t target, struct ExceptionRecord* record, uint64_t value, void* history)
{
  struct ExceptionRecord local;
  struct Dispatch dispatch;
  struct Context current;
  struct Context next;
  uint32_t disposition;
  void* reference;

  if (record == NULL)
  {
    memset(&local, 0, sizeof(struct ExceptionRecord));
    local.ExceptionCode    = STATUS_UNWIND;
    local.ExceptionAddress = (void*)context->Rip;
    record = &local;
  }

  record->ExceptionFlags |= EXCEPTION_UNWINDING | ((frame == 0) ? EXCEPTION_EXIT_UNWIND : 0);

  memset(&dispatch, 0, sizeof(struct Dispatch));

  dispatch.context.TargetIp     = target;
  dispatch.context.HistoryTable = history;
  current                       = *context;

  for (;;)
  {
    next = current;

    switch (Step(UNW_FLAG_UHANDLER, &next, &dispatch.context, &reference))
    {
      case STEP_HOST:
        Fail(record, "is unwound past a frame of the host");

      case STEP_GUARD:
        if ((frame != 0) && ((uint64_t)reference != frame))
          Fail(record, "is unwound past a frame of the host");

        // The guard of TryLibraryCall() is the target: frames of the host below it are left as by longjmp(). An exit
        // unwind ends there too, the guard keeps the record it took in phase 1 or gets the one of the unwind
        if ((frame == 0) && (((struct Guard*)reference)->exception->code == 0))
          TakeExceptionRecord(((struct Guard*)reference)->exception, record);

        Guards = ((struct Guard*)reference)->outer;
        ((struct Guard*)reference)->context.Rax = (frame != 0) ? value : 1;

        // The unwind of Catch() is done: the object of a C++ exception is still in the frame that threw it, above this
        if ((frame != 0) && (((struct Guard*)reference)->destruction != 0))
          DestroyCxxException(record);

        Restore(&((struct Guard*)reference)->context, NULL);

      case STEP_BROKEN:
        Fail(record, "is unwound out of the stack of Windows code");

      case STEP_CONSOLIDATE:
        current = *(struct Context*)reference;
        continue;

      case STEP_DISPATCH:
        if (((struct Dispatch*)reference)->origin != NULL)
        {
          // Through the dispatcher of an exception to the frame that raised it
          current = *((struct Dispatch*)reference)->origin;
          continue;
        }

        // Through a handler of another unwind: it is done up to the frame whose handler runs, this one goes on from
        // there and calls that handler again
        Collide(&dispatch.context, &((struct Dispatch*)reference)->context, &current, &next);
        record->ExceptionFlags |= EXCEPTION_COLLIDED_UNWIND;
        break;
    }

    while (dispatch.context.LanguageHandler != NULL)
    {
      if ((frame != 0) && (dispatch.context.EstablisherFrame > frame))
        Fail(record, "is unwound to a frame that is not above it");

      if (dispatch.context.EstablisherFrame == frame)
        record->ExceptionFlags |= EXCEPTION_TARGET_UNWIND;

      dispatch.context.ContextRecord = &current;
      disposition                    = CallHandler(record, &current, &dispatch);
      record->ExceptionFlags        &= ~(EXCEPTION_COLLIDED_UNWIND | EXCEPTION_TARGET_UNWIND);

      if (disposition == ExceptionContinueSearch)
        break;

      if (disposition != ExceptionCollidedUnwind)
        Fail(record, "got an invalid disposition from a handler");

      // The handler put the dispatcher context of another unwind into ours
      Collide(&dispatch.context, &dispatch.context, &current, &next);
      record->ExceptionFlags |= EXCEPTION_COLLIDED_UNWIND;
    }

    if (dispatch.context.EstablisherFrame == frame)
      break;

    current = next;
  }

  current.Rax = value;
  current.Rip = target;
  Restore(&current, record);
}

static void UnwindShortFromContext(struct Context* context, uint64_t frame, uint64_t target, struct ExceptionRecord* record, uint64_t value)
{
  UnwindFromContext(context, frame, target, record, value, NULL);
}

// Functions of Windows

static uint64_t LIBRARY_ABI RtlVirtualUnwind(uint32_t type, uint64_t base, uint64_t address, const struct RuntimeFunction* function, struct Context* context, void** data, uint64_t* frame, struct ContextPointers* pointers)
{
  ExceptionRoutine handler;
  uint64_t establisher;
  void* information;

  if (UnwindFrame(type, base, address, function, context, data ? data : &information, frame ? frame : &establisher, pointers, &handler) < 0)
    LibraryReport(LOG_ERR, "PE image at 0x%llx has unwind information of function 0x%x that is not known\n", (unsigned long long)base, function->BeginAddress);

  return (uint64_t)handler;
}

static const struct RuntimeFunction* LIBRARY_ABI RtlLookupFunctionEntry(uint64_t address, uint64_t* base, void* history)
{
  struct Module* image;

  if ((image = GetLibraryByAddress((void*)address)) == NULL)
  {
    *base = 0;
    return NULL;
  }

  *base = (uint64_t)image->base;
  return LookupFunction(*base, address);
}

static void* LIBRARY_ABI RtlPcToFileHeader(void* address, void** base)
{
  struct Module* image = GetLibraryByAddress(address);

  *base = (image != NULL) ? image->base : NULL;
  return *base;
}

static void LIBRARY_ABI RtlRestoreContext(struct Context* context, struct ExceptionRecord* record)
{
  Restore(context, record);
}

// The handler of __try of C in MSVC, with its rules: in phase 1 filters of the scopes around the control address,
// EXCEPTION_EXECUTE_HANDLER unwinds to the __except block with the code in RAX; in phase 2 termination handlers of
// those scopes, up to the scope of the target when the frame is the target

static uint32_t LIBRARY_ABI __C_specific_handler(struct ExceptionRecord* record, uint64_t frame, struct Context* context, struct DispatcherContext* dispatch)
{
  const struct ScopeTable* table;
  struct ExceptionPointers pointers;
  uint64_t base, address, target;
  uint32_t index, begin, end;
  int32_t result;

  table   = (const struct ScopeTable*)dispatch->HandlerData;
  base    = dispatch->ImageBase;
  address = dispatch->ControlPc - base;
  target  = dispatch->TargetIp - base;

  for (index = dispatch->ScopeIndex; index < table->Count; index ++)
  {
    begin = table->ScopeRecord[index].BeginAddress;
    end   = table->ScopeRecord[index].EndAddress;

    if ((address < begin) || (address >= end))
      continue;

    if (record->ExceptionFlags & EXCEPTION_UNWIND)
    {
      // The target is inside this scope (or its end, a __leave): the rest stays
      if ((record->ExceptionFlags & EXCEPTION_TARGET_UNWIND) &&
          (target >= begin) && (target <= end))
        break;

      if (table->ScopeRecord[index].JumpTarget != 0)
      {
        if ((record->ExceptionFlags & EXCEPTION_TARGET_UNWIND) &&
            (target == table->ScopeRecord[index].JumpTarget))
          break;

        continue;
      }

      dispatch->ScopeIndex = index + 1;
      ((TerminationHandler)(base + table->ScopeRecord[index].HandlerAddress))(1, frame);
      continue;
    }

    if (table->ScopeRecord[index].JumpTarget == 0)
      continue;

    if (table->ScopeRecord[index].HandlerAddress == EXCEPTION_EXECUTE_HANDLER)
      result = EXCEPTION_EXECUTE_HANDLER;
    else
    {
      pointers.ExceptionRecord = record;
      pointers.ContextRecord   = context;
      result = ((ExceptionFilter)(base + table->ScopeRecord[index].HandlerAddress))(&pointers, frame);
    }

    if (result < 0)
      return ExceptionContinueExecution;

    if (result > 0)
      UnwindLibraryFrames(frame, base + table->ScopeRecord[index].JumpTarget, record, record->ExceptionCode, dispatch->ContextRecord, dispatch->HistoryTable);
  }

  return ExceptionContinueSearch;
}

// The guard of the host

static uintptr_t CallGuarded(va_list arguments)
{
  LibraryCallFunction function = va_arg(arguments, LibraryCallFunction);
  va_list* list                 = va_arg(arguments, va_list*);

  return function(*list);
}

uintptr_t TryLibraryCall(struct LibraryException* exception, LibraryCallFunction function, ...)
{
  struct Guard guard;
  uintptr_t result;
  va_list arguments;

  memset(exception, 0, sizeof(struct LibraryException));

  guard.exception   = exception;
  guard.destruction = 1;
  guard.block       = GetLibraryTEB();
  guard.base        = (guard.block != NULL) ? READ64(guard.block + LIBRARY_TEB_STACK_BASE)  : 0;
  guard.limit       = (guard.block != NULL) ? READ64(guard.block + LIBRARY_TEB_STACK_LIMIT) : 0;
  guard.outer       = Guards;

  va_start(arguments, function);

  if (CaptureLibraryGuard(&guard.context) == 0)
  {
    Guards = &guard;
    result = MakeLibraryCall(CallGuarded, function, &arguments);
    Guards = guard.outer;
  }
  else
  {
    // An exception landed: the TEB gets the stack of the guard back (a call of MakeLibraryCall() left by it does not
    // give it back), the loader ends that call with the next one
    if (guard.block != NULL)
    {
      *(volatile uint64_t*)(guard.block + LIBRARY_TEB_STACK_BASE)  = guard.base;
      *(volatile uint64_t*)(guard.block + LIBRARY_TEB_STACK_LIMIT) = guard.limit;
    }

    result = 0;
  }

  va_end(arguments);
  return result;
}

static const struct LibraryImport ExceptionImports[] =
{
  { "RaiseException",    (void*)RaiseLibraryException    },
  { "RtlRaiseException", (void*)RaiseLibraryRecord       },
  { "RtlUnwindEx",       (void*)UnwindLibraryFrames      },
  { "RtlUnwind",         (void*)UnwindShortLibraryFrames },
  { "RtlCaptureContext", (void*)CaptureLibraryContext    },
  LIBRARY_IMPORT(RtlRestoreContext),
  LIBRARY_IMPORT(RtlVirtualUnwind),
  LIBRARY_IMPORT(RtlLookupFunctionEntry),
  LIBRARY_IMPORT(RtlPcToFileHeader),
  LIBRARY_IMPORT(__C_specific_handler),
  { NULL, NULL }
};

LIBRARY_PROVIDER(ExceptionKernel32, "KERNEL32.dll", ExceptionImports)
LIBRARY_PROVIDER(ExceptionNTDLL, "ntdll.dll", ExceptionImports)
