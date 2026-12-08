// The guard of the host in TEST.dll for WineOracle.c: GuardCall(function, value1, value2, value3) calls
// function(value1, value2, value3) inside __try/__except(FilterGuardCall(GetExceptionInformation())) of
// __C_specific_handler and returns 0 when the exception is taken

    .text
    .p2align 4
    .globl GuardCall
    .def GuardCall; .scl 2; .type 32; .endef
    .seh_proc GuardCall
GuardCall:
    subq $40, %rsp
    .seh_stackalloc 40
    .seh_endprologue
    movq %rcx, %rax
    movq %rdx, %rcx
    movq %r8, %rdx
    movq %r9, %r8
GuardTry:
    call *%rax
    nop
GuardTryEnd:
    addq $40, %rsp
    ret
GuardExcept:
    xorl %eax, %eax
    addq $40, %rsp
    ret
    .seh_handler __C_specific_handler, @except
    .seh_handlerdata
    .long 1
    .rva GuardTry
    .rva GuardTryEnd
    .rva FilterGuardCall
    .rva GuardExcept
    .text
    .seh_endproc
