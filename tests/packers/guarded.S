/* GCC has no __try, so this is the code that Visual C++ makes for the following function of system.c.

   int guarded(void (*body)(void), int (*filter)(EXCEPTION_POINTERS *), void (*last)(int))
   {
       __try { __try { body(); } __finally { last(AbnormalTermination()); } }
       __except (filter(GetExceptionInformation())) { return 1; }
       return 0;
   } */
    .intel_syntax noprefix
    .text
#ifdef __x86_64__
    .globl guarded
    .seh_proc guarded
    .seh_handler __C_specific_handler, @except, @unwind
guarded:
    sub rsp, 56
    .seh_stackalloc 56
    .seh_endprologue
    mov [rsp + 32], rdx
    mov [rsp + 40], r8
tried:
    call rcx
    nop
tried_end:
    xor ecx, ecx
    mov rdx, rsp
    call finally
    xor eax, eax
    jmp leave_guarded
caught:
    mov eax, 1
leave_guarded:
    add rsp, 56
    ret
    .seh_handlerdata
    .long 2
    .rva tried, tried_end, finally
    .long 0
    .rva tried, tried_end, filter, caught
    .text
    .seh_endproc
filter:                         /* (pointers, frame) */
    jmp [rdx + 32]
finally:                        /* (abnormal, frame) */
    jmp [rdx + 40]
#else
    .globl _guarded
_guarded:
    push ebp
    mov ebp, esp
    push -1                     /* [ebp - 4]: the current block */
    push offset scopes
    push offset __except_handler3
    push dword ptr fs:[0]
    mov fs:[0], esp
    sub esp, 8                  /* [ebp - 20]: the exception, [ebp - 24]: the stack */
    push ebx
    push esi
    push edi
    mov [ebp - 24], esp
    mov dword ptr [ebp - 4], 1
    call [ebp + 8]
    mov dword ptr [ebp - 4], 0
    push 0
    call [ebp + 16]
    add esp, 4
    xor eax, eax
    jmp leave_guarded
filter:
    push [ebp - 20]
    call [ebp + 12]
    add esp, 4
    ret
finally:
    push 1
    call [ebp + 16]
    add esp, 4
    ret
caught:
    mov esp, [ebp - 24]
    mov eax, 1
leave_guarded:
    mov ecx, [ebp - 16]
    mov fs:[0], ecx
    pop edi
    pop esi
    pop ebx
    leave
    ret
    .section .rdata, "dr"
    .balign 4
scopes:                         /* The block around it, its filter and its handler. */
    .long -1, filter, caught
    .long 0, 0, finally
#endif
