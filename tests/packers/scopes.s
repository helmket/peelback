# The exception handlers of the 32-bit Visual C++ runtime, for __try blocks. unpack_x86.py holds the assembled code.
.intel_syntax noprefix
except_handler3:                    # (record, frame, context, dispatcher)
    push ebp
    mov ebp, esp
    mov eax, [ebp + 12]
    push -1                         # the level outside of all blocks
    push dword ptr [eax + 8]        # the scope table
    push dword ptr [ebp + 16]
    push eax
    push dword ptr [ebp + 8]
    call search
    leave
    ret
except_handler4_common:             # (cookie, check, record, frame, context, dispatcher)
    push ebp
    mov ebp, esp
    mov eax, [ebp + 20]
    push -2
    mov ecx, [ebp + 8]
    mov ecx, [ecx]
    xor ecx, [eax + 8]
    add ecx, 16                     # four cookie offsets come first
    push ecx
    push dword ptr [ebp + 24]
    push eax
    push dword ptr [ebp + 16]
    call search
    leave
    ret
local_unwind2:                      # (frame, level)
    mov eax, [esp + 4]
    mov ecx, [esp + 8]
    push -1
    push dword ptr [eax + 8]
    push ecx
    push eax
    call leave_blocks
    add esp, 16
    ret
local_unwind4:                      # (cookie, frame, level)
    mov eax, [esp + 8]
    mov edx, [esp + 12]
    mov ecx, [esp + 4]
    mov ecx, [ecx]
    xor ecx, [eax + 8]
    add ecx, 16
    push -2
    push ecx
    push edx
    push eax
    call leave_blocks
    add esp, 16
    ret
global_unwind2:                     # (frame)
    push ebp
    mov ebp, esp
    push ebx
    push esi
    push edi
    push 0
    push 0
    push 0
    push dword ptr [ebp + 8]
    call unwind_frames
    pop edi
    pop esi
    pop ebx
    leave
    ret
search:                             # (record, frame, context, table, outside)
    push ebp
    mov ebp, esp
    push ebx
    push esi
    push edi
    mov ebx, [ebp + 12]
    mov eax, [ebp + 8]
    test byte ptr [eax + 4], 6
    jnz unwinding
    push dword ptr [ebp + 16]
    push eax
    mov [ebx - 4], esp              # GetExceptionInformation reads this
    mov esi, [ebx + 12]
next_block:
    cmp esi, [ebp + 24]
    je not_here
    lea edi, [esi + esi * 2]
    shl edi, 2
    add edi, [ebp + 20]
    mov ecx, [edi + 4]
    test ecx, ecx
    jz outer_block                  # a __finally block
    push ebp
    push ebx
    push esi
    push edi
    lea ebp, [ebx + 16]
    call ecx
    pop edi
    pop esi
    pop ebx
    pop ebp
    test eax, eax
    js resume
    jnz found
outer_block:
    mov esi, [edi]
    jmp next_block
found:
    push ebx
    push esi
    push edi
    push 0
    push dword ptr [ebp + 8]
    push 0
    push ebx
    call unwind_frames
    pop edi
    pop esi
    pop ebx
    push dword ptr [ebp + 24]
    push dword ptr [ebp + 20]
    push esi
    push ebx
    call leave_blocks
    mov eax, [edi]
    mov [ebx + 12], eax
    mov ecx, [edi + 8]
    lea ebp, [ebx + 16]
    jmp ecx                         # the __except block restores its own stack
unwinding:
    push dword ptr [ebp + 24]
    push dword ptr [ebp + 20]
    push dword ptr [ebp + 24]
    push ebx
    call leave_blocks
not_here:
    mov eax, 1
    jmp done
resume:
    xor eax, eax
done:
    lea esp, [ebp - 12]
    pop edi
    pop esi
    pop ebx
    leave
    ret
leave_blocks:                       # (frame, until, table, outside): run the __finally blocks on the way out
    push ebp
    mov ebp, esp
    push ebx
    push esi
    mov ebx, [ebp + 8]
next_level:
    mov eax, [ebx + 12]
    cmp eax, [ebp + 20]
    je left
    cmp eax, [ebp + 12]
    je left
    lea esi, [eax + eax * 2]
    shl esi, 2
    add esi, [ebp + 16]
    mov eax, [esi]
    mov [ebx + 12], eax
    cmp dword ptr [esi + 4], 0
    jne next_level
    push ebp
    push ebx
    mov ecx, [esi + 8]
    lea ebp, [ebx + 16]
    call ecx
    pop ebx
    pop ebp
    jmp next_level
left:
    pop esi
    pop ebx
    leave
    ret
unwind_frames:                      # RtlUnwind, whose address follows this code
    call here
here:
    pop eax
    jmp dword ptr [eax + rtl_unwind - here]
rtl_unwind:
