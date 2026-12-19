.intel_syntax noprefix

# ==============================================================================
# src/fault.s — Bare-Metal Linux x86-64 rt_sigaction / rt_sigreturn Fault
#               Recovery Trampoline & Host-to-JIT Execution Bridge
# ==============================================================================
# Traps caught cleanly from native JIT code WITHOUT crashing the host process:
#   - SIGSEGV (11) from PROT_NONE guard pages  -> TRAP_HARDWARE_SIGSEGV (5)
#   - SIGFPE  (8)  from hardware idiv / 0      -> TRAP_HARDWARE_SIGFPE  (6)
#   - SIGILL  (4)  from illegal opcode         -> TRAP_HARDWARE_SIGILL  (7)
# ==============================================================================

.equ SIGILL,              4
.equ SIGFPE,              8
.equ SIGSEGV,             11
.equ SA_SIGINFO_RESTORER, 0x04000004
.equ UCONTEXT_RIP_OFF,    0xA8          # Verified on Linux x86-64 ABI
.equ SIGINFO_ADDR_OFF,    0x10

.equ TRAP_OK,               0
.equ TRAP_OOB_MEMORY,       3
.equ TRAP_OUT_OF_GAS,       4
.equ TRAP_HARDWARE_SIGSEGV, 5
.equ TRAP_HARDWARE_SIGFPE,  6
.equ TRAP_HARDWARE_SIGILL,  7
.equ TRAP_CAP_DENIED,       8

.section .bss
.align 8
.global anvil_in_jit
anvil_in_jit:
    .quad 0
.global anvil_saved_rsp
anvil_saved_rsp:
    .quad 0
.global anvil_fault_sig
anvil_fault_sig:
    .quad 0
.global anvil_fault_addr
anvil_fault_addr:
    .quad 0

.section .text

# Bare-metal Linux x86-64 signal restorer trampoline (mandatory for SA_RESTORER)
anvil_sig_restorer:
    mov eax, 15                 # SYS_rt_sigreturn
    syscall
    ud2

# void anvil_sig_handler(int sig /*rdi*/, siginfo_t *info /*rsi*/, ucontext_t *uctx /*rdx*/)
anvil_sig_handler:
    cmp qword ptr [rip + anvil_in_jit], 1
    jne .Lhost_fatal_sig

    mov [rip + anvil_fault_sig], rdi
    test rsi, rsi
    jz .Lno_si_addr
    mov rax, [rsi + SIGINFO_ADDR_OFF]
    mov [rip + anvil_fault_addr], rax
.Lno_si_addr:
    # Redirect kernel ucontext RIP directly to our host fault landing pad!
    lea rax, [rip + anvil_fault_landing_pad]
    mov [rdx + UCONTEXT_RIP_OFF], rax
    ret

.Lhost_fatal_sig:
    # Fault occurred outside JIT execution: exit cleanly with 128 + sig
    add rdi, 128
    jmp sys_exit_group

# int anvil_install_fault_handlers(void) -> 0 on success
.global anvil_install_fault_handlers
anvil_install_fault_handlers:
    sub rsp, 40                 # 32-byte kernel_sigaction + alignment
    lea rax, [rip + anvil_sig_handler]
    mov [rsp + 0], rax          # sa_handler
    mov rax, SA_SIGINFO_RESTORER
    mov [rsp + 8], rax          # sa_flags
    lea rax, [rip + anvil_sig_restorer]
    mov [rsp + 16], rax         # sa_restorer
    mov qword ptr [rsp + 24], 0 # sa_mask = 0

    mov edi, SIGSEGV
    lea rsi, [rsp]
    xor edx, edx
    mov ecx, 8
    call sys_rt_sigaction
    test rax, rax
    js .Lsig_fail

    mov edi, SIGFPE
    lea rsi, [rsp]
    xor edx, edx
    mov ecx, 8
    call sys_rt_sigaction
    test rax, rax
    js .Lsig_fail

    mov edi, SIGILL
    lea rsi, [rsp]
    xor edx, edx
    mov ecx, 8
    call sys_rt_sigaction
    test rax, rax
    js .Lsig_fail

    xor eax, eax
    add rsp, 40
    ret
.Lsig_fail:
    mov eax, -1
    add rsp, 40
    ret

# struct { uint64_t status (rax); uint64_t guest_v0 (rdx); }
# anvil_exec_jit(void *code_rx /*rdi*/, void *arena /*rsi*/, uint64_t gas /*rdx*/, uint64_t cap_mask /*rcx*/)
.global anvil_exec_jit
anvil_exec_jit:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 8                  # 16-byte stack alignment prior to calling JIT entry

    mov r11, rdi                # JIT RX code entry pointer
    mov r12, rsi                # r12 = Sandbox 64 KiB Data Arena base
    mov r14, rdx                # r14 = Deterministic loop gas budget
    mov r15, rcx                # r15 = Capability bitmask

    mov [rip + anvil_saved_rsp], rsp
    mov qword ptr [rip + anvil_fault_sig], 0
    mov qword ptr [rip + anvil_fault_addr], 0
    mov qword ptr [rip + anvil_in_jit], 1

    # Scrub all 8 guest registers (v0..v7 = rax,rbx,rcx,rdx,rsi,rdi,r8,r9) before entering JIT
    xor eax, eax
    xor ebx, ebx
    xor ecx, ecx
    xor edx, edx
    xor esi, esi
    xor edi, edi
    xor r8d, r8d
    xor r9d, r9d

    # Enter W^X R-X JIT compiled machine code!
    # JIT returns: eax = trap/status code (0 = OK), rdx = guest v0 result
    call r11

    mov qword ptr [rip + anvil_in_jit], 0
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

# Hardware fault recovery target jumped to by Linux kernel via SYS_rt_sigreturn!
anvil_fault_landing_pad:
    mov rsp, [rip + anvil_saved_rsp]
    mov qword ptr [rip + anvil_in_jit], 0
    mov rcx, [rip + anvil_fault_sig]
    xor edx, edx                # guest_v0 = 0 on hardware trap

    mov eax, TRAP_HARDWARE_SIGSEGV
    cmp rcx, SIGSEGV
    je .Lfault_ret
    mov eax, TRAP_HARDWARE_SIGFPE
    cmp rcx, SIGFPE
    je .Lfault_ret
    mov eax, TRAP_HARDWARE_SIGILL
.Lfault_ret:
    add rsp, 8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
