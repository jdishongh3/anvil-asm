.intel_syntax noprefix

# ==============================================================================
# src/seccomp.s — Hand-Assembled Linux Kernel seccomp-BPF Syscall Cage
# ==============================================================================
# Forks an isolated worker child process, installs PR_SET_NO_NEW_PRIVS + an
# 11-instruction classic BPF seccomp filter restricting the worker strictly to
# {write, rt_sigreturn, exit, exit_group, brk}, then executes a forbidden
# SYS_openat("/etc/passwd") escape probe. The parent verifies via SYS_wait4
# that the Linux kernel killed the worker immediately with SIGSYS (signal 31).
# ==============================================================================

.equ PR_SET_NO_NEW_PRIVS,      38
.equ PR_SET_SECCOMP,           22
.equ SECCOMP_MODE_FILTER,      2
.equ AUDIT_ARCH_X86_64,        0xC000003E
.equ SECCOMP_RET_KILL_PROCESS, 0x80000000
.equ SECCOMP_RET_ALLOW,        0x7FFF0000
.equ AT_FDCWD,                 -100
.equ SIGSYS,                   31

.section .rodata
.align 8
seccomp_bpf_filter:
    # [0] Load seccomp_data.arch (offset 4)
    .word 0x0020
    .byte 0, 0
    .long 4
    # [1] Assert AUDIT_ARCH_X86_64; if equal skip [2] -> [3]
    .word 0x0015
    .byte 1, 0
    .long AUDIT_ARCH_X86_64
    # [2] Kill mismatched architecture
    .word 0x0006
    .byte 0, 0
    .long SECCOMP_RET_KILL_PROCESS
    # [3] Load seccomp_data.nr (offset 0)
    .word 0x0020
    .byte 0, 0
    .long 0
    # [4] Allow SYS_write (1) -> jump +5 to [10]
    .word 0x0015
    .byte 5, 0
    .long 1
    # [5] Allow SYS_rt_sigreturn (15) -> jump +4 to [10]
    .word 0x0015
    .byte 4, 0
    .long 15
    # [6] Allow SYS_exit (60) -> jump +3 to [10]
    .word 0x0015
    .byte 3, 0
    .long 60
    # [7] Allow SYS_exit_group (231) -> jump +2 to [10]
    .word 0x0015
    .byte 2, 0
    .long 231
    # [8] Allow SYS_brk (12) -> jump +1 to [10]
    .word 0x0015
    .byte 1, 0
    .long 12
    # [9] Default DENY -> SECCOMP_RET_KILL_PROCESS (SIGSYS = 31)
    .word 0x0006
    .byte 0, 0
    .long SECCOMP_RET_KILL_PROCESS
    # [10] ALLOW
    .word 0x0006
    .byte 0, 0
    .long SECCOMP_RET_ALLOW

.align 8
seccomp_fprog:
    .word 11                    # len = 11 BPF instructions
    .space 6                    # alignment padding
    .quad seccomp_bpf_filter

forbidden_probe_path:
    .asciz "/etc/passwd"

.section .text

# int anvil_test_seccomp_cage(void)
# Returns 31 (SIGSYS) if kernel killed the caged breakout child cleanly, else 0.
.global anvil_test_seccomp_cage
anvil_test_seccomp_cage:
    sub rsp, 24                 # [rsp + 0] = int wstatus

    call sys_fork
    test rax, rax
    js .Lsec_err
    jz .Lsec_child

    # Parent: wait4(child_pid, &wstatus, 0, NULL)
    mov rdi, rax
    lea rsi, [rsp]
    xor edx, edx
    xor ecx, ecx
    call sys_wait4
    test rax, rax
    js .Lsec_err

    mov eax, dword ptr [rsp]
    and eax, 0x7F               # WTERMSIG(wstatus) -> expects 31 (SIGSYS)
    add rsp, 24
    ret

.Lsec_child:
    # Child: lock down with PR_SET_NO_NEW_PRIVS + SECCOMP_MODE_FILTER
    mov edi, PR_SET_NO_NEW_PRIVS
    mov esi, 1
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
    call sys_prctl
    test rax, rax
    js .Lchild_fail

    mov edi, PR_SET_SECCOMP
    mov esi, SECCOMP_MODE_FILTER
    lea rdx, [rip + seccomp_fprog]
    xor ecx, ecx
    xor r8d, r8d
    call sys_prctl
    test rax, rax
    js .Lchild_fail

    # Now attempt forbidden SYS_openat("/etc/passwd") -> kernel MUST kill us with SIGSYS (31)!
    mov edi, AT_FDCWD
    lea rsi, [rip + forbidden_probe_path]
    xor edx, edx
    xor ecx, ecx
    call sys_openat

    # Should NEVER reach here!
.Lchild_fail:
    mov edi, 99
    jmp sys_exit_group

.Lsec_err:
    xor eax, eax
    add rsp, 24
    ret

.section .note.GNU-stack,"",@progbits
