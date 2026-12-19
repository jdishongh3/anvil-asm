.intel_syntax noprefix

# ==============================================================================
# src/main.s — Zero-Libc _start Entrypoint, Kernel Hygiene & CLI Dispatcher
# ==============================================================================

.equ PR_SET_DUMPABLE, 4

.section .rodata
cmd_chaos:    .asciz "chaos"
cmd_selftest: .asciz "selftest"
cmd_bench:    .asciz "bench"
cmd_compile:  .asciz "compile"
cmd_wx:       .asciz "wx-audit"
cmd_help:     .asciz "help"
cmd_hflag:    .asciz "-h"
cmd_hhflag:   .asciz "--help"

msg_usage:
    .ascii "anvil-asm v1.0.0 — 100% Pure x86-64 Assembly W^X Native JIT & Sandbox Engine\n"
    .ascii "Usage:\n"
    .ascii "  ./anvil chaos      Run 10-attack native JIT breakout & seccomp-BPF suite + 4 benign workloads\n"
    .ascii "  ./anvil selftest   Run full W^X, guard-page, rt_sigaction, blinding & chaos self-test\n"
    .ascii "  ./anvil compile    Display side-by-side unblinded vs SYS_getrandom blinded x86-64 JIT hex\n"
    .ascii "  ./anvil bench      Run 50M-op native x86-64 JIT rdtsc & wall-clock MIPS benchmark\n"
    .asciz "  ./anvil wx-audit   Live /proc/self/maps verification (asserts 0 RWX pages)\n"

msg_wx_ok:   .asciz "PASS: Live /proc/self/maps W^X audit confirmed 0 rwxp mappings (strict W^X)\n"
msg_wx_fail: .asciz "FAIL: Detected rwxp mapping in /proc/self/maps!\n"
msg_init_err:.asciz "FATAL: Failed to initialize guard-page arena or rt_sigaction handlers\n"

.section .text

.global _start
_start:
    # Linux x86-64 initial stack layout: [rsp] = argc, [rsp+8] = argv[0], [rsp+16] = argv[1]
    mov r12, [rsp]              # argc
    lea r13, [rsp + 8]          # argv
    and rsp, -16                # enforce 16-byte SysV stack alignment

    # 1. Kernel process hygiene: block core dumps & non-root ptrace attachment
    mov edi, PR_SET_DUMPABLE
    xor esi, esi
    xor edx, edx
    xor ecx, ecx
    xor r8d, r8d
    call sys_prctl

    # 2. Install bare-metal rt_sigaction / rt_sigreturn fault handlers (SIGSEGV/SIGFPE/SIGILL)
    call anvil_install_fault_handlers
    test eax, eax
    jnz .Lfatal_init

    # 3. Allocate 4KiB Guard + 64KiB RW Arena + 4KiB Guard + 64KiB W^X JIT Buffer
    call anvil_mem_init
    test eax, eax
    jnz .Lfatal_init

    # 4. Dispatch CLI subcommand (default: chaos)
    cmp r12, 2
    jl .Ldo_chaos

    mov r14, [r13 + 8]          # argv[1]

    mov rdi, r14
    lea rsi, [rip + cmd_chaos]
    call cstr_eq
    test eax, eax
    jnz .Ldo_chaos

    mov rdi, r14
    lea rsi, [rip + cmd_selftest]
    call cstr_eq
    test eax, eax
    jnz .Ldo_chaos

    mov rdi, r14
    lea rsi, [rip + cmd_bench]
    call cstr_eq
    test eax, eax
    jnz .Ldo_bench

    mov rdi, r14
    lea rsi, [rip + cmd_compile]
    call cstr_eq
    test eax, eax
    jnz .Ldo_compile

    mov rdi, r14
    lea rsi, [rip + cmd_wx]
    call cstr_eq
    test eax, eax
    jnz .Ldo_wx

    mov rdi, r14
    lea rsi, [rip + cmd_help]
    call cstr_eq
    test eax, eax
    jnz .Ldo_help

    mov rdi, r14
    lea rsi, [rip + cmd_hflag]
    call cstr_eq
    test eax, eax
    jnz .Ldo_help

    mov rdi, r14
    lea rsi, [rip + cmd_hhflag]
    call cstr_eq
    test eax, eax
    jnz .Ldo_help

.Ldo_help:
    lea rdi, [rip + msg_usage]
    call print_cstr
    xor ebx, ebx
    jmp .Lclean_exit

.Ldo_chaos:
    call anvil_run_chaos
    mov ebx, eax
    jmp .Lclean_exit

.Ldo_bench:
    call anvil_run_bench
    mov ebx, eax
    jmp .Lclean_exit

.Ldo_compile:
    call anvil_run_compile_demo
    mov ebx, eax
    jmp .Lclean_exit

.Ldo_wx:
    # Seal JIT buffer RX before auditing /proc/self/maps so active RX code page is present!
    call anvil_jit_seal_rx
    call anvil_audit_proc_maps_wx
    test rax, rax
    jnz .Lwx_bad
    lea rdi, [rip + msg_wx_ok]
    call print_cstr
    xor ebx, ebx
    jmp .Lclean_exit
.Lwx_bad:
    lea rdi, [rip + msg_wx_fail]
    call print_cstr
    mov ebx, 1
    jmp .Lclean_exit

.Lfatal_init:
    lea rdi, [rip + msg_init_err]
    call print_cstr
    mov edi, 2
    jmp sys_exit_group

.Lclean_exit:
    call anvil_mem_cleanup
    mov edi, ebx
    jmp sys_exit_group

.section .note.GNU-stack,"",@progbits
