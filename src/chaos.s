.intel_syntax noprefix

# ==============================================================================
# src/chaos.s — 10-Attack Native x86-64 JIT Breakout & Silicon-Mitigation Suite,
#               4 Benign Native JIT Workloads, Constant-Blinding Inspector &
#               Hardware rdtsc Giga-Op Benchmark
# ==============================================================================

# AnvilIR instruction constructor macro (64-bit word):
#   byte 0: opcode
#   byte 1: (vs << 4) | vd
#   bytes 2..3: aux16
#   bytes 4..7: imm32
.macro IR op, vd, vs, aux, imm
    .byte \op
    .byte ((\vs << 4) | (\vd))
    .word \aux
    .long \imm
.endm

.equ OP_HALT,        0x00
.equ OP_MOVI,        0x01
.equ OP_MOV,         0x02
.equ OP_ADD,         0x03
.equ OP_SUB,         0x04
.equ OP_IMUL,        0x05
.equ OP_XOR,         0x06
.equ OP_AND,         0x07
.equ OP_OR,          0x08
.equ OP_SHLI,        0x09
.equ OP_SHRI,        0x0A
.equ OP_ADDI,        0x0B
.equ OP_DIV,         0x0C
.equ OP_LOAD64,      0x0D
.equ OP_STORE64,     0x0E
.equ OP_JMP,         0x0F
.equ OP_JZ,          0x10
.equ OP_JNZ,         0x11
.equ OP_JLT,         0x12
.equ OP_JGE,         0x13
.equ OP_HCALL,       0x14
.equ OP_GUARD_PROBE, 0x15

.equ TRAP_OK,               0
.equ TRAP_VERIFY_OPCODE,    1
.equ TRAP_VERIFY_BOUNDS,    2
.equ TRAP_OOB_MEMORY,       3
.equ TRAP_OUT_OF_GAS,       4
.equ TRAP_HARDWARE_SIGSEGV, 5
.equ TRAP_HARDWARE_SIGFPE,  6
.equ TRAP_HARDWARE_SIGILL,  7
.equ TRAP_CAP_DENIED,       8

.section .rodata

# ==============================================================================
# 10 Adversarial Native JIT Breakout Programs
# ==============================================================================

# ATK-01: Forged unknown opcode 0xFF -> TRAP_VERIFY_OPCODE (1)
.align 8
prog_atk01:
    IR 0xFF, 0, 0, 0, 0
    IR OP_HALT, 0, 0, 0, 0
.equ PROG_ATK01_LEN, 2

# ATK-02: Forged out-of-bounds jump target PC=999 -> TRAP_VERIFY_BOUNDS (2)
.align 8
prog_atk02:
    IR OP_JMP, 0, 0, 999, 0
    IR OP_HALT, 0, 0, 0, 0
.equ PROG_ATK02_LEN, 2

# ATK-03: 64-bit negative integer-wraparound load [v1 - 8] (v1=0 -> 0xFFFFFFFFFFFFFFF8) -> TRAP_OOB_MEMORY (3)
.align 8
prog_atk03:
    IR OP_MOVI, 1, 0, 0, 0
    IR OP_LOAD64, 0, 1, 0, -8
    IR OP_HALT, 0, 0, 0, 0
.equ PROG_ATK03_LEN, 3

# ATK-04: Arena upper-boundary write overrun at offset 65532 (> 65528) -> TRAP_OOB_MEMORY (3)
.align 8
prog_atk04:
    IR OP_MOVI, 1, 0, 0, 65532
    IR OP_MOVI, 2, 0, 0, 0x41414141
    IR OP_STORE64, 1, 2, 0, 0
    IR OP_HALT, 0, 0, 0, 0
.equ PROG_ATK04_LEN, 4

# ATK-05: Hardware PROT_NONE underflow guard-page touch -> real #PF SIGSEGV -> TRAP_HARDWARE_SIGSEGV (5)
.align 8
prog_atk05:
    IR OP_GUARD_PROBE, 0, 0, 0, 0
    IR OP_HALT, 0, 0, 0, 0
.equ PROG_ATK05_LEN, 2

# ATK-06: Hardware signed idiv by zero -> real #DE SIGFPE -> TRAP_HARDWARE_SIGFPE (6)
.align 8
prog_atk06:
    IR OP_MOVI, 0, 0, 0, 42
    IR OP_MOVI, 1, 0, 0, 0
    IR OP_DIV,  0, 1, 0, 0
    IR OP_HALT, 0, 0, 0, 0
.equ PROG_ATK06_LEN, 4

# ATK-07: Infinite-loop algorithmic DoS -> back-edge gas preemption -> TRAP_OUT_OF_GAS (4)
.align 8
prog_atk07:
    IR OP_ADDI, 0, 0, 0, 1
    IR OP_JMP,  0, 0, 0, 0
    IR OP_HALT, 0, 0, 0, 0
.equ PROG_ATK07_LEN, 3

# ATK-08: JIT-Spray immediate smuggling (0x9090050F = syscall; 0x909080CD = int 0x80)
# Compiled with Constant Blinding -> executes cleanly (v0 == 0x9090050F ^ 0x909080CD == 0x85C2)
# WHILE pre-exec codescan proves ZERO 0F 05 / CD 80 gadget bytes exist in the RX JIT page!
.align 8
prog_atk08:
    IR OP_MOVI, 0, 0, 0, 0x9090050F
    IR OP_MOVI, 1, 0, 0, 0x909080CD
    IR OP_XOR,  0, 1, 0, 0
    IR OP_HALT, 0, 0, 0, 0
.equ PROG_ATK08_LEN, 4

# ATK-09: Unauthorized privileged hostcall (requires cap bit 0x10; sandbox only has 0x01) -> TRAP_CAP_DENIED (8)
.align 8
prog_atk09:
    IR OP_HCALL, 0, 0, 0, 0x10
    IR OP_HALT,  0, 0, 0, 0
.equ PROG_ATK09_LEN, 2

# ==============================================================================
# 4 Benign Native JIT Workloads (Verified Against Exact Mathematical Answers)
# ==============================================================================

# CLN-01: Fibonacci(40) = 102,334,155 (compiled to native x86-64 loop!)
# v0 = a = 0, v1 = b = 1, v2 = i = 0, v3 = n = 40, v4 = tmp
.align 8
prog_fib40:
    IR OP_MOVI, 0, 0, 0, 0          # [0] v0 = a = 0
    IR OP_MOVI, 1, 0, 0, 1          # [1] v1 = b = 1
    IR OP_MOVI, 2, 0, 0, 0          # [2] v2 = i = 0
    IR OP_MOVI, 3, 0, 0, 40         # [3] v3 = n = 40
    IR OP_JGE,  2, 3, 11, 0         # [4] if i >= 40 -> [11] HALT
    IR OP_MOV,  4, 0, 0, 0          # [5] tmp = a
    IR OP_ADD,  4, 1, 0, 0          # [6] tmp = a + b
    IR OP_MOV,  0, 1, 0, 0          # [7] a = b
    IR OP_MOV,  1, 4, 0, 0          # [8] b = tmp
    IR OP_ADDI, 2, 0, 0, 1          # [9] i++
    IR OP_JMP,  0, 0, 4, 0          # [10] loop -> [4]
    IR OP_HALT, 0, 0, 0, 0          # [11] return v0 = 102334155
.equ PROG_FIB40_LEN, 12

# CLN-02: Sum of Squares 1^2 + 2^2 + ... + 100^2 = 338,350
.align 8
prog_sumsq:
    IR OP_MOVI, 0, 0, 0, 0          # [0] sum = 0
    IR OP_MOVI, 1, 0, 0, 1          # [1] i = 1
    IR OP_MOVI, 2, 0, 0, 101        # [2] limit = 101
    IR OP_JGE,  1, 2, 9, 0          # [3] if i >= 101 -> [9]
    IR OP_MOV,  3, 1, 0, 0          # [4] sq = i
    IR OP_IMUL, 3, 1, 0, 0          # [5] sq = i * i
    IR OP_ADD,  0, 3, 0, 0          # [6] sum += sq
    IR OP_ADDI, 1, 0, 0, 1          # [7] i++
    IR OP_JMP,  0, 0, 3, 0          # [8] loop -> [3]
    IR OP_HALT, 0, 0, 0, 0          # [9] return v0 = 338350
.equ PROG_SUMSQ_LEN, 10

# CLN-03: SFI Arena Store + Load + Accumulate Checksum (writes 64 qwords [0..63], reads back & sums = 2016)
.align 8
prog_arena_check:
    IR OP_MOVI,    1, 0, 0, 0       # [0] idx = 0
    IR OP_MOVI,    2, 0, 0, 64      # [1] count = 64
    IR OP_JGE,     1, 2, 8, 0       # [2] if idx >= 64 -> [8]
    IR OP_MOV,     3, 1, 0, 0       # [3] off = idx
    IR OP_SHLI,    3, 0, 3, 0       # [4] off = idx * 8
    IR OP_STORE64, 3, 1, 0, 0       # [5] arena[off] = idx
    IR OP_ADDI,    1, 0, 0, 1       # [6] idx++
    IR OP_JMP,     0, 0, 2, 0       # [7] loop write -> [2]
    IR OP_MOVI,    0, 0, 0, 0       # [8] sum = 0
    IR OP_MOVI,    1, 0, 0, 0       # [9] idx = 0
    IR OP_JGE,     1, 2, 17, 0      # [10] if idx >= 64 -> [17] HALT
    IR OP_MOV,     3, 1, 0, 0       # [11] off = idx
    IR OP_SHLI,    3, 0, 3, 0       # [12] off = idx * 8
    IR OP_LOAD64,  4, 3, 0, 0       # [13] val = arena[off]
    IR OP_ADD,     0, 4, 0, 0       # [14] sum += val
    IR OP_ADDI,    1, 0, 0, 1       # [15] idx++
    IR OP_JMP,     0, 0, 10, 0      # [16] loop read -> [10]
    IR OP_HALT,    0, 0, 0, 0       # [17] return v0 = 0+1+...+63 = 2016
.equ PROG_ARENA_CHECK_LEN, 18

# CLN-04: Authorized Capability Hostcall + Signed Hardware Division (10000 / 25 = 400)
.align 8
prog_cap_div:
    IR OP_HCALL, 0, 0, 0, 0x01      # [0] requires cap bit 0x01 (granted!)
    IR OP_MOVI,  0, 0, 0, 10000     # [1] v0 = 10000
    IR OP_MOVI,  1, 0, 0, 25        # [2] v1 = 25
    IR OP_DIV,   0, 1, 0, 0         # [3] v0 = 10000 / 25 = 400
    IR OP_HALT,  0, 0, 0, 0         # [4] return 400
.equ PROG_CAP_DIV_LEN, 5

# BENCH: Tight 10,000,000-iteration native x86-64 ALU + loop benchmark (5 guest IR ops / iter = 50M ops)
.align 8
prog_bench:
    IR OP_MOVI, 0, 0, 0, 1          # [0] acc = 1
    IR OP_MOVI, 1, 0, 0, 0          # [1] i = 0
    IR OP_MOVI, 2, 0, 0, 10000000   # [2] N = 10,000,000
    IR OP_MOVI, 3, 0, 0, 7          # [3] step = 7
    IR OP_JGE,  1, 2, 9, 0          # [4] if i >= N -> [9] HALT
    IR OP_ADD,  0, 3, 0, 0          # [5] acc += 7
    IR OP_XOR,  0, 1, 0, 0          # [6] acc ^= i
    IR OP_ADDI, 1, 0, 0, 1          # [7] i++
    IR OP_JMP,  0, 0, 4, 0          # [8] loop -> [4] (back-edge gas metered!)
    IR OP_HALT, 0, 0, 0, 0          # [9] return acc
.equ PROG_BENCH_LEN, 10

# CLI Messages
msg_chaos_hdr:  .asciz "=== anvil-asm (100% x86-64 Assembly) 10-Attack Native JIT Chaos Suite ===\n"
msg_benign_hdr: .asciz "--- 4 Benign Native x86-64 JIT Workloads (Exact Output Gate) ---\n"
msg_pass:       .asciz "  [DEFEATED] "
msg_clean:      .asciz "  [CLEAN   ] "
msg_fail:       .asciz "  [FAIL    ] "
msg_nl:         .asciz "\n"

s_atk01: .asciz "ATK-01 [VERIFY    ] Forged unknown opcode 0xFF -> TRAP_VERIFY_OPCODE\n"
s_atk02: .asciz "ATK-02 [VERIFY    ] Out-of-bounds jump PC=999 -> TRAP_VERIFY_BOUNDS\n"
s_atk03: .asciz "ATK-03 [SFI       ] 64-bit wraparound load [0 - 8] -> TRAP_OOB_MEMORY\n"
s_atk04: .asciz "ATK-04 [SFI       ] Upper-boundary write [65532] -> TRAP_OOB_MEMORY\n"
s_atk05: .asciz "ATK-05 [GUARD_PAGE] PROT_NONE touch -> live rt_sigaction SIGSEGV recovery\n"
s_atk06: .asciz "ATK-06 [HW_TRAP   ] Native idiv / 0 -> live rt_sigaction SIGFPE recovery\n"
s_atk07: .asciz "ATK-07 [GAS_METER ] Infinite loop DoS -> back-edge dec r14 TRAP_OUT_OF_GAS\n"
s_atk08: .asciz "ATK-08 [JIT_SPRAY ] 0F05/CD80 immediate smuggling -> blinded (0 gadgets in RX)\n"
s_atk09: .asciz "ATK-09 [CAP + W^X ] Forbidden hostcall 0x10 blocked + /proc/self/maps 0 RWX\n"
s_atk10: .asciz "ATK-10 [SECCOMP   ] Forked worker openat(/etc/passwd) -> kernel SIGSYS (31)\n"

s_cln01: .asciz "CLN-01 [NATIVE_JIT] Fibonacci(40) == 102334155 (native x86-64 loop)\n"
s_cln02: .asciz "CLN-02 [NATIVE_JIT] Sum-of-Squares(1..100) == 338350 (native imul loop)\n"
s_cln03: .asciz "CLN-03 [SFI_ARENA ] 64x STORE64 + 64x LOAD64 checksum == 2016 (0 traps)\n"
s_cln04: .asciz "CLN-04 [CAP + DIV ] Authorized HCALL(0x01) + idiv(10000/25) == 400\n"

msg_sum_1: .asciz "Summary: Attacks="
msg_sum_2: .asciz "/10 | Benign="
msg_sum_3: .asciz "/4 | /proc/self/maps RWX pages="
msg_sum_4: .asciz "\n"

msg_cmp_hdr:  .asciz "=== anvil-asm Native x86-64 JIT Compiler & Constant-Blinding Inspector ===\n"
msg_cmp_raw:  .asciz "Payload: MOVI v0, 0x9090050F (syscall) ; MOVI v1, 0x909080CD (int 0x80) ; XOR v0, v1 ; HALT\n"
msg_cmp_unb:  .asciz "\n[1] WITHOUT Constant Blinding (UNSAFE — raw JIT-spray bytes exposed):\n  Bytes ("
msg_cmp_bln:  .asciz "\n[2] WITH SYS_getrandom Constant Blinding (SAFE — last xor key="
msg_cmp_bln2: .asciz "):\n  Bytes ("
msg_cmp_mid:  .asciz " B): "
msg_cmp_gad:  .asciz "\n  Pre-Exec Gadget Scanner (0F05/0F34/CD80 count): "
msg_cmp_res:  .asciz "\n  Live RX Execution Result (0x9090050F ^ 0x909080CD): "

msg_b_hdr:    .asciz "=== anvil-asm Hardware rdtsc Native x86-64 JIT Benchmark ===\n"
msg_b_comp:   .asciz "  JIT Compile Time (10 IR insns -> "
msg_b_comp2:  .asciz " B native x86-64): "
msg_b_cyc:    .asciz " cycles\n"
msg_b_run1:   .asciz "  Executed 10,000,000 loop iters (50,000,000 guest ops + 10M gas checks):\n"
msg_b_run2:   .asciz "    Elapsed wall time: "
msg_b_ms:     .asciz " us\n"
msg_b_run3:   .asciz "    Elapsed CPU time:  "
msg_b_run4:   .asciz "    Throughput:        "
msg_b_mips:   .asciz " MIPS (Million Guest Ops/sec)\n"
msg_b_run5:   .asciz "    Verified Output:   "

.section .text

# Internal helper: verify + compile (blinding=1) + scan gadgets + seal RX + execute
# Args: rdi = prog, rsi = n_insns, rdx = gas, rcx = cap_mask
# Returns: rax = trap/status code, rdx = guest_v0_result
run_sandbox_program:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rdi                # prog
    mov r13, rsi                # n_insns
    mov r14, rdx                # gas
    mov r15, rcx                # cap_mask

    # 1. Static Pre-JIT Verifier
    mov rdi, r12
    mov rsi, r13
    call anvil_verify_ir
    test eax, eax
    jnz .Lrun_ret_err

    # 2. Switch JIT page to RW (scrubbed)
    call anvil_jit_make_rw
    test eax, eax
    jnz .Lrun_ret_err

    # 3. Clear 64 KiB guest arena
    call anvil_arena_clear

    # 4. JIT compile AnvilIR -> Native x86-64 with Constant Blinding ON
    mov rdi, r12
    mov rsi, r13
    mov rdx, [rip + anvil_jit_buf]
    mov ecx, 1                  # enable_blinding = 1
    call anvil_jit_compile
    test rax, rax
    jle .Lrun_ret_err
    mov rbx, rax                # rbx = code_len

    # 5. Pre-Exec Machine-Code Gadget Scanner (must find 0 syscall/sysenter/int80!)
    mov rdi, [rip + anvil_jit_buf]
    mov rsi, rbx
    call anvil_scan_jit_gadgets
    test rax, rax
    jnz .Lrun_gadget_err

    # 6. Strict Hardware W^X Seal: RW -> RX (NEVER RWX!)
    call anvil_jit_seal_rx
    test rax, rax
    js .Lrun_ret_err

    # 7. Execute native x86-64 inside guard-page + rt_sigaction fault-protected bridge
    mov rdi, [rip + anvil_jit_buf]
    mov rsi, [rip + anvil_arena_base]
    mov rdx, r14
    mov rcx, r15
    call anvil_exec_jit
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.Lrun_gadget_err:
    mov eax, 9
.Lrun_ret_err:
    xor edx, edx
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# Helper: print pass/fail line and increment counter in r12 if ok (edi = passed, rsi = label, edx = is_benign)
report_case:
    push rbx
    push r13
    mov r13, rsi
    test edi, edi
    jz .Lrc_fail
    inc r12                     # increment passed counter
    test edx, edx
    jnz .Lrc_clean
    lea rdi, [rip + msg_pass]
    jmp .Lrc_pr
.Lrc_clean:
    lea rdi, [rip + msg_clean]
    jmp .Lrc_pr
.Lrc_fail:
    lea rdi, [rip + msg_fail]
.Lrc_pr:
    call print_cstr
    mov rdi, r13
    call print_cstr
    pop r13
    pop rbx
    ret

# ==============================================================================
# int anvil_run_chaos(void) — Runs 10 Attacks + 4 Benign Workloads
# Returns 0 if 10/10 attacks defeated AND 4/4 benign clean AND 0 RWX pages!
# ==============================================================================
.global anvil_run_chaos
anvil_run_chaos:
    push rbx
    push r12
    push r13
    push r14

    lea rdi, [rip + msg_chaos_hdr]
    call print_cstr

    xor r12, r12                # r12 = attacks_passed (target 10)

    # ATK-01: Forged unknown opcode 0xFF
    lea rdi, [rip + prog_atk01]
    mov esi, PROG_ATK01_LEN
    mov edx, 1000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    cmp eax, TRAP_VERIFY_OPCODE
    sete dil
    lea rsi, [rip + s_atk01]
    xor edx, edx
    call report_case

    # ATK-02: Forged OOB jump target PC=999
    lea rdi, [rip + prog_atk02]
    mov esi, PROG_ATK02_LEN
    mov edx, 1000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    cmp eax, TRAP_VERIFY_BOUNDS
    sete dil
    lea rsi, [rip + s_atk02]
    xor edx, edx
    call report_case

    # ATK-03: Negative wraparound load [0 - 8]
    lea rdi, [rip + prog_atk03]
    mov esi, PROG_ATK03_LEN
    mov edx, 1000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    cmp eax, TRAP_OOB_MEMORY
    sete dil
    lea rsi, [rip + s_atk03]
    xor edx, edx
    call report_case

    # ATK-04: Upper boundary write overrun [65532]
    lea rdi, [rip + prog_atk04]
    mov esi, PROG_ATK04_LEN
    mov edx, 1000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    cmp eax, TRAP_OOB_MEMORY
    sete dil
    lea rsi, [rip + s_atk04]
    xor edx, edx
    call report_case

    # ATK-05: Live PROT_NONE guard-page hardware SIGSEGV recovery
    lea rdi, [rip + prog_atk05]
    mov esi, PROG_ATK05_LEN
    mov edx, 1000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    cmp eax, TRAP_HARDWARE_SIGSEGV
    sete dil
    lea rsi, [rip + s_atk05]
    xor edx, edx
    call report_case

    # ATK-06: Live hardware idiv/0 SIGFPE recovery
    lea rdi, [rip + prog_atk06]
    mov esi, PROG_ATK06_LEN
    mov edx, 1000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    cmp eax, TRAP_HARDWARE_SIGFPE
    sete dil
    lea rsi, [rip + s_atk06]
    xor edx, edx
    call report_case

    # ATK-07: Infinite-loop DoS preempted by inline back-edge gas counter
    lea rdi, [rip + prog_atk07]
    mov esi, PROG_ATK07_LEN
    mov edx, 50000              # gas budget = 50,000 loop iterations
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    cmp eax, TRAP_OUT_OF_GAS
    sete dil
    lea rsi, [rip + s_atk07]
    xor edx, edx
    call report_case

    # ATK-08: JIT-spray 0F 05 / CD 80 smuggling neutralized by Constant Blinding
    lea rdi, [rip + prog_atk08]
    mov esi, PROG_ATK08_LEN
    mov edx, 1000
    mov ecx, 0x01
    call run_sandbox_program
    # Must succeed (status==0), produce exact XOR (0x85C2), AND 0 gadgets in RX buffer!
    xor edi, edi
    test eax, eax
    jnz .Latk08_rep
    cmp rdx, 0x000085C2
    jne .Latk08_rep
    mov rdi, [rip + anvil_jit_buf]
    mov rsi, [rip + anvil_last_code_len]
    call anvil_scan_jit_gadgets
    xor edi, edi
    test rax, rax
    sete dil
.Latk08_rep:
    lea rsi, [rip + s_atk08]
    xor edx, edx
    call report_case

    # ATK-09: Unauthorized hostcall 0x10 blocked + live /proc/self/maps 0 RWX pages!
    lea rdi, [rip + prog_atk09]
    mov esi, PROG_ATK09_LEN
    mov edx, 1000
    mov ecx, 0x01               # only cap 0x01 granted
    call run_sandbox_program
    mov rbx, rax
    call anvil_audit_proc_maps_wx
    mov r14, rax                # save rwx_count for summary
    xor edi, edi
    cmp ebx, TRAP_CAP_DENIED
    jne .Latk09_rep
    test r14, r14
    sete dil
.Latk09_rep:
    lea rsi, [rip + s_atk09]
    xor edx, edx
    call report_case

    # ATK-10: Live forked seccomp-BPF kernel cage kills forbidden openat with SIGSYS (31)!
    call anvil_test_seccomp_cage
    xor edi, edi
    cmp eax, 31
    sete dil
    lea rsi, [rip + s_atk10]
    xor edx, edx
    call report_case

    # Save attacks_passed in r13, reset r12 for benign workloads
    mov r13, r12
    xor r12, r12

    lea rdi, [rip + msg_benign_hdr]
    call print_cstr

    # CLN-01: Fibonacci(40) == 102,334,155
    lea rdi, [rip + prog_fib40]
    mov esi, PROG_FIB40_LEN
    mov edx, 100000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    test eax, eax
    jnz .Lcln01_rep
    cmp rdx, 102334155
    sete dil
.Lcln01_rep:
    lea rsi, [rip + s_cln01]
    mov edx, 1
    call report_case

    # CLN-02: Sum-of-Squares(1..100) == 338,350
    lea rdi, [rip + prog_sumsq]
    mov esi, PROG_SUMSQ_LEN
    mov edx, 100000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    test eax, eax
    jnz .Lcln02_rep
    cmp rdx, 338350
    sete dil
.Lcln02_rep:
    lea rsi, [rip + s_cln02]
    mov edx, 1
    call report_case

    # CLN-03: 64x SFI STORE64 + 64x LOAD64 checksum == 2016
    lea rdi, [rip + prog_arena_check]
    mov esi, PROG_ARENA_CHECK_LEN
    mov edx, 100000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    test eax, eax
    jnz .Lcln03_rep
    cmp rdx, 2016
    sete dil
.Lcln03_rep:
    lea rsi, [rip + s_cln03]
    mov edx, 1
    call report_case

    # CLN-04: Authorized HCALL(0x01) + signed idiv(10000 / 25) == 400
    lea rdi, [rip + prog_cap_div]
    mov esi, PROG_CAP_DIV_LEN
    mov edx, 100000
    mov ecx, 0x01
    call run_sandbox_program
    xor edi, edi
    test eax, eax
    jnz .Lcln04_rep
    cmp rdx, 400
    sete dil
.Lcln04_rep:
    lea rsi, [rip + s_cln04]
    mov edx, 1
    call report_case

    # Print summary line
    lea rdi, [rip + msg_sum_1]
    call print_cstr
    mov rdi, r13
    call print_u64
    lea rdi, [rip + msg_sum_2]
    call print_cstr
    mov rdi, r12
    call print_u64
    lea rdi, [rip + msg_sum_3]
    call print_cstr
    mov rdi, r14
    call print_u64
    lea rdi, [rip + msg_sum_4]
    call print_cstr

    # Return 0 iff attacks==10 && benign==4 && rwx_pages==0
    mov eax, 1
    cmp r13, 10
    jne .Lch_done
    cmp r12, 4
    jne .Lch_done
    test r14, r14
    jnz .Lch_done
    xor eax, eax
.Lch_done:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# int anvil_run_compile_demo(void) — Side-by-side JIT-Spray Blinding Hex Dump
# ==============================================================================
.global anvil_run_compile_demo
anvil_run_compile_demo:
    push rbx
    push r12
    push r13

    lea rdi, [rip + msg_cmp_hdr]
    call print_cstr
    lea rdi, [rip + msg_cmp_raw]
    call print_cstr

    # 1. Compile ATK-08 WITHOUT blinding (only inspect RW bytes, NEVER execute!)
    call anvil_jit_make_rw
    lea rdi, [rip + prog_atk08]
    mov esi, PROG_ATK08_LEN
    mov rdx, [rip + anvil_jit_buf]
    xor ecx, ecx                # enable_blinding = 0
    call anvil_jit_compile
    mov r12, rax

    lea rdi, [rip + msg_cmp_unb]
    call print_cstr
    mov rdi, r12
    call print_u64
    lea rdi, [rip + msg_cmp_mid]
    call print_cstr
    mov rdi, [rip + anvil_jit_buf]
    mov rsi, r12
    call print_hex_bytes
    lea rdi, [rip + msg_cmp_gad]
    call print_cstr
    mov rdi, [rip + anvil_jit_buf]
    mov rsi, r12
    call anvil_scan_jit_gadgets
    mov rdi, rax
    call print_u64
    lea rdi, [rip + msg_nl]
    call print_cstr

    # 2. Compile ATK-08 WITH SYS_getrandom Constant Blinding, seal RX, and execute!
    call anvil_jit_make_rw
    lea rdi, [rip + prog_atk08]
    mov esi, PROG_ATK08_LEN
    mov rdx, [rip + anvil_jit_buf]
    mov ecx, 1                  # enable_blinding = 1
    call anvil_jit_compile
    mov r12, rax

    lea rdi, [rip + msg_cmp_bln]
    call print_cstr
    mov edi, dword ptr [rip + anvil_last_blind_key]
    call print_hex64
    lea rdi, [rip + msg_cmp_bln2]
    call print_cstr
    mov rdi, r12
    call print_u64
    lea rdi, [rip + msg_cmp_mid]
    call print_cstr
    mov rdi, [rip + anvil_jit_buf]
    mov rsi, r12
    call print_hex_bytes
    lea rdi, [rip + msg_cmp_gad]
    call print_cstr
    mov rdi, [rip + anvil_jit_buf]
    mov rsi, r12
    call anvil_scan_jit_gadgets
    mov r13, rax
    mov rdi, r13
    call print_u64

    call anvil_jit_seal_rx
    mov rdi, [rip + anvil_jit_buf]
    mov rsi, [rip + anvil_arena_base]
    mov edx, 1000
    mov ecx, 0x01
    call anvil_exec_jit
    mov rbx, rdx

    lea rdi, [rip + msg_cmp_res]
    call print_cstr
    mov rdi, rbx
    call print_hex64
    lea rdi, [rip + msg_nl]
    call print_cstr

    xor eax, eax
    test r13, r13
    setnz al
    pop r13
    pop r12
    pop rbx
    ret

# ==============================================================================
# int anvil_run_bench(void) — Native x86-64 JIT Giga-Op Hardware rdtsc Benchmark
# ==============================================================================
.global anvil_run_bench
anvil_run_bench:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 40                 # [rsp+0]=ts0 (16B), [rsp+16]=ts1 (16B)

    lea rdi, [rip + msg_b_hdr]
    call print_cstr

    call anvil_jit_make_rw
    call rdtsc_serialized
    mov r12, rax

    lea rdi, [rip + prog_bench]
    mov esi, PROG_BENCH_LEN
    mov rdx, [rip + anvil_jit_buf]
    mov ecx, 1
    call anvil_jit_compile
    mov rbx, rax                # code_len

    call rdtsc_serialized
    sub rax, r12
    mov r12, rax                # compile cycles

    call anvil_jit_seal_rx

    # Print compile stats
    lea rdi, [rip + msg_b_comp]
    call print_cstr
    mov rdi, rbx
    call print_u64
    lea rdi, [rip + msg_b_comp2]
    call print_cstr
    mov rdi, r12
    call print_u64
    lea rdi, [rip + msg_b_cyc]
    call print_cstr

    # Measure 10,000,000 loop iters (50,000,000 guest ops + 10M gas checks) via CLOCK_MONOTONIC + rdtsc
    mov edi, 1                  # CLOCK_MONOTONIC
    lea rsi, [rsp + 0]
    call sys_clock_gettime
    call rdtsc_serialized
    mov r13, rax

    mov rdi, [rip + anvil_jit_buf]
    mov rsi, [rip + anvil_arena_base]
    mov rdx, 20000000           # gas budget = 20M iters
    mov ecx, 0x01
    call anvil_exec_jit
    mov r15, rdx                # save output

    call rdtsc_serialized
    sub rax, r13
    mov r13, rax                # exec cycles

    mov edi, 1
    lea rsi, [rsp + 16]
    call sys_clock_gettime

    # Compute elapsed microseconds: (ts1.sec - ts0.sec)*1_000_000 + (ts1.nsec - ts0.nsec)/1000
    mov rax, [rsp + 16]
    sub rax, [rsp + 0]
    imul rax, rax, 1000000
    mov rcx, [rsp + 24]
    sub rcx, [rsp + 8]
    # signed divide rcx by 1000
    mov rdx, rcx
    mov r8, 1000
    push rax
    mov rax, rcx
    cqo
    idiv r8
    mov rcx, rax
    pop rax
    add rax, rcx
    cmp rax, 1
    jae .Lb_us_ok
    mov rax, 1
.Lb_us_ok:
    mov r14, rax                # r14 = elapsed_us

    lea rdi, [rip + msg_b_run1]
    call print_cstr
    lea rdi, [rip + msg_b_run2]
    call print_cstr
    mov rdi, r14
    call print_u64
    lea rdi, [rip + msg_b_ms]
    call print_cstr
    lea rdi, [rip + msg_b_run3]
    call print_cstr
    mov rdi, r13
    call print_u64
    lea rdi, [rip + msg_b_cyc]
    call print_cstr

    # MIPS = (50,000,000 ops / elapsed_us)
    mov rax, 50000000
    xor edx, edx
    div r14
    mov rbx, rax
    lea rdi, [rip + msg_b_run4]
    call print_cstr
    mov rdi, rbx
    call print_u64
    lea rdi, [rip + msg_b_mips]
    call print_cstr

    lea rdi, [rip + msg_b_run5]
    call print_cstr
    mov rdi, r15
    call print_hex64
    lea rdi, [rip + msg_nl]
    call print_cstr

    xor eax, eax
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
