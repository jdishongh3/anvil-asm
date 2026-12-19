.intel_syntax noprefix

# ==============================================================================
# src/verify.s — Pre-JIT Static AnvilIR v1 Bytecode Verifier
# ==============================================================================
# Verifies untrusted AnvilIR programs BEFORE a single x86-64 opcode is emitted:
#   - Program length in [1 .. 512]
#   - Every opcode in [0x00 .. 0x15]
#   - Every vd, vs register strictly < 8
#   - Every branch target (aux16) strictly < n_insns
#   - Program terminates with OP_HALT (0x00)
#
# Return codes:
#   0 = VERIFY_OK
#   1 = TRAP_VERIFY_OPCODE
#   2 = TRAP_VERIFY_BOUNDS
# ==============================================================================

.equ MAX_IR_INSNS,       512
.equ MAX_OPCODE,         0x15
.equ OP_HALT,            0x00
.equ OP_JMP,             0x0F
.equ OP_JGE,             0x13

.equ VERIFY_OK,          0
.equ TRAP_VERIFY_OPCODE, 1
.equ TRAP_VERIFY_BOUNDS, 2

.section .text

# int anvil_verify_ir(const uint64_t *prog /*rdi*/, size_t n_insns /*rsi*/)
.global anvil_verify_ir
anvil_verify_ir:
    test rsi, rsi
    jz .Lver_bounds
    cmp rsi, MAX_IR_INSNS
    ja .Lver_bounds

    # Require final instruction to be OP_HALT so execution cannot fall off end of JIT buffer
    mov rax, [rdi + rsi*8 - 8]
    and eax, 0xFF
    cmp eax, OP_HALT
    jne .Lver_bounds

    xor rcx, rcx                # pc = 0
.Lver_loop:
    cmp rcx, rsi
    jae .Lver_ok

    mov rax, [rdi + rcx*8]
    movzx r8d, al               # opcode = bits 0..7
    cmp r8d, MAX_OPCODE
    ja .Lver_opcode

    mov r9, rax
    shr r9, 8
    and r9d, 0xFF               # byte 1: low4 = vd, high4 = vs
    mov r10d, r9d
    and r10d, 0x0F              # vd
    cmp r10d, 8
    jae .Lver_bounds
    shr r9d, 4                  # vs
    cmp r9d, 8
    jae .Lver_bounds

    # For branch opcodes [OP_JMP .. OP_JGE], validate aux16 target < n_insns
    cmp r8d, OP_JMP
    jb .Lver_next
    cmp r8d, OP_JGE
    ja .Lver_next
    mov r11, rax
    shr r11, 16
    and r11d, 0xFFFF            # aux16 = target PC
    cmp r11, rsi
    jae .Lver_bounds

.Lver_next:
    inc rcx
    jmp .Lver_loop

.Lver_ok:
    xor eax, eax
    ret
.Lver_opcode:
    mov eax, TRAP_VERIFY_OPCODE
    ret
.Lver_bounds:
    mov eax, TRAP_VERIFY_BOUNDS
    ret

.section .note.GNU-stack,"",@progbits
