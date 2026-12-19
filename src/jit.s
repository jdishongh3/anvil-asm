.intel_syntax noprefix

# ==============================================================================
# src/jit.s — 100% Pure x86-64 Assembly Native Machine-Code JIT Compiler
#             with 1:1 Physical Reg Allocation, Inline SFI Bounds Guards,
#             Back-Edge Gas Metering & SYS_getrandom Constant Blinding
# ==============================================================================
# Physical Register Mapping (AnvilIR v0..v7 -> Native x86-64):
#   v0=rax  v1=rbx  v2=rcx  v3=rdx  v4=rsi  v5=rdi  v6=r8  v7=r9
# Reserved Sandbox Control Registers (Unaddressable by Guest IR):
#   r12 = 64 KiB Data Arena Base (flanked by 4 KiB PROT_NONE Guard Pages)
#   r14 = Deterministic Back-Edge Gas Budget Counter
#   r15 = Hostcall Capability Bitmask
# Scratch Registers Used by JIT Emitter:
#   r10, r11
# ==============================================================================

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

.equ PATCH_KIND_IR,  0
.equ PATCH_KIND_OOB, 1
.equ PATCH_KIND_GAS, 2
.equ PATCH_KIND_CAP, 3

.section .rodata
# x86-64 low 3-bit encoding for v0..v7 (rax,rbx,rcx,rdx,rsi,rdi,r8,r9)
reg_low3:
    .byte 0, 3, 1, 2, 6, 7, 0, 1
# REX extension bit (1 for r8/r9, 0 for rax..rdi)
reg_rex:
    .byte 0, 0, 0, 0, 0, 0, 1, 1

.section .bss
.align 8
pc_offsets:
    .space 520 * 4              # uint32_t pc_offsets[520]
patch_code_off:
    .space 1024 * 4             # uint32_t code byte offset of rel32 placeholder
patch_target:
    .space 1024 * 4             # uint32_t target PC
patch_kind:
    .space 1024                 # uint8_t kind (IR / OOB / GAS / CAP)
.global anvil_last_blind_key
anvil_last_blind_key:
    .long 0
.global anvil_last_code_len
anvil_last_code_len:
    .quad 0

.section .text

# Helper: pick a gadget-free 32-bit XOR blinding cookie K for imm32 (edi)
# Uses SYS_getrandom seed and guarantees neither K nor (imm32 ^ K) contains 0x0F, 0xCD, or 0xC3!
# Returns K in eax.
pick_safe_blind_key:
    push rbx
    push r12
    sub rsp, 16
    mov r12d, edi               # save imm32
    lea rdi, [rsp]
    mov esi, 4
    xor edx, edx
    call sys_getrandom
    mov ebx, dword ptr [rsp]
    test ebx, ebx
    jnz .Lpk_check
    mov ebx, 0x5A3C9617         # non-zero fallback if entropy zero
.Lpk_check:
    # Check K itself
    mov edi, ebx
    call anvil_imm32_has_gadget
    test eax, eax
    jnz .Lpk_retry
    # Check (imm32 ^ K)
    mov edi, r12d
    xor edi, ebx
    call anvil_imm32_has_gadget
    test eax, eax
    jnz .Lpk_retry
    mov eax, ebx
    mov [rip + anvil_last_blind_key], eax
    add rsp, 16
    pop r12
    pop rbx
    ret
.Lpk_retry:
    # Deterministic Weyl step + bit mix until both K and imm^K are 100% gadget-free
    add ebx, 0x9E3779B9
    rol ebx, 7
    xor ebx, 0x243F6A88
    jmp .Lpk_check

# Helper: record rel32 patch site at current emit offset (r13 - rbx)
# Args: edi = target_pc, esi = kind; clobbers rax, rcx
# Expects: rbx = jit_buf_base, r13 = cur_emit_ptr, rbp = patch_count (updated!)
record_patch:
    mov rax, r13
    sub rax, rbx                # code_off = cur - base
    lea rcx, [rip + patch_code_off]
    mov dword ptr [rcx + rbp*4], eax
    lea rcx, [rip + patch_target]
    mov dword ptr [rcx + rbp*4], edi
    lea rcx, [rip + patch_kind]
    mov byte ptr [rcx + rbp], sil
    inc rbp
    mov dword ptr [r13], 0      # placeholder rel32
    add r13, 4
    ret

# Helper: emit 2-register 64-bit ALU op (opcode in r8b, vd in r9d, vs in r10d)
# Encodes: REX.W(R=rex[vs], B=rex[vd]) + opcode + ModRM(11, low3[vs], low3[vd])
emit_alu_rr:
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r10]     # rex[vs] -> R
    shl ecx, 2
    movzx edx, byte ptr [rax + r9]      # rex[vd] -> B
    or ecx, edx
    or ecx, 0x48
    mov byte ptr [r13], cl
    mov byte ptr [r13 + 1], r8b
    lea rax, [rip + reg_low3]
    movzx ecx, byte ptr [rax + r10]     # low3[vs]
    shl ecx, 3
    movzx edx, byte ptr [rax + r9]      # low3[vd]
    or ecx, edx
    or ecx, 0xC0
    mov byte ptr [r13 + 2], cl
    add r13, 3
    ret

# Helper: emit mov r10, <vreg> (vreg index in r9d)
emit_mov_r10_vreg:
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]      # rex[vreg] -> R
    shl ecx, 2
    or ecx, 0x49                        # W=1, B=1 (r10)
    mov byte ptr [r13], cl
    mov byte ptr [r13 + 1], 0x89
    lea rax, [rip + reg_low3]
    movzx ecx, byte ptr [rax + r9]
    shl ecx, 3
    or ecx, 0xC2                        # mod=11, rm=2 (r10)
    mov byte ptr [r13 + 2], cl
    add r13, 3
    ret

# Helper: emit mov r11, <vreg> (vreg index in r9d)
emit_mov_r11_vreg:
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]      # rex[vreg] -> R
    shl ecx, 2
    or ecx, 0x49                        # W=1, B=1 (r11)
    mov byte ptr [r13], cl
    mov byte ptr [r13 + 1], 0x89
    lea rax, [rip + reg_low3]
    movzx ecx, byte ptr [rax + r9]
    shl ecx, 3
    or ecx, 0xC3                        # mod=11, rm=3 (r11)
    mov byte ptr [r13 + 2], cl
    add r13, 3
    ret

# Helper: emit inline back-edge gas check (dec r14; jz trap_gas_stub)
emit_backedge_gas:
    mov byte ptr [r13 + 0], 0x49        # dec r14
    mov byte ptr [r13 + 1], 0xFF
    mov byte ptr [r13 + 2], 0xCE
    mov byte ptr [r13 + 3], 0x0F        # jz rel32 (trap_gas)
    mov byte ptr [r13 + 4], 0x84
    add r13, 5
    xor edi, edi
    mov esi, PATCH_KIND_GAS
    call record_patch
    ret

# ==============================================================================
# ssize_t anvil_jit_compile(
#     const uint64_t *prog  /* rdi */,
#     size_t n_insns        /* rsi */,
#     uint8_t *out_buf      /* rdx */,
#     int enable_blinding   /* ecx */
# )
# Returns emitted x86-64 machine-code byte length (>0), or -1 on error.
# ==============================================================================
.global anvil_jit_compile
anvil_jit_compile:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 24

    mov [rsp + 0], rdi          # prog ptr
    mov [rsp + 8], rsi          # n_insns
    mov [rsp + 16], rcx         # enable_blinding flag
    mov rbx, rdx                # rbx = out_buf base
    mov r13, rdx                # r13 = cur_emit_ptr
    xor rbp, rbp                # rbp = patch_count = 0
    xor r12, r12                # r12 = pc = 0

.Ljit_loop:
    cmp r12, [rsp + 8]
    jae .Ljit_emit_stubs

    # Record native byte offset for this IR PC
    mov rax, r13
    sub rax, rbx
    lea rcx, [rip + pc_offsets]
    mov dword ptr [rcx + r12*4], eax

    # Fetch 64-bit AnvilIR instruction
    mov rdi, [rsp + 0]
    mov r14, [rdi + r12*8]      # r14 = raw 64-bit IR word

    movzx r15d, r14b            # r15d = opcode
    mov r9, r14
    shr r9, 8
    mov r10, r9
    and r9d, 0x0F               # r9d  = vd
    shr r10d, 4
    and r10d, 0x0F              # r10d = vs

    # Dispatch on opcode
    cmp r15d, OP_HALT
    je .Lop_halt
    cmp r15d, OP_MOVI
    je .Lop_movi
    cmp r15d, OP_MOV
    je .Lop_mov
    cmp r15d, OP_ADD
    je .Lop_add
    cmp r15d, OP_SUB
    je .Lop_sub
    cmp r15d, OP_IMUL
    je .Lop_imul
    cmp r15d, OP_XOR
    je .Lop_xor
    cmp r15d, OP_AND
    je .Lop_and
    cmp r15d, OP_OR
    je .Lop_or
    cmp r15d, OP_SHLI
    je .Lop_shli
    cmp r15d, OP_SHRI
    je .Lop_shri
    cmp r15d, OP_ADDI
    je .Lop_addi
    cmp r15d, OP_DIV
    je .Lop_div
    cmp r15d, OP_LOAD64
    je .Lop_load64
    cmp r15d, OP_STORE64
    je .Lop_store64
    cmp r15d, OP_JMP
    je .Lop_jmp
    cmp r15d, OP_JZ
    je .Lop_jz
    cmp r15d, OP_JNZ
    je .Lop_jnz
    cmp r15d, OP_JLT
    je .Lop_jlt
    cmp r15d, OP_JGE
    je .Lop_jge
    cmp r15d, OP_HCALL
    je .Lop_hcall
    cmp r15d, OP_GUARD_PROBE
    je .Lop_guard_probe
    jmp .Ljit_err

# --- OP_HALT: mov rdx, rax; xor eax, eax; ret ---
.Lop_halt:
    mov byte ptr [r13 + 0], 0x48        # mov rdx, rax
    mov byte ptr [r13 + 1], 0x89
    mov byte ptr [r13 + 2], 0xC2
    mov byte ptr [r13 + 3], 0x31        # xor eax, eax (status = TRAP_OK = 0)
    mov byte ptr [r13 + 4], 0xC0
    mov byte ptr [r13 + 5], 0xC3        # ret
    add r13, 6
    jmp .Ljit_next

# --- OP_MOVI vd, imm32 (with SYS_getrandom Constant Blinding!) ---
.Lop_movi:
    mov r11, r14
    shr r11, 32                         # r11d = imm32
    cmp qword ptr [rsp + 16], 0         # enable_blinding == 0?
    je .Lmovi_raw
    test r11d, r11d
    jz .Lmovi_zero                      # zero needs no blinding (xor r32, r32)

    # Constant Blinding: mov vd, (imm32 ^ K); xor vd, K
    push r9
    push r11
    mov edi, r11d
    call pick_safe_blind_key            # eax = safe K
    pop r11
    pop r9
    mov r8d, eax                        # r8d = K
    xor r11d, r8d                       # r11d = blinded = imm32 ^ K

    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]
    or ecx, 0x48
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r9]

    # Emit: mov vd, sign_ext(blinded)
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0xC7
    mov eax, edx
    or eax, 0xC0
    mov byte ptr [r13 + 2], al
    mov dword ptr [r13 + 3], r11d
    # Emit: xor vd, sign_ext(K)
    mov byte ptr [r13 + 7], cl
    mov byte ptr [r13 + 8], 0x81
    mov eax, edx
    or eax, 0xF0
    mov byte ptr [r13 + 9], al
    mov dword ptr [r13 + 10], r8d
    add r13, 14
    jmp .Ljit_next

.Lmovi_zero:
    # xor vd32, vd32 (zero-extends cleanly to 64 bits)
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]
    test ecx, ecx
    jz .Lmovi_z_norex
    mov byte ptr [r13], 0x45            # REX.R | REX.B
    inc r13
.Lmovi_z_norex:
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r9]
    mov eax, edx
    shl eax, 3
    or eax, edx
    or eax, 0xC0
    mov byte ptr [r13 + 0], 0x31
    mov byte ptr [r13 + 1], al
    add r13, 2
    jmp .Ljit_next

.Lmovi_raw:
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]
    or ecx, 0x48
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r9]
    or edx, 0xC0
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0xC7
    mov byte ptr [r13 + 2], dl
    mov dword ptr [r13 + 3], r11d
    add r13, 7
    jmp .Ljit_next

.Lop_mov:
    mov r8b, 0x89
    call emit_alu_rr
    jmp .Ljit_next
.Lop_add:
    mov r8b, 0x01
    call emit_alu_rr
    jmp .Ljit_next
.Lop_sub:
    mov r8b, 0x29
    call emit_alu_rr
    jmp .Ljit_next
.Lop_xor:
    mov r8b, 0x31
    call emit_alu_rr
    jmp .Ljit_next
.Lop_and:
    mov r8b, 0x21
    call emit_alu_rr
    jmp .Ljit_next
.Lop_or:
    mov r8b, 0x09
    call emit_alu_rr
    jmp .Ljit_next

# --- OP_IMUL vd, vs (0F AF puts vd in ModRM.reg, vs in ModRM.rm!) ---
.Lop_imul:
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]      # rex[vd] -> R
    shl ecx, 2
    movzx edx, byte ptr [rax + r10]     # rex[vs] -> B
    or ecx, edx
    or ecx, 0x48
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0x0F
    mov byte ptr [r13 + 2], 0xAF
    lea rax, [rip + reg_low3]
    movzx ecx, byte ptr [rax + r9]
    shl ecx, 3
    movzx edx, byte ptr [rax + r10]
    or ecx, edx
    or ecx, 0xC0
    mov byte ptr [r13 + 3], cl
    add r13, 4
    jmp .Ljit_next

# --- OP_SHLI / OP_SHRI vd, (aux16 & 63) ---
.Lop_shli:
    mov r8b, 0xE0
    jmp .Lshift_common
.Lop_shri:
    mov r8b, 0xE8
.Lshift_common:
    mov r11, r14
    shr r11, 16
    and r11d, 63
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]
    or ecx, 0x48
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r9]
    or dl, r8b
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0xC1
    mov byte ptr [r13 + 2], dl
    mov byte ptr [r13 + 3], r11b
    add r13, 4
    jmp .Ljit_next

# --- OP_ADDI vd, imm32 (blinds gadget immediates via r10 when blinding enabled!) ---
.Lop_addi:
    mov r11, r14
    shr r11, 32
    cmp qword ptr [rsp + 16], 0
    je .Laddi_raw
    push r9
    push r11
    mov edi, r11d
    call anvil_imm32_has_gadget
    pop r11
    pop r9
    test eax, eax
    jz .Laddi_raw
    # Blinded add: mov r10, imm32^K; xor r10, K; add vd, r10
    push r9
    push r11
    mov edi, r11d
    call pick_safe_blind_key
    pop r11
    pop r9
    mov r8d, eax                        # K
    xor r11d, r8d                       # blinded
    mov byte ptr [r13 + 0], 0x49        # mov r10, sign_ext(blinded)
    mov byte ptr [r13 + 1], 0xC7
    mov byte ptr [r13 + 2], 0xC2
    mov dword ptr [r13 + 3], r11d
    mov byte ptr [r13 + 7], 0x49        # xor r10, sign_ext(K)
    mov byte ptr [r13 + 8], 0x81
    mov byte ptr [r13 + 9], 0xF2
    mov dword ptr [r13 + 10], r8d
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]
    or ecx, 0x4C                        # W=1, R=1 (r10), B=rex[vd]
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r9]
    or edx, 0xD0                        # mod=11, reg=2 (r10), rm=low3[vd]
    mov byte ptr [r13 + 14], cl         # add vd, r10
    mov byte ptr [r13 + 15], 0x01
    mov byte ptr [r13 + 16], dl
    add r13, 17
    jmp .Ljit_next
.Laddi_raw:
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]
    or ecx, 0x48
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r9]
    or edx, 0xC0
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0x81
    mov byte ptr [r13 + 2], dl
    mov dword ptr [r13 + 3], r11d
    add r13, 7
    jmp .Ljit_next

# --- OP_DIV vd, vs (hardware signed 64-bit idiv; triggers real #DE/SIGFPE on vs==0!) ---
.Lop_div:
    push r9                             # save vd
    # 1. r11 = vs
    mov r9d, r10d
    call emit_mov_r11_vreg
    # 2. r10 = vd
    mov r9d, dword ptr [rsp]
    call emit_mov_r10_vreg
    # 3. push rax; push rdx; mov rax, r10; cqo; idiv r11; mov r10, rax; pop rdx; pop rax
    mov byte ptr [r13 + 0], 0x50        # push rax
    mov byte ptr [r13 + 1], 0x52        # push rdx
    mov byte ptr [r13 + 2], 0x4C        # mov rax, r10
    mov byte ptr [r13 + 3], 0x89
    mov byte ptr [r13 + 4], 0xD0
    mov byte ptr [r13 + 5], 0x48        # cqo
    mov byte ptr [r13 + 6], 0x99
    mov byte ptr [r13 + 7], 0x49        # idiv r11
    mov byte ptr [r13 + 8], 0xF7
    mov byte ptr [r13 + 9], 0xFB
    mov byte ptr [r13 + 10], 0x49       # mov r10, rax
    mov byte ptr [r13 + 11], 0x89
    mov byte ptr [r13 + 12], 0xC2
    mov byte ptr [r13 + 13], 0x5A       # pop rdx
    mov byte ptr [r13 + 14], 0x58       # pop rax
    add r13, 15
    # 4. mov vd, r10
    pop r9
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]
    or ecx, 0x4C                        # W=1, R=1 (r10), B=rex[vd]
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r9]
    or edx, 0xD0                        # mod=11, reg=2 (r10), rm=low3[vd]
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0x89
    mov byte ptr [r13 + 2], dl
    add r13, 3
    jmp .Ljit_next

# --- OP_LOAD64 vd, [vs + imm32] with Inline Hardware SFI Bounds Check ---
.Lop_load64:
    push r9                             # save vd
    mov r9d, r10d                       # addr reg = vs
    call emit_mov_r10_vreg
    mov r11, r14
    shr r11, 32                         # imm32 offset
    test r11d, r11d
    jz .Lld_cmp
    mov byte ptr [r13 + 0], 0x49        # add r10, sign_ext(imm32)
    mov byte ptr [r13 + 1], 0x81
    mov byte ptr [r13 + 2], 0xC2
    mov dword ptr [r13 + 3], r11d
    add r13, 7
.Lld_cmp:
    # Inline wrap-safe unsigned SFI check: cmp r10, 0xFFF8; ja trap_oob
    mov byte ptr [r13 + 0], 0x49
    mov byte ptr [r13 + 1], 0x81
    mov byte ptr [r13 + 2], 0xFA
    mov dword ptr [r13 + 3], 0xFFF8
    mov byte ptr [r13 + 7], 0x0F
    mov byte ptr [r13 + 8], 0x87        # ja rel32
    add r13, 9
    xor edi, edi
    mov esi, PATCH_KIND_OOB
    call record_patch

    # mov vd, QWORD PTR [r12 + r10]
    pop r9
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r9]
    shl ecx, 2
    or ecx, 0x4B                        # W=1, X=1 (r10), B=1 (r12)
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r9]
    shl edx, 3
    or edx, 0x04                        # mod=00, rm=4 (SIB)
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0x8B
    mov byte ptr [r13 + 2], dl
    mov byte ptr [r13 + 3], 0x14        # SIB: [r12 + r10*1]
    add r13, 4
    jmp .Ljit_next

# --- OP_STORE64 [vd + imm32], vs with Inline Hardware SFI Bounds Check ---
.Lop_store64:
    push r10                            # save vs (value reg)
    call emit_mov_r10_vreg              # addr reg = vd (already in r9d)
    mov r11, r14
    shr r11, 32
    test r11d, r11d
    jz .Lst_cmp
    mov byte ptr [r13 + 0], 0x49        # add r10, sign_ext(imm32)
    mov byte ptr [r13 + 1], 0x81
    mov byte ptr [r13 + 2], 0xC2
    mov dword ptr [r13 + 3], r11d
    add r13, 7
.Lst_cmp:
    # Inline wrap-safe unsigned SFI check: cmp r10, 0xFFF8; ja trap_oob
    mov byte ptr [r13 + 0], 0x49
    mov byte ptr [r13 + 1], 0x81
    mov byte ptr [r13 + 2], 0xFA
    mov dword ptr [r13 + 3], 0xFFF8
    mov byte ptr [r13 + 7], 0x0F
    mov byte ptr [r13 + 8], 0x87        # ja rel32
    add r13, 9
    xor edi, edi
    mov esi, PATCH_KIND_OOB
    call record_patch

    # mov QWORD PTR [r12 + r10], vs
    pop r10
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r10]
    shl ecx, 2
    or ecx, 0x4B
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r10]
    shl edx, 3
    or edx, 0x04
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0x89
    mov byte ptr [r13 + 2], dl
    mov byte ptr [r13 + 3], 0x14
    add r13, 4
    jmp .Ljit_next

# --- OP_JMP target ---
.Lop_jmp:
    mov r11, r14
    shr r11, 16
    and r11d, 0xFFFF
    cmp r11, r12
    ja .Ljmp_fwd
    push r11
    call emit_backedge_gas
    pop r11
.Ljmp_fwd:
    mov byte ptr [r13], 0xE9            # jmp rel32
    inc r13
    mov edi, r11d
    mov esi, PATCH_KIND_IR
    call record_patch
    jmp .Ljit_next

# --- OP_JZ / OP_JNZ vs, target ---
.Lop_jz:
    mov r8b, 0x84
    jmp .Ljz_common
.Lop_jnz:
    mov r8b, 0x85
.Ljz_common:
    mov r11, r14
    shr r11, 16
    and r11d, 0xFFFF
    cmp r11, r12
    ja .Ljz_test
    push r8
    push r10
    push r11
    call emit_backedge_gas
    pop r11
    pop r10
    pop r8
.Ljz_test:
    # test vs, vs
    lea rax, [rip + reg_rex]
    movzx ecx, byte ptr [rax + r10]
    mov edx, ecx
    shl ecx, 2
    or ecx, edx
    or ecx, 0x48
    lea rax, [rip + reg_low3]
    movzx edx, byte ptr [rax + r10]
    mov eax, edx
    shl eax, 3
    or eax, edx
    or eax, 0xC0
    mov byte ptr [r13 + 0], cl
    mov byte ptr [r13 + 1], 0x85
    mov byte ptr [r13 + 2], al
    mov byte ptr [r13 + 3], 0x0F
    mov byte ptr [r13 + 4], r8b
    add r13, 5
    mov edi, r11d
    mov esi, PATCH_KIND_IR
    call record_patch
    jmp .Ljit_next

# --- OP_JLT / OP_JGE vd, vs, target ---
.Lop_jlt:
    mov r8b, 0x8C
    jmp .Ljcmp_common
.Lop_jge:
    mov r8b, 0x8D
.Ljcmp_common:
    mov r11, r14
    shr r11, 16
    and r11d, 0xFFFF
    cmp r11, r12
    ja .Ljcmp_emit
    push r8
    push r9
    push r10
    push r11
    call emit_backedge_gas
    pop r11
    pop r10
    pop r9
    pop r8
.Ljcmp_emit:
    push r8
    push r11
    mov r8b, 0x39                       # cmp vd, vs
    call emit_alu_rr
    pop r11
    pop r8
    mov byte ptr [r13 + 0], 0x0F
    mov byte ptr [r13 + 1], r8b
    add r13, 2
    mov edi, r11d
    mov esi, PATCH_KIND_IR
    call record_patch
    jmp .Ljit_next

# --- OP_HCALL imm32 (capability gate: requires (r15 & imm32) != 0) ---
.Lop_hcall:
    mov r11, r14
    shr r11, 32
    # mov r10d, imm32 (41 BA imm32); test r15, r10 (4D 85 D7); jz trap_cap
    mov byte ptr [r13 + 0], 0x41
    mov byte ptr [r13 + 1], 0xBA
    mov dword ptr [r13 + 2], r11d
    mov byte ptr [r13 + 6], 0x4D
    mov byte ptr [r13 + 7], 0x85
    mov byte ptr [r13 + 8], 0xD7
    mov byte ptr [r13 + 9], 0x0F
    mov byte ptr [r13 + 10], 0x84
    add r13, 11
    xor edi, edi
    mov esi, PATCH_KIND_CAP
    call record_patch
    jmp .Ljit_next

# --- OP_GUARD_PROBE: deliberately loads [r12 - 16] inside PROT_NONE underflow guard page ---
.Lop_guard_probe:
    # mov rax, QWORD PTR [r12 - 16] -> 49 8B 44 24 F0
    mov byte ptr [r13 + 0], 0x49
    mov byte ptr [r13 + 1], 0x8B
    mov byte ptr [r13 + 2], 0x44
    mov byte ptr [r13 + 3], 0x24
    mov byte ptr [r13 + 4], 0xF0
    add r13, 5
    jmp .Ljit_next

.Ljit_next:
    inc r12
    jmp .Ljit_loop

# ==============================================================================
# Emit 3 Compact Native Trap Epilogue Stubs & Resolve All Rel32 Branch Patches
# ==============================================================================
.Ljit_emit_stubs:
    # Stub 1: TRAP_OOB_MEMORY (eax = 3; xor edx, edx; ret)
    mov r8, r13
    sub r8, rbx                         # r8 = off_oob
    mov byte ptr [r13 + 0], 0xB8
    mov dword ptr [r13 + 1], 3
    mov byte ptr [r13 + 5], 0x31
    mov byte ptr [r13 + 6], 0xD2
    mov byte ptr [r13 + 7], 0xC3
    add r13, 8

    # Stub 2: TRAP_OUT_OF_GAS (eax = 4; xor edx, edx; ret)
    mov r9, r13
    sub r9, rbx                         # r9 = off_gas
    mov byte ptr [r13 + 0], 0xB8
    mov dword ptr [r13 + 1], 4
    mov byte ptr [r13 + 5], 0x31
    mov byte ptr [r13 + 6], 0xD2
    mov byte ptr [r13 + 7], 0xC3
    add r13, 8

    # Stub 3: TRAP_CAP_DENIED (eax = 8; xor edx, edx; ret)
    mov r10, r13
    sub r10, rbx                        # r10 = off_cap
    mov byte ptr [r13 + 0], 0xB8
    mov dword ptr [r13 + 1], 8
    mov byte ptr [r13 + 5], 0x31
    mov byte ptr [r13 + 6], 0xD2
    mov byte ptr [r13 + 7], 0xC3
    add r13, 8

    # Pass 2: Patch every rel32 displacement
    xor rcx, rcx
.Lpatch_loop:
    cmp rcx, rbp
    jae .Ljit_done
    lea rax, [rip + patch_code_off]
    mov r11d, dword ptr [rax + rcx*4]   # patch_pos
    lea rax, [rip + patch_kind]
    movzx edx, byte ptr [rax + rcx]

    cmp edx, PATCH_KIND_OOB
    je .Lp_use_oob
    cmp edx, PATCH_KIND_GAS
    je .Lp_use_gas
    cmp edx, PATCH_KIND_CAP
    je .Lp_use_cap

    # PATCH_KIND_IR: target offset = pc_offsets[patch_target[rcx]]
    lea rax, [rip + patch_target]
    mov edi, dword ptr [rax + rcx*4]
    lea rax, [rip + pc_offsets]
    mov eax, dword ptr [rax + rdi*4]
    jmp .Lp_apply
.Lp_use_oob:
    mov eax, r8d
    jmp .Lp_apply
.Lp_use_gas:
    mov eax, r9d
    jmp .Lp_apply
.Lp_use_cap:
    mov eax, r10d
.Lp_apply:
    # rel32 = target_off - (patch_pos + 4)
    mov edx, r11d
    add edx, 4
    sub eax, edx
    mov dword ptr [rbx + r11], eax
    inc rcx
    jmp .Lpatch_loop

.Ljit_done:
    mov rax, r13
    sub rax, rbx
    mov [rip + anvil_last_code_len], rax
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.Ljit_err:
    mov rax, -1
    add rsp, 24
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
