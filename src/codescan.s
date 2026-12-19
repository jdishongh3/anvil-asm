.intel_syntax noprefix

# ==============================================================================
# src/codescan.s — Pre-Exec x86-64 Machine-Code JIT-Spray Gadget Scanner
# ==============================================================================
# Scans every byte offset [0 .. len-2] of a JIT-emitted x86-64 buffer BEFORE
# mprotect(PROT_READ|PROT_EXEC) to verify ZERO dangerous kernel-trap opcodes
# were smuggled via immediate constants (JIT-spray attack defense):
#   - 0x0F 0x05  (syscall)
#   - 0x0F 0x34  (sysenter)
#   - 0xCD 0x80  (int 0x80)
# ==============================================================================

.section .text

# uint64_t anvil_scan_jit_gadgets(const uint8_t *buf /*rdi*/, size_t len /*rsi*/)
# Returns number of forbidden 2-byte trap gadget sequences found (0 = clean).
.global anvil_scan_jit_gadgets
anvil_scan_jit_gadgets:
    xor rax, rax                # gadget_count = 0
    cmp rsi, 2
    jb .Lscan_done
    dec rsi                     # scan up to len - 1
    xor rcx, rcx
.Lscan_loop:
    cmp rcx, rsi
    jae .Lscan_done
    movzx edx, word ptr [rdi + rcx]
    cmp dx, 0x050F              # little-endian 0F 05 (syscall)
    je .Lscan_hit
    cmp dx, 0x340F              # little-endian 0F 34 (sysenter)
    je .Lscan_hit
    cmp dx, 0x80CD              # little-endian CD 80 (int 0x80)
    je .Lscan_hit
    inc rcx
    jmp .Lscan_loop
.Lscan_hit:
    inc rax
    inc rcx
    jmp .Lscan_loop
.Lscan_done:
    ret

# int anvil_imm32_has_gadget(uint32_t imm /*edi*/)
# Checks whether the 4 bytes of imm32 contain 0F 05, 0F 34, CD 80, or end in 0F/CD
# (which could form a gadget with an adjacent instruction byte!).
# Returns 1 if unsafe, 0 if completely gadget-free.
.global anvil_imm32_has_gadget
anvil_imm32_has_gadget:
    mov eax, edi
    # Reject any byte equal to 0x0F or 0xCD or 0xC3 (extra-strict constant blinding!)
    mov ecx, 4
.Limm_loop:
    cmp al, 0x0F
    je .Limm_bad
    cmp al, 0xCD
    je .Limm_bad
    cmp al, 0xC3
    je .Limm_bad
    shr eax, 8
    dec ecx
    jnz .Limm_loop
    xor eax, eax
    ret
.Limm_bad:
    mov eax, 1
    ret

.section .note.GNU-stack,"",@progbits
