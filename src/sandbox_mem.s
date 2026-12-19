.intel_syntax noprefix

# ==============================================================================
# src/sandbox_mem.s — Hardware W^X JIT Allocator, PROT_NONE Guard-Page Arena &
#                     Live /proc/self/maps W^X Self-Auditor
# ==============================================================================
# Memory layout of Sandbox Data Arena (73,728 bytes = 18 x 4 KiB pages):
#   [base + 0x00000 .. base + 0x00FFF]  4 KiB PROT_NONE underflow guard page
#   [base + 0x01000 .. base + 0x10FFF] 64 KiB PROT_READ|PROT_WRITE guest arena
#   [base + 0x11000 .. base + 0x11FFF]  4 KiB PROT_NONE overflow guard page
# ==============================================================================

.equ PROT_NONE,      0
.equ PROT_READ,      1
.equ PROT_WRITE,     2
.equ PROT_EXEC,      4
.equ PROT_RW,        3
.equ PROT_RX,        5
.equ MAP_PRIV_ANON,  0x22       # MAP_PRIVATE (0x02) | MAP_ANONYMOUS (0x20)
.equ ARENA_TOTAL_SZ, 73728      # 4096 + 65536 + 4096
.equ ARENA_DATA_SZ,  65536
.equ JIT_BUF_SZ,     65536
.equ AT_FDCWD,       -100

.section .rodata
proc_maps_path:
    .asciz "/proc/self/maps"

.section .bss
.align 16
.global anvil_arena_raw_base
anvil_arena_raw_base:
    .quad 0
.global anvil_arena_base
anvil_arena_base:
    .quad 0
.global anvil_jit_buf
anvil_jit_buf:
    .quad 0
maps_read_buf:
    .space 16384

.section .text

# int anvil_mem_init(void) — allocates guard-page arena + W^X JIT buffer
# returns 0 on success, -1 on failure
.global anvil_mem_init
anvil_mem_init:
    push rbx
    # 1. mmap 73,728 bytes RW for [Guard | 64 KiB Arena | Guard]
    xor edi, edi
    mov esi, ARENA_TOTAL_SZ
    mov edx, PROT_RW
    mov ecx, MAP_PRIV_ANON
    mov r8, -1
    xor r9d, r9d
    call sys_mmap
    cmp rax, -4095
    jae .Lmem_fail
    mov [rip + anvil_arena_raw_base], rax
    mov rbx, rax

    # 2. Seal bottom 4 KiB underflow guard page as PROT_NONE
    mov rdi, rbx
    mov esi, 4096
    mov edx, PROT_NONE
    call sys_mprotect
    test rax, rax
    js .Lmem_fail

    # 3. Seal top 4 KiB overflow guard page as PROT_NONE
    lea rdi, [rbx + 4096 + ARENA_DATA_SZ]
    mov esi, 4096
    mov edx, PROT_NONE
    call sys_mprotect
    test rax, rax
    js .Lmem_fail

    lea rax, [rbx + 4096]
    mov [rip + anvil_arena_base], rax

    # 4. mmap 64 KiB JIT code buffer initially PROT_READ|PROT_WRITE (NEVER RWX!)
    xor edi, edi
    mov esi, JIT_BUF_SZ
    mov edx, PROT_RW
    mov ecx, MAP_PRIV_ANON
    mov r8, -1
    xor r9d, r9d
    call sys_mmap
    cmp rax, -4095
    jae .Lmem_fail
    mov [rip + anvil_jit_buf], rax

    xor eax, eax
    pop rbx
    ret
.Lmem_fail:
    mov eax, -1
    pop rbx
    ret

# int anvil_jit_make_rw(void) — switches JIT buffer to RW and zeroes stale opcodes
.global anvil_jit_make_rw
anvil_jit_make_rw:
    mov rdi, [rip + anvil_jit_buf]
    mov esi, JIT_BUF_SZ
    mov edx, PROT_RW
    call sys_mprotect
    test rax, rax
    js .Lrw_fail
    mov rdi, [rip + anvil_jit_buf]
    mov esi, 4096               # scrub first page (covers all emitted functions)
    call memzero_secure
    xor eax, eax
    ret
.Lrw_fail:
    mov eax, -1
    ret

# int anvil_jit_seal_rx(void) — W^X seal: drops PROT_WRITE, grants PROT_READ|PROT_EXEC
.global anvil_jit_seal_rx
anvil_jit_seal_rx:
    mov rdi, [rip + anvil_jit_buf]
    mov esi, JIT_BUF_SZ
    mov edx, PROT_RX
    call sys_mprotect
    ret

# void anvil_arena_clear(void) — zeroes guest 64 KiB arena between executions
.global anvil_arena_clear
anvil_arena_clear:
    mov rdi, [rip + anvil_arena_base]
    mov esi, ARENA_DATA_SZ
    jmp memzero_secure

# void anvil_mem_cleanup(void) — scrubs and unmaps arena + JIT buffer on exit
.global anvil_mem_cleanup
anvil_mem_cleanup:
    mov rdi, [rip + anvil_arena_base]
    test rdi, rdi
    jz .Lcl_jit
    mov esi, ARENA_DATA_SZ
    call memzero_secure
    mov rdi, [rip + anvil_arena_raw_base]
    mov esi, ARENA_TOTAL_SZ
    call sys_munmap
.Lcl_jit:
    mov rdi, [rip + anvil_jit_buf]
    test rdi, rdi
    jz .Lcl_done
    mov esi, JIT_BUF_SZ
    call sys_munmap
.Lcl_done:
    ret

# int anvil_audit_proc_maps_wx(void)
# Opens /proc/self/maps and scans for any "rwxp" mapping.
# Returns 0 if strict W^X holds (0 RWX pages), or count of RWX pages (>0) / -1 on error.
.global anvil_audit_proc_maps_wx
anvil_audit_proc_maps_wx:
    push rbx
    push r12
    push r13

    mov edi, AT_FDCWD
    lea rsi, [rip + proc_maps_path]
    xor edx, edx                # O_RDONLY
    xor ecx, ecx
    call sys_openat
    test rax, rax
    js .Lmaps_err
    mov r12, rax                # fd
    xor r13, r13                # rwx_count = 0

.Lmaps_read_loop:
    mov rdi, r12
    lea rsi, [rip + maps_read_buf]
    mov edx, 16384
    call sys_read
    test rax, rax
    jle .Lmaps_eof
    mov rcx, rax
    lea rbx, [rip + maps_read_buf]
    cmp rcx, 4
    jb .Lmaps_read_loop
    sub rcx, 3
    xor r8, r8
.Lmaps_scan:
    cmp r8, rcx
    jae .Lmaps_read_loop
    cmp dword ptr [rbx + r8], 0x70787772    # little-endian "rwxp"
    jne .Lmaps_next
    inc r13
.Lmaps_next:
    inc r8
    jmp .Lmaps_scan

.Lmaps_eof:
    mov rdi, r12
    call sys_close
    mov rax, r13
    pop r13
    pop r12
    pop rbx
    ret

.Lmaps_err:
    mov rax, -1
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
