.intel_syntax noprefix

# ==============================================================================
# src/sys.s — Zero-Libc Raw Linux x86-64 Syscall ABI & Formatting Primitives
# ==============================================================================

.section .rodata
hex_digits:
    .ascii "0123456789abcdef"

.section .text

# long sys_write(int fd, const void *buf, size_t len)
.global sys_write
sys_write:
    mov eax, 1                  # SYS_write
    syscall
    ret

# long sys_read(int fd, void *buf, size_t len)
.global sys_read
sys_read:
    xor eax, eax                # SYS_read (0)
    syscall
    ret

# long sys_close(int fd)
.global sys_close
sys_close:
    mov eax, 3                  # SYS_close
    syscall
    ret

# void *sys_mmap(void *addr, size_t len, int prot, int flags, int fd, off_t off)
.global sys_mmap
sys_mmap:
    mov eax, 9                  # SYS_mmap
    mov r10, rcx
    syscall
    ret

# long sys_mprotect(void *addr, size_t len, int prot)
.global sys_mprotect
sys_mprotect:
    mov eax, 10                 # SYS_mprotect
    syscall
    ret

# long sys_munmap(void *addr, size_t len)
.global sys_munmap
sys_munmap:
    mov eax, 11                 # SYS_munmap
    syscall
    ret

# long sys_rt_sigaction(int sig, const void *act, void *oldact, size_t sigsetsize)
.global sys_rt_sigaction
sys_rt_sigaction:
    mov eax, 13                 # SYS_rt_sigaction
    mov r10, rcx
    syscall
    ret

# long sys_fork(void)
.global sys_fork
sys_fork:
    mov eax, 57                 # SYS_fork
    syscall
    ret

# long sys_wait4(int pid, int *wstatus, int options, void *rusage)
.global sys_wait4
sys_wait4:
    mov eax, 61                 # SYS_wait4
    mov r10, rcx
    syscall
    ret

# long sys_prctl(int opt, unsigned long a2, unsigned long a3, unsigned long a4, unsigned long a5)
.global sys_prctl
sys_prctl:
    mov eax, 157                # SYS_prctl
    mov r10, rcx
    syscall
    ret

# long sys_clock_gettime(int clk_id, void *tp)
.global sys_clock_gettime
sys_clock_gettime:
    mov eax, 228                # SYS_clock_gettime
    syscall
    ret

# void sys_exit_group(int code)
.global sys_exit_group
sys_exit_group:
    mov eax, 231                # SYS_exit_group
    syscall
    ud2

# long sys_openat(int dirfd, const char *path, int flags, int mode)
.global sys_openat
sys_openat:
    mov eax, 257                # SYS_openat
    mov r10, rcx
    syscall
    ret

# long sys_getrandom(void *buf, size_t len, unsigned int flags)
.global sys_getrandom
sys_getrandom:
    mov eax, 318                # SYS_getrandom
    syscall
    ret

# uint64_t rdtsc_serialized(void) — serialized hardware cycle counter (lfence; rdtsc)
.global rdtsc_serialized
rdtsc_serialized:
    lfence
    rdtsc
    shl rdx, 32
    or rax, rdx
    lfence
    ret

# void memzero_secure(void *ptr, size_t len) — dead-store-immune zeroization
.global memzero_secure
memzero_secure:
    mov rcx, rsi
    xor eax, eax
    rep stosb
    mfence
    ret

# size_t cstr_len(const char *s)
.global cstr_len
cstr_len:
    xor rax, rax
.Lcstr_loop:
    cmp byte ptr [rdi + rax], 0
    je .Lcstr_done
    inc rax
    jmp .Lcstr_loop
.Lcstr_done:
    ret

# int cstr_eq(const char *a, const char *b) -> 1 if equal, 0 otherwise
.global cstr_eq
cstr_eq:
    xor rcx, rcx
.Leq_loop:
    mov al, byte ptr [rdi + rcx]
    mov dl, byte ptr [rsi + rcx]
    cmp al, dl
    jne .Leq_no
    test al, al
    jz .Leq_yes
    inc rcx
    jmp .Leq_loop
.Leq_yes:
    mov eax, 1
    ret
.Leq_no:
    xor eax, eax
    ret

# void print_cstr(const char *s) — writes NUL-terminated string to stdout
.global print_cstr
print_cstr:
    push rdi
    call cstr_len
    pop rsi
    mov rdx, rax
    mov edi, 1
    jmp sys_write

# void print_u64(uint64_t val) — prints unsigned 64-bit decimal to stdout
.global print_u64
print_u64:
    sub rsp, 40
    mov rax, rdi
    lea r8, [rsp + 31]
    mov rcx, 0
    mov r9, 10
    test rax, rax
    jnz .Lu64_loop
    mov byte ptr [r8], '0'
    mov rsi, r8
    mov rdx, 1
    mov edi, 1
    call sys_write
    add rsp, 40
    ret
.Lu64_loop:
    test rax, rax
    jz .Lu64_emit
    xor edx, edx
    div r9
    add dl, '0'
    dec r8
    mov byte ptr [r8], dl
    inc rcx
    jmp .Lu64_loop
.Lu64_emit:
    mov rsi, r8
    mov rdx, rcx
    mov edi, 1
    call sys_write
    add rsp, 40
    ret

# void print_hex64(uint64_t val) — prints 0x-prefixed 16-nibble hex
.global print_hex64
print_hex64:
    sub rsp, 40
    mov byte ptr [rsp + 0], '0'
    mov byte ptr [rsp + 1], 'x'
    lea r8, [rip + hex_digits]
    mov rcx, 16
    mov rax, rdi
.Lhex64_loop:
    mov rdx, rax
    and edx, 0xF
    mov dl, byte ptr [r8 + rdx]
    mov byte ptr [rsp + 1 + rcx], dl
    shr rax, 4
    dec rcx
    jnz .Lhex64_loop
    lea rsi, [rsp]
    mov edx, 18
    mov edi, 1
    call sys_write
    add rsp, 40
    ret

# void print_hex_bytes(const uint8_t *buf, size_t len) — prints space-separated hex opcodes
.global print_hex_bytes
print_hex_bytes:
    push rbx
    push r12
    push r13
    push r14
    sub rsp, 16
    mov r12, rdi                # buf
    mov r13, rsi                # len
    xor r14, r14                # idx
    lea rbx, [rip + hex_digits]
.Lhb_loop:
    cmp r14, r13
    jge .Lhb_done
    movzx eax, byte ptr [r12 + r14]
    mov edx, eax
    shr edx, 4
    mov dl, byte ptr [rbx + rdx]
    mov byte ptr [rsp + 0], dl
    and eax, 0xF
    mov al, byte ptr [rbx + rax]
    mov byte ptr [rsp + 1], al
    mov byte ptr [rsp + 2], ' '
    lea rsi, [rsp]
    mov edx, 3
    mov edi, 1
    call sys_write
    inc r14
    jmp .Lhb_loop
.Lhb_done:
    add rsp, 16
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

.section .note.GNU-stack,"",@progbits
