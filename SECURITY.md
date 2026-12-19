# Security Policy & Responsible Research Scope

## Defensive Scope

`anvil-asm` (`https://github.com/jdishongh3/anvil-asm`) is a 100% pure x86-64 assembly, zero-libc defensive research implementation of modern JIT sandbox mitigations:
- Strict hardware W^X code generation (`mmap(RW)` -> `mprotect(RX)`, verified against `/proc/self/maps`)
- `SYS_getrandom`-seeded constant blinding defeating JIT-spray (`0F 05` / `CD 80`) gadget smuggling
- Inline Software Fault Isolation (SFI) bounds guards + hardware `PROT_NONE` arena guard pages
- Bare-metal `SYS_rt_sigaction` / `SYS_rt_sigreturn` `#PF` (`SIGSEGV`) & `#DE` (`SIGFPE`) fault recovery
- Hand-assembled Linux kernel `seccomp-BPF` syscall containment (`SIGSYS`)

All breakout probes in `src/chaos.s` are self-contained synthetic fixtures verifying isolation boundaries strictly within the local process.

## Reporting a Vulnerability

If you discover a JIT codegen defect, constant-blinding bypass, SFI escape, or signal-recovery bug in `anvil-asm`, please report it privately via a GitHub Security Advisory at:
`https://github.com/jdishongh3/anvil-asm/security/advisories/new`
