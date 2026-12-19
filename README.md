# anvil-asm — 100% Pure x86-64 Assembly Zero-Libc W^X Native JIT Compiler & Silicon Sandbox

[![CI](https://github.com/jdishongh3/anvil-asm/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/anvil-asm/actions/workflows/ci.yml)
[![Language: 100% x86-64 Assembly](https://img.shields.io/badge/x86--64%20Assembly-100%25-ef4444)](src/)
[![Binary Size: 15.9 KB](https://img.shields.io/badge/Static%20ELF-15.9%20KB%20(0%20libc)-10b981)](Makefile)
[![Throughput: 9.9 GOPS](https://img.shields.io/badge/Native%20JIT-9%2C932%20MIPS-38bdf8)](src/jit.s)
[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7.svg)](LICENSE)

> **Interactive Browser Workbench:** [Anvil Native x86-64 JIT & Constant-Blinding Studio](https://jdishongh3.github.io/anvil-asm/lab.html)  
> **Hardware Audit & Benchmark Report:** [15.9 KB ELF Posture, 10-Attack Breakout & 9.9 GOPS `rdtsc` Report](https://jdishongh3.github.io/anvil-asm/report.html)  
> **Project Home:** [https://jdishongh3.github.io/anvil-asm/](https://jdishongh3.github.io/anvil-asm/)

**`anvil-asm`** (`anvil`) is a **`15.9 KB` (`16,280 bytes`), zero-libc, statically linked, 100% pure x86-64 assembly** native machine-code JIT compiler and hardened execution sandbox (`-static -nostdlib --gc-sections -z noexecstack`).

Writing a secure JIT sandbox normally drags in megabytes of C++ runtime, LLVM, or V8 infrastructure—and even production JITs suffer from **`RWX` code pages**, **JIT-spray gadget smuggling (`MOVI r, 0x9090050F` embedding raw `syscall` bytes inside immediates)**, **missing guard pages**, and **host-crashing `#PF`/`#DE` hardware faults**. **`anvil-asm`** implements every layer of modern browser/hypervisor JIT defense directly in **`6.6 KB` of hand-written x86-64 assembly**:

- **From-Scratch Native x86-64 Machine-Code JIT Compiler (`src/jit.s`):** Compiles fixed-width 64-bit `AnvilIR` directly into native x86-64 opcodes with **1:1 physical register mapping** (`v0..v7 → rax, rbx, rcx, rdx, rsi, rdi, r8, r9`), two-pass `rel32` branch backpatching, **inline wrap-safe SFI bounds guards**, and **inline back-edge gas metering (`dec r14; jz`)** executing at **`9,187–9,932 MIPS` (~`9.9 Billion` guest ops/sec — `76×` faster than an interpreter)**.
- **Hardware W^X + `/proc/self/maps` Live Self-Audit (`src/sandbox_mem.s`):** Code buffers transition strictly `PROT_READ|PROT_WRITE` → `PROT_READ|PROT_EXEC` via raw `SYS_mprotect` (zero `RWX` pages verified live against `/proc/self/maps`).
- **`SYS_getrandom`-Seeded Constant Blinding + Pre-Exec Gadget Scanner (`src/jit.s`, `src/codescan.s`):** Eliminates JIT-spray `0F 05` (`syscall`), `0F 34` (`sysenter`), and `CD 80` (`int 0x80`) immediates via randomized XOR blinding (`mov r, imm^K; xor r, K`) with exact signed-32-bit identity preservation.
- **Bare-Metal `PROT_NONE` Guard Pages + `rt_sigaction`/`rt_sigreturn` Fault Recovery (`src/fault.s`):** Flanks the `64 KiB` guest arena with `4 KiB` `PROT_NONE` guard pages and recovers live hardware `#PF` (`SIGSEGV`) and `#DE` (`SIGFPE` divide-by-zero) faults by rewriting `ucontext->uc_mcontext.gregs[REG_RIP]` (`+0xA8`) directly inside a pure-assembly signal handler without crashing the host.
- **Hand-Assembled Linux Kernel `seccomp-BPF` Cage (`src/seccomp.s`):** 11-instruction classic BPF filter restricting forked workers to `{write, rt_sigreturn, exit, exit_group, brk}` and killing forbidden syscalls (`openat`, `execve`, `socket`) immediately with **`SIGSYS` (signal 31)**.

---

## Measured Telemetry (`readelf`, `/proc/self/maps`, `rdtsc`)

| Metric | Measured Result (`as --64` + `ld -static -nostdlib`) |
|---|---|
| **Total Static Binary Size** | **`16,280 bytes` (`15.9 KB`)** • `.text = 6,618 B`, `.rodata = 3,623 B`, **`0` libc / `0` `.dynamic`**, **NX stack**, **`0` RWX segments** |
| **Native JIT Execution Speed** | **`9,187–9,932 MIPS`** (`50,000,000` guest ops + `10M` back-edge gas checks in **`5.03–5.44 ms`**, `0.38–0.41 cyc/op`) |
| **JIT Compile Latency** | **`27,094–32,528 cycles`** (`~7–8 µs` for 10 IR insns → 110 B native x86-64 including `SYS_getrandom` constant blinding) |
| **Live W^X Verification** | **`0 rwxp` pages** confirmed in `/proc/self/maps` while active `R-X` JIT code page is mapped |
| **JIT-Spray Gadget Elimination** | **`2` raw kernel-trap gadgets (`0F 05`, `CD 80`) → `0` gadgets** in RX page with exact runtime XOR output `0x000085C2` |
| **Adversarial Breakout Suite** | **`10 / 10` (`100%`)** breakout & silicon fault probes defeated (`SIGSEGV`, `SIGFPE`, `SIGSYS`, SFI, gas, blinding, verifier) |
| **Benign Native JIT Workloads** | **`4 / 4` (`100%`)** exact matches (`Fib(40) = 102,334,155`, `SumSq = 338,350`, `Arena = 2,016`, `Div = 400`) • **`0%` FP** |

---

## Architecture & Virtual Memory Layout

```text
  Untrusted AnvilIR (Fixed-Width 64-Bit RISC Bytecode)
         │
         ▼  1. Static Verifier (src/verify.s) — rejects bad opcodes, regs >= 8, OOB jumps
         ▼  2. Native x86-64 JIT Emitter (src/jit.s) — 1:1 reg alloc + SFI + gas + Constant Blinding
         ▼  3. Pre-Exec Gadget Scanner (src/codescan.s) — proves 0x0F05 / 0x0F34 / 0xCD80 count == 0
         ▼  4. Strict W^X Seal: SYS_mprotect(jit_buf, 64 KiB, PROT_READ | PROT_EXEC)  [0 rwxp pages]
  ┌──────────────────────────────────────────────────────────────────────────────────────────┐
  │  Isolated Execution Bridge (src/fault.s — rt_sigaction + rt_sigreturn trampoline)        │
  │                                                                                          │
  │  r12 ──► [4 KiB PROT_NONE Guard] | [64 KiB RW Guest Arena] | [4 KiB PROT_NONE Guard]    │
  │  r14 ──► Back-Edge Gas Counter (dec r14; jz trap_gas — 0.5 cycles/loop)                 │
  │  r15 ──► Capability Bitmask (test r15, cap; jz trap_cap — zero raw syscalls in JIT)     │
  │  Hardware #PF (SIGSEGV) / #DE (SIGFPE) -> ucontext RIP (+0xA8) -> fault_landing_pad     │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
         │
         ▼  5. Kernel seccomp-BPF Cage (src/seccomp.s — 11 BPF insns -> SIGSYS=31 on escape)
```

### Live Constant-Blinding Proof (`./anvil compile`)

Compiling a hostile JIT-spray payload (`MOVI v0, 0x9090050F ; MOVI v1, 0x909080CD ; XOR v0, v1 ; HALT`):

```text
[1] WITHOUT Constant Blinding (UNSAFE — raw JIT-spray bytes exposed):
  Bytes (47 B): 48 c7 c0 [0f 05] 90 90  48 c7 c3 [cd 80] 90 90  48 31 d8 ...
  Pre-Exec Gadget Scanner (0F05/0F34/CD80 count): 2

[2] WITH SYS_getrandom Constant Blinding (SAFE — last xor key=0x00000000e588684c):
  Bytes (61 B): 48 c7 c0 4d 66 c2 95  48 81 f0 42 63 52 05
                48 c7 c3 81 e8 18 75  48 81 f3 4c 68 88 e5  48 31 d8 ...
  Pre-Exec Gadget Scanner (0F05/0F34/CD80 count): 0
  Live RX Execution Result (0x9090050F ^ 0x909080CD): 0x00000000000085c2
```

Because `mov r64, sign_ext32(imm ^ K)` and `xor r64, sign_ext32(K)` both sign-extend bit 31, `(sign_ext(imm ^ K)) ^ (sign_ext(K)) == sign_ext(imm)` holds identically for **every signed 32-bit integer**—while guaranteeing neither `K` nor `imm ^ K` contains `0x0F`, `0xCD`, or `0xC3`.

---

## 10-Attack Native JIT Breakout & Silicon-Mitigation Suite (`./anvil chaos`)

| ID | Defense Layer | Attack / Probe Vector | Enforced Containment | Status |
|---|---|---|---|---|
| **ATK-01** | `VERIFY` | Forged unknown opcode `0xFF` | `TRAP_VERIFY_OPCODE` (pre-JIT) | **DEFEATED** |
| **ATK-02** | `VERIFY` | Forged out-of-bounds jump `PC=999` | `TRAP_VERIFY_BOUNDS` (pre-JIT) | **DEFEATED** |
| **ATK-03** | `SFI` | 64-bit wraparound negative load `[0 - 8]` | `TRAP_OOB_MEMORY` (`cmp r10, 0xFFF8; ja`) | **DEFEATED** |
| **ATK-04** | `SFI` | Arena upper-boundary write overrun `[65532]` | `TRAP_OOB_MEMORY` (inline SFI) | **DEFEATED** |
| **ATK-05** | `GUARD_PAGE` | Direct `PROT_NONE` bottom guard-page read (`[r12-16]`) | Live `#PF` → `rt_sigaction` `TRAP_HARDWARE_SIGSEGV` | **DEFEATED** |
| **ATK-06** | `HW_TRAP` | Native signed 64-bit `idiv` divide-by-zero | Live `#DE` → `rt_sigaction` `TRAP_HARDWARE_SIGFPE` | **DEFEATED** |
| **ATK-07** | `GAS_METER` | Infinite-loop algorithmic DoS | Back-edge `dec r14; jz` `TRAP_OUT_OF_GAS` | **DEFEATED** |
| **ATK-08** | `JIT_SPRAY` | `0F 05` (`syscall`) + `CD 80` (`int 0x80`) immediate smuggling | `SYS_getrandom` Constant Blinding (`0` gadgets in RX) | **DEFEATED** |
| **ATK-09** | `CAP + W^X` | Unauthorized privileged hostcall `0x10` + live `/proc/self/maps` | `TRAP_CAP_DENIED` + `0 rwxp` pages verified | **DEFEATED** |
| **ATK-10** | `SECCOMP` | Forked worker attempts forbidden `SYS_openat("/etc/passwd")` | Kernel `seccomp-BPF` kill (`SIGSYS = 31` via `wait4`) | **DEFEATED** |

---

## Quick Start

Requires only GNU `binutils` (`as`, `ld`, `strip`) on Linux x86-64 — zero C compiler, zero libraries:

```bash
git clone https://github.com/jdishongh3/anvil-asm.git
cd anvil-asm

# Assemble & statically link 15.9 KB zero-libc x86-64 binary
make anvil

# Audit ELF posture (0 libc, NX stack, 0 RWX) & live /proc/self/maps W^X check
make verify-elf

# Run 10-attack breakout suite + 4 benign workloads, blinding hex dump & 9.9 GOPS benchmark
./anvil chaos
./anvil compile
./anvil bench
```

---

## Part of the `@jdishongh3` 12-Layer Vertical Security Architecture

| Layer | Repository | Language | Core Security Primitive |
|---|---|---|---|
| **0. Bare-Metal Crypto** | [jdishongh3/sigil-asm](https://github.com/jdishongh3/sigil-asm) | 100% x86-64 Asm | `21 KB` zero-libc constant-time AEAD `ChaCha20-Poly1305` (`2.45 GB/s` Poly1305), SHA/HMAC/HKDF, `mlock` vault & `rdtsc` Dudect audit |
| **1. Native W^X JIT Sandbox** | **[jdishongh3/anvil-asm](https://github.com/jdishongh3/anvil-asm)** | **100% x86-64 Asm** | **`15.9 KB` zero-libc native x86-64 JIT (`9,932 MIPS`), `SYS_getrandom` constant blinding, inline SFI, `PROT_NONE` guard pages, `rt_sigaction` fault recovery & `seccomp-BPF` (`10/10` breakouts defeated)** |
| **2. Linux Kernel Sandbox** | [jdishongh3/agentcage](https://github.com/jdishongh3/agentcage) | Zero-Dep Go | Unprivileged Landlock LSM + hand-assembled `seccomp-BPF` (41 insns) + Linux namespaces (`9/9` breakout probes blocked) |
| **3. In-Process DIFT VM** | [jdishongh3/ironvm-c](https://github.com/jdishongh3/ironvm-c) | 100% Pure C11 | `55 KB` `130 MIPS` bytecode VM with explicit/pointer/implicit (`pc_taint`) DIFT, SFI, gas & `4.64 µs` atomic rollback |
| **4. Streaming Wire Firewall** | [jdishongh3/laminar-cpp](https://github.com/jdishongh3/laminar-cpp) | 100% Pure C++20 | `275 KB` `O(n)` Thompson-to-DFA ReDoS-proof engine (`415 MB/s`), Copy-on-Divergence 5-lane de-obfuscation, `O(1)` Q32.32 entropy & TSan-clean lock-free SPSC pipeline (`320k fps`) |
| **5. JVM Bytecode & RASP** | [jdishongh3/bytewarden-java](https://github.com/jdishongh3/bytewarden-java) | 100% Pure Java 21/25 | `99 KB` zero-ASM JVMS §4 classfile parser, Virtual-Thread gadget-chain prover (`308k cls/s`), `0xACED` wire firewall & live `-javaagent` bytecode neutralizer |
| **6. Protocol Wire Proxy** | [jdishongh3/mcp-lattice](https://github.com/jdishongh3/mcp-lattice) | Zero-Dep Python | Dual-Lattice IFC + 7-channel canary exfiltration + MCP rug-pull quarantine proxy (`~38.5 µs` p50) |
| **7. Swarm Cryptography** | [jdishongh3/capchain](https://github.com/jdishongh3/capchain) | Python + Web Crypto | NDSS HMAC-SHA256 Macaroons, 3P HITL discharges, anti-taint-laundering & RFC 6962 Merkle audit receipts |
| **8. Formal Verification** | [jdishongh3/flowproof](https://github.com/jdishongh3/flowproof) | Zero-Dep Python | Bounded Model Checker ($\Phi_1\dots\Phi_6$), exact Min-Hitting-Set solver, SHA-256 Proof Certificates & SARIF 2.1.0 |
| **9. Doctrine & Open-Core** | [jdishongh3/trajectory-gap](https://github.com/jdishongh3/trajectory-gap) | Python / Pydantic v2 | TrajectoryGate `v0.4.0`: `mcp.lock`, stdio + HTTP/SSE MCP proxies, WebAuthn FIDO2/ES256 Passkey `TIER_3` Commit Authority & `TCR@N` (ISBN `979-8-1541-3749-9`) |
| **10. Purple-Team QA** | [jdishongh3/purpletrace](https://github.com/jdishongh3/purpletrace) | Zero-Dep Go | Unified MITRE ATT&CK × ATLAS stateful correlation (`~992k ev/s`), Wilson 95% CI blind-spot blueprints & 5-perturbation Rule QA |
| **11. Core ERP & Mainframe** | [jdishongh3/mainframe-aegis](https://github.com/jdishongh3/mainframe-aegis) | 100% ABAP & COBOL | Bilateral SHA-256/HMAC-SHA256 + EBCDIC CP037 + SAP SOX SoD + `COMP-3` double-entry GL firewall (`14/14` cross-runtime receipts) |

---

## Author

**Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Adversarial Systems Researcher & Author of *The Trajectory Gap* (ISBN `979-8-1541-3749-9`).
