# FACEIT Kernel Driver: Griffin VM and Native Callbacks

Analysis of `FACEIT_AC.sys` (`63,224,520` bytes), covering the `59.26 MiB` Griffin `.grfn1` virtualizer, the `267`-slot adjacent XOR dynamic IAT, the unvirtualized recursive Ring-0 FNV-1a export resolver, in-place trace-guided lifting of all **565 / 565** virtualized functions (`0` IDA decompiler syntax errors; see lifter-artifact note below), all **14 unvirtualized native `.text` callbacks and engines** (including both `ObRegisterCallbacks` handle strippers, all four minifilter callbacks, the 4-level `PML4->PTE` scanner, and the SSDT verifier), Ring-0 vs. user-mode TPM 2.0 split-ring attestation, recovered C data structures, and the 267-IAT / 565-function recovery inventory.

> **Trace-Guided Lifter Artifact Note:** Native `.text` routines are decompiled directly from the unmodified binary. Lifted `.devirt` (`0x1440xxxxx`) routines are reconstructed from concrete-emulation traces; where an emulated API stub left an output parameter unpopulated (`0`/`NULL`), constant propagation folds downstream handles, sizes, or struct offsets (e.g., `nullptr` handles, `ExAllocatePool(..., 0)`, `NULL + 0x128 -> (void *)0x128`, or `*v5 = 0`). Assembly excerpts mark skipped instructions with `...`.

## Overview

```mermaid
flowchart LR
    A["FACEIT_AC.sys (63.22 MB)\nNo Outer Packer · Intact .pdata (52,749)"] --> B["Griffin .grfn1 (59.26 MiB)\n565 .text E9 Trampolines"]
    A --> C["Dynamic Import Layer\n20 Static + 267 Adjacent XOR Pairs"]
    B --> D["Multi-Path SSA Devirtualizer\nSleigh P-Code + 4-Vector/Affine MBA"]
    C --> D
    D --> E["In-Place IDB 0x144000000..0x144029000\n565/565 Decompiled C · 164 KiB Linked x64"]
    E --> F["Devirtualized Ring-0 Engines\nHVCI 0x67 · CI.dll · EFI 0x62"]
    A --> G["14 Unvirtualized Native .text Engines\nObPreOp Process/Thread · All 4 Flt Callbacks"]
```

---

## 1. Lifted-and-Wiped `.text` Architecture

`FACEIT_AC.sys` ships as a `63.22 MB` Authenticode-signed kernel driver with **zero outer packing**. Execution begins directly at `INIT` (`0x14010E000`), jumping straight to `0x1400063E8` (`E9 CE DE 36 00` -> `0x1403742BB` in `.grfn1`).

Although `.text` exhibits Shannon entropy `7.7028`, no runtime unpacking occurs. Under Kernel-Mode Code Integrity (KMCI) and HVCI, no kernel page can be mapped writable and executable (`W^X`), and mutating `.text` triggers BugCheck `0xFC` (`ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY`). Instead, the driver uses a two-step **lifted-and-wiped** build pipeline:

1. **MSVC 14.44 Release Build:** Compiles the core driver with `/GS` stack cookies, preserving an unstripped `RSDS` debug record (`C:\b\18855235363\driver\x64\Release\FACEIT_AC.pdb`).
2. **Griffin `.grfn1` Function Lifting:** Extracts `565` functions out of `.text`, emits flattened MBA native islands into `.grfn1` (`59.26 MiB` @ `0x140110000`), patches a 5-byte `E9 rel32` trampoline at each lifted function's original `.text` entry address, and overwrites the remaining vacated `.text` body with pseudo-random bytes — inflating `.text` entropy to `7.7028` while leaving unvirtualized native `.text` routines completely plaintext right beside them.

The relocated `IMAGE_DIRECTORY_ENTRY_EXCEPTION` directory sits completely unencrypted at `0x1401C0AFC` inside `.grfn1` and exposes **`52,749` exact `RUNTIME_FUNCTION` records** (`420` in `.text`, `1` in `INIT`, `52,328` in `.grfn1`). Every one of the `565` `.text` `E9 rel32` trampolines hits an exact `.grfn1` `.pdata` start address:

```text
0x1400014d0: e9 6a b0 3e 00  47 09 d9 0d b9 ea bf d3 57 f4 e4 ...   ; E9 -> 0x1403EC53F, followed by random wipe
0x1400063e8: e9 ce de 36 00  7d ca 83 80 6b 63 3c 17 7f 72 8b ...   ; E9 -> 0x1403742BB (DriverEntry), random wipe
0x14000813c: e9 0c e2 47 00  f8 32 bd dd be 5c 04 43 c3 33 21 ...   ; E9 -> 0x14048634D (FltRegisterFilter), random wipe
```

---

## 2. Griffin `.grfn1` Virtualizer Internals

### 2.1 Opcode Mix Census and Anti-Disassembly Traps

Sampling `274,480` instructions across `.grfn1` exposes Griffin's statistical fingerprint: `17.61%` of the entire `59.26 MiB` code section is `imul` (affine modular-inverse virtual stack-slot addressing and polynomial MBA), paired with Boolean complementation (`not` + `and` + `add`) and branchless `cmove`/`cmovne` state selection:

| Mnemonic | Sampled Count | Share | Architectural Role in `.grfn1` |
|---|---:|---:|---|
| `mov` | `78,868` | `28.73%` | Virtual register frame (`VFrame`) loads/spills |
| `imul` | `48,345` | **`17.61%`** | Affine modular-inverse stack indexing & polynomial MBA |
| `and` | `33,596` | `12.24%` | Boolean MBA masking & flag decomposition |
| `add` | `27,075` | `9.86%` | Linear MBA terms & split-offset address arithmetic |
| `not` | `22,365` | `8.15%` | Bitwise complement pairs (`c1*x + c2*(~x)`) |
| `movabs` | `17,634` | `6.42%` | 64-bit MBA coefficients & opaque key constants |
| `or` | `8,740` | `3.18%` | Boolean MBA recombination |
| `cmove` / `cmovne` | `7,985` | `2.91%` | Branchless conditional state selection |
| `lea` | `6,981` | `2.54%` | Split-offset jump target calculation & frame shifts |
| `xor` | `6,831` | `2.49%` | MBA identities & dynamic IAT pointer decryption |
| `shr` | `4,156` | `1.51%` | Bitfield / flag extraction |

Two structural anti-disassembly traps appear across `.grfn1`:
- **`6,793` self-overlapping `eb ff f0` trampolines:** `eb ff` encodes `jmp $+1`, landing on its own second byte `ff`. At `+1`, `ff f0` executes on x86-64 hardware as the undocumented ModRM `/6` encoding of `push rax`, immediately followed by a split-offset `lea rax, [rip + disp1]; lea rax, [rax + disp2]; jmp rax` computed jump.
- **`392` `45 63 /r` (`movsxd r8d..r15d, r/m32`) instructions:** 32-bit operand-size `MOVSXD` without `REX.W` (e.g., at `0x140122C91` directly after `0x140122C89: 4c 8b 94 24 e0 01 00 00 mov r10, [rsp+0x1e0]`), causing linear disassemblers that reject non-64-bit `MOVSXD` encodings to abort the instruction stream.

### 2.2 Three-Hop Execution Trace of a Virtualized Entry (`0x1400014D0`)

Tracing `sub_1400014D0` — whose complete semantic payload is **6 lines of C**: illustrates all three layers of a Griffin `.grfn1` entry:

**Hop 1 — Preserved MSVC Prologue and `/GS` Cookie (`0x1403EC53F`):**
```asm
0x1403ec53f: 48 89 5c 24 08       mov    qword ptr [rsp + 8], rbx
0x1403ec544: 55 56 57             push   rbp ; push rsi ; push rdi
0x1403ec547: 41 54 41 55 41 56 41 57 push r12 ; push r13 ; push r14 ; push r15
0x1403ec54f: 48 8b ec             mov    rbp, rsp
0x1403ec552: 48 81 ec 80 00 00 00 sub    rsp, 0x80
0x1403ec559: 48 8b 05 a0 aa d1 ff mov    rax, qword ptr [rip - 0x2e5560]  ; __security_cookie @ 0x140107000
0x1403ec560: 48 33 c4             xor    rax, rsp
0x1403ec563: 48 89 45 f0          mov    qword ptr [rbp - 0x10], rax
...
0x1403ec568: 49 8b f0             mov    rsi, r8
...
0x1403ec56c: 4c 8b f2             mov    r14, rdx
0x1403ec56f: e9 b3 00 00 00       jmp    0x1403ec627
...
0x1403ec627: e8 a3 af d2 ff       call   0x1401175cf                      ; enters eb ff f0 dispatcher
0x1403ec62c: ff e0                jmp    rax
```

**Hop 2 — Self-Overlapping `eb ff f0` Trap + Split-Offset Computed Jump (`0x1401175CF`):**
```asm
; Linear disassembler at +0 sees jmp $+1:
0x1401175cf: eb ff                jmp    0x1401175d0

; Actual CPU execution at +1:
0x1401175d0: ff f0                push   rax                              ; undocumented ModRM /6 push rax
0x1401175d2: 48 8d 05 c6 a7 1b 11 lea    rax, [rip + 0x111ba7c6]          ; 0x1401175d9 + 0x111ba7c6
0x1401175d9: 48 8d 80 ca 30 ea ee lea    rax, [rax - 0x1115cf36]          ; = 0x140174e69
0x1401175e0: ff e0                jmp    rax
```

**Hop 3 — Randomized `0x210`-Byte `VFrame` Spill + Dead-Noise Interleaving (`0x140174E69`):**
```asm
0x140174e69: 9c                   pushfq
0x140174e6a: 48 8d a4 24 f0 fd ff ff lea rsp, [rsp - 0x210]               ; allocate 0x210-byte Griffin VFrame
0x140174e72: 48 8b 84 24 10 02 00 00 mov rax, qword ptr [rsp + 0x210]
0x140174e7a: 48 89 84 24 c0 00 00 00 mov qword ptr [rsp + 0xc0], rax      ; RFLAGS -> VFrame[0xC0]
0x140174e82: 1a c0                sbb    al, al                           ; dead noise
0x140174e84: 48 8b 84 24 18 02 00 00 mov rax, qword ptr [rsp + 0x218]
0x140174e8c: 48 89 84 24 f0 01 00 00 mov qword ptr [rsp + 0x1f0], rax     ; RAX    -> VFrame[0x1F0]
0x140174e94: f6 c0 cb             test   al, 0xcb                         ; dead noise
0x140174e97: d1 f8                sar    eax, 1                           ; dead noise
0x140174e99: 48 89 8c 24 18 01 00 00 mov qword ptr [rsp + 0x118], rcx     ; RCX    -> VFrame[0x118]
0x140174ea1: d1 c8                ror    eax, 1                           ; dead noise
0x140174ea3: 48 89 94 24 00 02 00 00 mov qword ptr [rsp + 0x200], rdx     ; RDX    -> VFrame[0x200]
...
0x140174eac: 48 89 9c 24 c0 01 00 00 mov qword ptr [rsp + 0x1c0], rbx     ; RBX    -> VFrame[0x1C0]
...
0x140174ebc: 48 89 ac 24 b0 00 00 00 mov qword ptr [rsp + 0xb0], rbp      ; RBP    -> VFrame[0xB0]
...
0x140174ec5: 48 89 b4 24 48 01 00 00 mov qword ptr [rsp + 0x148], rsi     ; RSI    -> VFrame[0x148]
```

After executing **`230,009`** instructions of VFrame arithmetic and MBA identities, the function collapses to:

```c
__int64 __fastcall sub_1400014D0(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  if ( a1 != 0 )
    return (unsigned int)imp_IoGetDeviceObjectPointer(L"\\Device\\AswVmm", 1u, (void **)a3, (void **)a2);
  else
    return 0xC000000DLL; // STATUS_INVALID_PARAMETER
}
```

A concrete linear MBA example observed in `0x140040488` shows complement-based address obfuscation before and after 4-point affine reduction:

```text
Before affine collapse:  imp_FltAcquirePushLockExclusive((void *)(-15 * a1 - 16 * ~a1));
Algebraic identity:      -15*x - 16*(-x - 1) = -15*x + 16*x + 16 = x + 16  (mod 2^64)
After affine collapse:   imp_FltAcquirePushLockExclusive((void *)(a1 + 16));
```

---

## 3. Dynamic API Concealment: 267 Adjacent XOR Slots and the Recursive Ring-0 FNV-1a Resolver

`FACEIT_AC.sys` resolves kernel imports through three channels:

1. **Static IAT (`20` `ntoskrnl.exe` symbols at `0x1400A6000..0x1400A6098`):** Minimal bootstrap, lock, and CRT subset (`ZwQuerySystemInformation`, `MmGetSystemRoutineAddress`, `ExFreePoolWithTag`, `KeGetCurrentIrql`, `KeAreAllApcsDisabled`, `KeInitializeEvent`, `KeInitializeSpinLock`, `KeAcquireInStackQueuedSpinLockAtDpcLevel`, `KeReleaseInStackQueuedSpinLockFromDpcLevel`, `ExQueryDepthSList`, `Rtl*WeakEnumerationHashTable`, `__C_specific_handler`, `__chkstk`, `_vsnwprintf_s`, `strncpy_s`, `strstr`, `tolower`, `wcschr`).
2. **`.data` Dynamic XOR Table (`267` active 16-byte pairs across a `288`-slot region at `0x140108370..0x140109570`, `4,608` B total / `4,272` B active, entry `#267` at `0x140109560`):** Populated during `DriverEntry` by enumerating loaded kernel modules via `ZwQuerySystemInformation(0xB)`. Each active slot stores `{ enc_ptr, xor_key }` contiguously (`q0 = target ^ q1`, `q1 = key`), interleaved with `21` unused/sentinel 16-byte slots:
   - `238` `ntoskrnl.exe` routines/data exports (`237` distinct symbols; `PsGetThreadProcess` appears in two slots: `#144` at `0x140108D80` and `#261` at `0x140109500`)
   - `18` `FLTMGR.SYS` minifilter routines
   - `6` `cng.sys` BCrypt cryptographic routines
   - `5` kernel module base pointers (`ntoskrnl.exe` @ `0x140108590`, `hal.dll` @ `0x140108990`, `CI.dll` @ `0x1401084B0`, `FLTMGR.SYS` @ `0x140108750`, `cng.sys` @ `0x140108570`).
   *(Complete 267-entry `.data` table in Section 11.1.)*
3. **On-Demand Lazy Resolution via Unvirtualized Native `0x140026B60`:** High-value APIs omitted from `DriverEntry`'s initial table — including `CiValidateFileObject`, `CiFreePolicyInfo`, `FltRegisterFilter`, `FltCreateCommunicationPort`, `IoGetIommuInterface`, `HalPrivateDispatchTable`, `HalSendNMI`, `KeRegisterNmiCallback`, `BCryptOpenAlgorithmProvider`, `BCryptImportKeyPair`, `RtlQueryRegistryValues`, and `RtlWriteRegistryValue` — are resolved lazily from the five cached module bases through the unvirtualized native PE export walker `sub_140026B60`.

### 3.1 Nine Zero-Entropy Fixed Bits in All 267 XOR Keys

Inspecting all `267` populated `q1` XOR keys from `DriverEntry`'s post-init `.data` snapshot exposes weak key derivation:

```text
0x140108370  RtlDowncaseUnicodeString             q0=0xD1D137F659BB00F7  q1=0x2E2ECFF658201117
0x140108380  KeLeaveCriticalRegion                q0=0x363DBB76B17413B5  q1=0xC9C24376B05EB365
0x140108390  PsLookupProcessByProcessId           q0=0xB81717765D2245D7  q1=0x47E8EF765CAC2AC7
0x1401083A0  PsReleaseProcessExitSynchronization  q0=0x15923F7636D18A25  q1=0xEA6DC776374F3125
0x1401083B0  MmCopyMemory                         q0=0x73CA3776272A0974  q1=0x8C35CF76260F2514
0x1401083C0  ObfDereferenceObject                 q0=0x636E1376BE2245F0  q1=0x9C91EB76BF0C55C0
```

Bitwise invariants across all `267` `q1` values:
- **Always-1 bits (`AND` across 267 keys):** `0x0000437600000000` (`8` fixed 1-bits)
- **Always-0 bits (`~OR` across 267 keys):** `0x0000000100000000` (`1` fixed 0-bit)
- **Byte 4 (`bits 32..39`) across all 267 keys:** exclusively `0x76` (`146x`), `0xF6` (`120x`), or `0x7E` (`1x`).

Unmixed high `RDTSC` bits leak directly into bits `32..47` of the XOR mask — and because `q1` is stored **8 bytes adjacent to `q0`**, a single `q0 ^ q1` sweep over `0x140108370..0x140109570` (end-exclusive; last active entry at `0x140109560`) dumps the entire dynamic IAT without executing any VM code.

### 3.2 Native Unsalted Recursive Ring-0 FNV-1a Resolver (`0x140026B60` + `0x14000234C`)

```asm
; Native .text 0x140026B60 — sub_140026B60(void *ModBase /* rcx */, uint64_t Hash /* rdx */)
0x140026b74: movsxd   rax, dword ptr [rcx + 0x3c]       ; e_lfanew
0x140026b78: mov      rsi, rdx                          ; target 64-bit FNV-1a hash
0x140026b7b: mov      r8, rcx                           ; ModBase
...
0x140026b88: mov      ecx, dword ptr [rax + rcx + 0x88] ; ExportDir RVA
...
0x140026b93: mov      r10d, dword ptr [rcx + r8 + 0x20] ; AddressOfNames
...
0x140026ba3: mov      edi, dword ptr [rcx + r8 + 0x18]  ; NumberOfNames
...
0x140026bb2: movabs   rbp, 0xcbf29ce484222325           ; textbook FNV-1a 64-bit offset basis (zero salt)
0x140026bbc: mov      eax, dword ptr [r10]
0x140026bbf: movsx    rcx, byte ptr [rax + r8]
...
0x140026bd0: movabs   rcx, 0x100000001b3                ; textbook FNV-1a 64-bit prime
0x140026bda: xor      rdx, rbp
0x140026bdd: imul     rdx, rcx
0x140026be1: lea      rcx, [r8 + 1]
0x140026be5: add      rcx, rax
0x140026be8: call     0x14000234c                       ; hash remaining bytes
0x140026bed: cmp      rax, rsi
0x140026bf0: je       0x140026c15
```

`sub_14000234C` is a C++11 recursive `constexpr` hash helper compiled without tail-call optimization:

```asm
; Native .text 0x14000234C — Non-tail-call recursive FNV-1a (48 bytes of Ring-0 stack PER CHARACTER)
0x14000234c: sub      rsp, 0x28                         ; 40B frame + 8B return address = 48B/char!
0x140002350: mov      rax, rdx
0x140002353: movsx    rdx, byte ptr [rcx]
0x140002357: test     dl, dl
0x140002359: je       0x140002374
0x14000235b: xor      rdx, rax
0x14000235e: movabs   rax, 0x100000001b3
0x140002368: imul     rdx, rax
0x14000236c: inc      rcx
0x14000236f: call     0x14000234c                       ; recursive Ring-0 call on 24 KB kernel stack!
0x140002374: add      rsp, 0x28
0x140002378: ret
```

Hashing a 40-character `ntoskrnl.exe` export such as `KeAcquireInStackQueuedSpinLockAtDpcLevel` allocates **40 nested stack frames (`1,920` bytes of kernel stack)** in Ring-0 for a 3-instruction `while (*s)` loop.

---

## 4. Trace-Guided Lifting of 565 Protected Functions (`373/565` Clean `RET`)

```mermaid
flowchart TD
    S0["DriverEntry Boot Emulation\nSnapshot .data + 267 XOR IAT Slots"] --> S1["Multi-Profile Execution & Trace Capture\nHook 0x140026B60 · 3,711 FNV-1a Hashes"]
    S1 --> S2["Sleigh P-Code Linear SSA Lifting\nMutable .data LOAD_EXT Preservation"]
    S2 --> S3["Multi-Path Branch Flip & C Lowering\n1-Var 4-Point Affine MBA Reduction"]
    S3 --> S4["GCC -O2 + Custom AMD64 COFF Linker\n5,752 Relocations · 177 Typed API Slots"]
    S4 --> S5["In-Place IDB Injection (FACEIT_AC.sys.i64)\n565/565 Decompiled C · 0 Errors"]
```

### 4.1 Engineering Bottlenecks Resolved Between Pass 1 and Pass 2

1. **52-Bit Canonical Shadowing & 48-Bit `/GS` Cookie:** Shadow-mapping `KUSER_SHARED_DATA` (`0xFFFFF78000000000`), `KPCR`, and synthetic kernel modules at both 64-bit and 52-bit masked addresses resolved canonical truncation, while a 48-bit cookie (`0x0000112233445566`) satisfied MSVC's `rol rcx, 0x10; test cx, 0xffff` check in `__security_check_cookie`.
2. **Lazy PE Export Resolver Truncation (`161` Functions Fixed):** Pass 1 hit `145` `UNMAPPED_0x0` and `16` `UNMAPPED_0x3C` faults, clustering at `0x140026B74` (`movsxd rax, [rcx + 0x3c]`). Precomputing all `3,711` 64-bit FNV-1a export hashes across `ntoskrnl.exe`, `hal.dll`, `CI.dll`, `FLTMGR.SYS`, and `cng.sys` and intercepting `0x140026B60` unlocked **`+37` previously hidden lazy APIs** in zero instructions while keeping concrete execution and SSA state bit-synchronized.
3. **`FAST_FAIL_CORRUPT_LIST_ENTRY` (`int 0x29`) on PushLock Lists (`14 / 15` Fixed):** Fourteen `FltAcquirePushLockExclusive` routines aborted at `0x141002A9A: je +2; int 0x29` when synthetic argument buffers violated `Flink->Blink == Entry`. Building **2-node symmetric `LIST_ENTRY` rings** (`root[o] = child + o`, `root[o+8] = child + o`, `child[o] = root + o`, `child[o+8] = root + o` at every 16-byte offset) satisfied Windows list-integrity assertions at every offset and terminated list traversals after exactly one body iteration.
4. **Symbolic `.data` Pointer Seeding (`20` Proven Globals):** Seeding `20` proven NULL `.data` global object/list pointers (`0x140107FD8`, `0x140107FE0`, `0x140107FE8`, `0x140107FF8`, `0x140109BB0`, `0x140109C88`, etc.) under the `ptr_tree_seeded` profile — while keeping all `.data` loads symbolic (`LOAD_EXT(&g_faceit_ADDR)`) — prevented null-pointer crashes while preserving real global variable references in IDA decompilation.
5. **Heap Stride Overlap (`44` `MEMORY[0x...]` -> `3`) & `BUG()` Elimination (`1` -> `0`):** Expanding `kalloc` stride from `0x100` to **64 KiB** (`0x10000` B), selecting `max(base <= val)` in `alloc_map`, banning known-NULL variables inside NULL-check `else` arms, and filtering low-address (`< 0x10000`) dereferences eliminated `BUG()` (`0 / 565`) and dropped `MEMORY[...]` by `93.2%`.
6. **XMM `memset` Interval Merging & Unrolled `memcpy` Folding:** Contiguous stride folding (`sub_144000040`), periodic multi-sink loop folding, and an interval-merging `ZeroMem` coalescer collapsed `0x140064DC0` from `284,755` unrolled lines to `13` lines of C and merged out-of-order 16-byte XMM zero-stores (`+0, +24, +16, +8`) into single `sub_144000000(Pool, len)` calls.
7. **1-Variable 4-Point Affine MBA Reduction:** Single-variable affine MBA trees (`-15 * a1 - 16 * ~a1`) were evaluated on four test points plus the concrete state and collapsed to exact linear C (`a1 + 16`).

### 4.2 Pass 1 vs. Pass 2 Quantitative Verification Scorecard

| Metric | Pass 1 (Initial) | Pass 2 (Repaired) | Delta |
|---|---:|---:|---:|
| Total Targets Lifted & Linked | `565 / 565` | **`565 / 565`** | `100%` |
| IDA decompilation Clean Decompilation (`err = 0`) | `565 / 565` | **`565 / 565`** | `0` errors |
| Rich Decompiled Bodies (`>6` lines or `imp_*`) | `400` (`70.8%`) | **`452` (`80.0%`)** | **`+52`** |
| Clean Full `RET` Completion | `239 / 565` (`42.3%`) | **`373 / 565` (`66.0%`)** | **`+134` (`+56.1%`)** |
| Bit-Exact SSA Verification (`conc_match`) | `502 / 565` (`88.8%`) | **`537 / 565` (`95.0%`)** | **`+35`** |
| API-Bearing Functions | `367 / 565` (`65.0%`) | **`419 / 565` (`74.2%`)** | **`+52`** |
| Distinct Kernel APIs Recovered & Typed | `140` | **`177`** | **`+37` lazy APIs** |
| Decrypted Runtime Strings Captured | `209` | **`679`** | **`3.25x`** |
| `BUG()` / `JUMPOUT` / `positive sp` | `1` (`0x14005B510`) | **`0 / 565`** | **Eliminated** |
| Broken `.text` `FUNC_THUNK` | `1` (`0x14001364C`) | **`0 / 565`** (`565 / 565`) | **Eliminated** |
| True 64-Bit Emulator Address Leaks | `0` | **`0 / 565`** | Clean |
| `MEMORY[0x...]` Absolute Dereferences | `44` | **`3`** (`0.5%`, queued spinlock NULL node offsets) | **`-93.2%`** |
| Linked Binary Size vs. `.grfn1` (`59.26 MiB`) | `160 KiB` | **`160 KiB`** (`.devirt` `152 KiB` + `.dvrdata` `8 KiB`) + **`4 KiB`** `.dvimp` = **`164 KiB`** (`0x144000000..0x144029000`, `5,752` relocs) | **`399.2x`** `.devirt` code collapse (`379.2x` `.devirt+.dvrdata`, `370.0x` total; from exact unrounded `.grfn1` bytes) |

---

## 5. Split-Ring Design: No TPM 2.0 in `FACEIT_AC.sys` and Ring-0 Boot Checks

```mermaid
flowchart LR
    subgraph UM["User-Mode (FACEITService + Windows TBS / PCP)"]
        U1["Windows Security Attestation\ntbs.dll · NCrypt · PCP KSP"]
        U2["TPM 2.0 Hardware Chip\nEK Cert Chain · AIK · PCR 0..7"]
        U3["Secure Boot UEFI Vars\n& VBS / DeviceGuard Status"]
        U1 <--> U2
    end
    subgraph SRV["FACEIT Backend Server"]
        B1["Verify EK Cert Chain\n(TrustedTpm.cab / AMD / Intel CA)"]
        B2["TPM2_MakeCredential Challenge\n-> Verify TPM2_Quote + PCR 0..7"]
        B1 --> B2
    end
    subgraph KM["Kernel-Mode (FACEIT_AC.sys — Ring 0)"]
        K1["Boot & Code Integrity\n0x67 HVCI/DSE · CI.dll!CiValidateFileObject"]
        K2["IOMMU & PCIe Anti-DMA\n0x4C ACPI MCFG · IoGetIommuInterface"]
        K3["Memory & Callback Guard\nObPreOp (13.37) · Flt Pre/Post · Cm Callback"]
        K4["HWID & Encrypted Telemetry\nStorage/SMART/RAID/NDIS/SMBIOS"]
    end
    U1 <-->|"Remote Attestation"| SRV
    UM <-->|"FltCreateCommunicationPort"| KM
```

### 5.1 Five Independent Negative Proofs for Ring-0 TPM 2.0

Checking all `63,224,520` bytes, `287` static + dynamic XOR IAT slots (`20` static + `267` dynamic), `565` lifted functions, and `679` decrypted strings shows **`FACEIT_AC.sys` performs no direct ring-0 TPM 2.0 operations**:

1. **Zero TPM/TBS/Firmware API FNV-1a Hashes:** Scanning all `188` TPM, TBS, VBS, Secure Boot, and UEFI firmware exports from `tpm.sys`, `tbs.dll`, `ntoskrnl.exe`, and `ci.dll` (`Tbsi_Context_Create`, `Tbsip_Submit_Command`, `ExGetFirmwareEnvironmentVariable`, `HalGetEnvironmentVariableEx`, `ZwQuerySystemEnvironmentValueEx`, `AuxKlibGetSystemFirmwareTable`, `HvlQueryActiveHypervisorProcessorCount`, etc.) yields **`0` matches**.
2. **Zero TPM Device Interface GUIDs:** `GUID_DEVINTERFACE_TPM` (`{7746D8D3-1972-4F6F-B8A5-A0526F3F6822}`) and `GUID_DEVCLASS_SECURITYDEVICES` (`{D94EE5D8-D189-4994-83D2-F6D26846993F}`) yield **`0` matches**. Every `IoGetDeviceInterfaces` (`0x140056BDC`, `0x14005ED8C`) and `IoAllocateIrp` (`0x1400566F8`) GUID resolves to `GUID_NDIS_LAN_CLASS` (`0x1400A6240`) or `GUID_PNP_LOCATION_INTERFACE` (`0x1400AEA60`).
3. **Zero `TPM2` / `TCPA` ACPI Tables:** The sole `ZwQuerySystemInformation(0x4C)` call (`0x14005899C`) queries `'ACPI'` / `'MCFG'` (PCIe ECAM).
4. **Zero Valid `0xFED40000` MMIO Accesses:** The two `00 00 d4 fe` occurrences (`0x14047B52E`, `0x143B516C2`) are non-code padding/data bytes in `.grfn1`; `MmMapIoSpaceEx` (`0x1400977D0`, size `0x30`) pairs with the `0x14005899C` PCIe ECAM scanner.
5. **Zero `\Device\TPM` or `\Driver\TPM` Opens:** `IoGetDeviceObjectPointer` opens only `\Device\AswVmm` (`0x1400014D0`, `0x140001C4C`, `0x14008B788`) and `\Device\WFP` (`0x14007E9E0`).

**Why FACEIT delegates TPM 2.0 to user-mode `FACEITService`:** FACEIT relies on **server-driven cryptographic TPM 2.0 Remote Attestation** over Windows TBS / PCP (`tbs.dll`, `NCrypt`, Windows Security Attestation). Because the remote server verifies the manufacturer-signed Endorsement Key (EK) certificate chain against vendor CAs (`TrustedTpm.cab`, AMD/Intel/Infineon roots), encrypts a challenge under the hardware EK (`TPM2_MakeCredential` -> `TPM2_ActivateCredential`), and validates a hardware-signed `TPM2_Quote` over PCRs `0–7` against the Windows Boot Configuration Log (WBCL), user-mode hooking cannot forge valid hardware signatures or decrypt the EK challenge without physical TPM silicon.

### 5.2 Ring-0 Boot, HVCI, `CI.dll`, and EFI System Partition Checks

Inside Ring-0, `FACEIT_AC.sys` enforces four interlocking boot and code-integrity checks:

1. **`sub_1400063E8` (`0x1400063E8 -> 0x144002590`):** Resolves `InitSafeBootMode` and `ExAllocatePool` via `MmGetSystemRoutineAddress`, queries `ZwQuerySystemInformation(0x23)` (`SystemKernelDebuggerInformation`), `0xB` (`SystemModuleInformation`), and `0` (`SystemBasicInformation`), and initializes the `267` `.data` XOR IAT pairs. *(In the single-trace lifted snippet below, the `ExAllocatePool` size folded to `0` because the `ReturnLength` stub was unpopulated, and `2955062266LL` (`0xB022ABFA`) is an uncollapsed trace return value; non-taken early-exit branches are not materialized in this trace.)*
```c
__int64 __fastcall sub_1400063E8(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  imp_MmGetSystemRoutineAddress(L"InitSafeBootMode");
  imp_ZwQuerySystemInformation(0x23u, SystemInformation, 2u, nullptr); // SystemKernelDebuggerInformation
  imp_ZwQuerySystemInformation(0xBu, nullptr, 0, ReturnLength);        // SystemModuleInformation
  imp_MmGetSystemRoutineAddress(L"ExAllocatePool");
  Pool = imp_ExAllocatePool(0x200u, 0);                                // size folded to 0 in trace
  imp_ZwQuerySystemInformation(0, Pool, 0, ReturnLength);              // SystemBasicInformation
  imp_ExFreePoolWithTag(Pool, 0);
  return 2955062266LL;                                                 // 0xB022ABFA: trace return artifact
}
```

2. **`sub_140047E04` (`0x140047E04 -> 0x144009F40`):** Invoked directly from the unvirtualized minifilter callback `sub_140049388` whenever PID `4` (`System`) maps an executable driver section. Queries `ZwQuerySystemInformation(0x67)` (`SystemCodeIntegrityInformation`, 8 bytes: `CODEINTEGRITY_OPTION_ENABLED=0x1`, `TESTSIGN=0x2`, **`HVCI_KMCI_ENABLED=0x400`**), maps the file section via `ZwCreateSection` + `MmMapViewInSystemSpace`, and hashes it with `BCryptCreateHash` (`event_type = 38`, `subtype = 2`):
```c
  *v9 = 38;                                                            // FACEIT_TELEMETRY_EVENT_38
  *((_BYTE *)v9 + 1072) = 1;
  *((_QWORD *)v9 + 135) = a4;
  v9[293] = 2;                                                         // Subtype 2: System driver load / HVCI
  imp_FltGetFileNameInformation((void *)a2, 0x401u, v11);
  imp_FltReleaseFileNameInformation(nullptr);                          // nullptr = folded out-param
  imp_ZwQuerySystemInformation(0x67u, SystemInformation, 8u, nullptr); // SystemCodeIntegrityInformation
  *(_BYTE *)(a1 + 24) = 1;
  *((_QWORD *)v9 + 1) = ++qword_140109C40 + 1;
  imp_ObOpenObjectByPointer(*(void **)(a3 + 32), 0x240u, nullptr, 0, ObjectType, 0);
  imp_ZwCreateSection((unsigned __int64)&a1a, 4u, (unsigned __int64)a3a, 0, 2u, 0x8000000u);
  imp_ObReferenceObjectByHandle(nullptr, 4u, nullptr, 0, &Object, nullptr); // section handle folded to nullptr
  imp_MmMapViewInSystemSpace(nullptr, &MappedBase, &ViewSize);              // section object folded to nullptr
```

3. **`sub_1400026DC` (`0x1400026DC -> 0x144000140`):** Lazily resolved from `CI.dll` via `0x140026B60`; invokes `CiValidateFileObject` across multiple policy masks (`0xFFFFFF08`, `0xFFFFFF04`, `0x20`) and cleans up with `CiFreePolicyInfo`:
```c
__int64 __fastcall sub_1400026DC(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  // Note: 4th & 5th args are both PolicyInfo structs (IDA auto-named the 2nd as SigningTime).
  imp_CiValidateFileObject((void *)a1, 1u, 0xFFFFFF08, PolicyInfo, SigningPolicyInfo, &ThumbprintSize, ThumbprintSize, PolicyInfo[0]);
  imp_CiFreePolicyInfo(PolicyInfo);
  imp_CiFreePolicyInfo(SigningPolicyInfo);
  imp_CiValidateFileObject((void *)a1, 1u, 0xFFFFFF04, PolicyInfo, SigningPolicyInfo, &ThumbprintSize, ThumbprintSize, PolicyInfo[0]);
  imp_CiFreePolicyInfo(PolicyInfo);
  imp_CiFreePolicyInfo(SigningPolicyInfo);
  imp_CiValidateFileObject((void *)a1, 0x20u, ...);
```

4. **Boot-Environment & EFI System Partition Hashing (`sub_1400870CC`, `sub_1400118E8`, `sub_140011BE0`, `sub_140012058`):**
   - `sub_1400870CC` queries `ZwQuerySystemInformation` (in the lifted trace of Table 11.4 #319, only the 48-byte `ZwQuerySystemInformation` path was exercised; any downstream UEFI/BCD registry lookup branch was not captured in the Table 11.2/11.4 recovery inventory).
   - `0x1400118E8`, `0x140011BE0`, and `0x140012058` query `ZwQuerySystemInformation(0x62)` (`SystemSystemPartitionInformation`), format the target path with `L"%s%wZ"`, open the file via `IoCreateFileEx`, map it via `MmMapViewInSystemSpace`, and hash it with `SHA1`/`SHA256`/`SHA384`/`SHA512` (`event_type = 38`, `subtype = 6`):
```c
  *(_DWORD *)v5 = 38;
  *((_DWORD *)v5 + 293) = 6;                                           // Subtype 6: EFI System Partition file hash
  *((_QWORD *)v5 + 1) = ++qword_140109C40 + 1;
  v7 = imp_ExAllocatePool(0x200u, 0x1000u);
  sub_144000000(v7, 0x1000u);
  imp_ZwQuerySystemInformation(0x62u, v7, v8, v9);                     // SystemSystemPartitionInformation
  imp_ExFreePoolWithTag(v7, 0);
  imp__vsnwprintf(v5 + 16, 0x103u, L"%s%wZ", ArgList);
  imp_IoCreateFileEx(&FileHandle, 0x120089u, ObjectAttributes, IoStatusBlock, nullptr, 0x80u);
  imp_ZwCreateSection((unsigned __int64)&a1a, 4u, (unsigned __int64)ObjectAttributes, 0, 2u, 0x8000000u);
  imp_ObReferenceObjectByHandle(nullptr, 4u, nullptr, 0, &Object, nullptr); // handle folded to nullptr
  imp_MmMapViewInSystemSpace(nullptr, &MappedBase, ViewSize);               // section folded to nullptr
```

---

## 6. Kernel Callbacks, Minifilter `\\FACEIT`, Handle Stripping, and Process Enforcement

A major architectural finding of this analysis is that **every primary kernel callback entry point in `FACEIT_AC.sys` — both `ObRegisterCallbacks` handle strippers, all four minifilter callbacks, and the Registry callback — sits completely unvirtualized in native `.text`**:

```mermaid
flowchart TD
    subgraph REG["Registration Routines (Devirtualized .devirt)"]
        R1["0x1400532BC: ObRegisterCallbacks\nAltitude: L'13.37' (Ver 0x100, Cnt 2)"]
        R2["0x14000813C: FltRegisterFilter\nPort: \FACEIT · Reg: 0x1400A6170"]
        R3["0x14007393C: CmRegisterCallbackEx\nAltitude: L'451337.1337'"]
        R4["0x140007A70 / 0x140071450\nPsSetCreateProcessNotifyRoutineEx"]
    end
    subgraph CB_NAT["Unvirtualized Native .text Callbacks"]
        N1["0x140053F2C: ObPreOp_Process\nStrips ~0x800 / 0xC3A / 0xCBA"]
        N2["0x1400540CC: ObPreOp_Thread\nStrips ~0x2 / 0x04BB"]
        N3["0x140007930: FltInstanceSetup\n0x1400462E4/471C0: Pre/PostCreate"]
        N4["0x140049388: FltPreAcquireSection\nPID 4 -> HVCI 0x67 · Game -> KTHREAD SSDT"]
        N5["0x140073A78: CmRegCallback\nGuards IOMMU & Driver Registry Keys"]
    end
    subgraph CB_DV["Devirtualized Callback Bodies"]
        D1["0x140071CBC: CreateProcessNotify\nCI.dll!CiValidateFileObject + BCryptHash"]
        D2["0x140047E04: HVCI 0x67 + SHA Hash\n0x140008AD0/AFC: Port Connect/Disconnect"]
    end
    R1 --> N1
    R1 --> N2
    R2 --> N3
    R2 --> N4
    R2 --> D2
    R3 --> N5
    R4 --> D1
    N4 -->|"PID == 4 (System)"| D2
```

### 6.1 `ObRegisterCallbacks` (`0x1400532BC`, Altitude `L"13.37"`) and Both Unvirtualized Native Handle Strippers

`0x1400532BC` registers `OB_CALLBACK_REGISTRATION` (`Version = 0x100`, `OperationRegistrationCount = 2`, **`Altitude = L"13.37"`**, handle stored at `qword_140109BE8 + 0x18`) protecting `PsProcessType` (`Ops = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE = 0x3`, `PreOp = 0x140053F2C`) and `PsThreadType` (`Ops = 0x3`, `PreOp = 0x1400540CC`).

#### Process Handle Stripper — Unvirtualized Native `.text` `sub_140053F2C`

Protects processes tracked in `qword_140109BE8` (protection context), `qword_140109BD0` (`faceitservice.exe` PID), `qword_140109A60` (`faceitclient.exe` PID), and `qword_1401095B0` (`cs2.exe` PID), exempting `PsIsProtectedProcessLight` callers when `flags & 2` and allowlisted processes (`sub_140053668`):

```c
__int64 __fastcall sub_140053F2C(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  v5 = (qword_1401085C0 ^ qword_1401085C8)();
  v6 = *(_QWORD *)(a2 + 8);                                                     // Target EPROCESS
  v7 = (qword_140108730 ^ qword_140108738)();
  v8 = (qword_140108850 ^ qword_140108858)(v6);
  if ( *(_QWORD *)(a2 + 8) != v5 )
  {
    v9 = (qword_1401095B0 == 0) ? sub_1400677E4() : 0;
    if ( qword_140109A60 != v7 || (v9 == 0 && qword_1401095B0 != v8) )
    {
      v19 = 0;
      if ( loc_140053568(qword_140109BE8, v6, &v19) != 0
        || v9 != 0 || v8 == qword_140109BD0 || v8 == qword_140109A60 )
      {
        if ( ((v19 & 2) == 0 || (qword_140109300 ^ qword_140109308)(v5) == 0)
          && sub_140053668(v10, v5) == 0 )
        {
          v12 = (*(_DWORD *)a2 == 1 || *(_DWORD *)a2 == 2) ? *(unsigned int **)(a2 + 32) : nullptr;
          if ( (v19 & 1) != 0 && sub_140053DF8(*(_DWORD *)a2 - 1, v5) != 0 )
            *v12 &= ~0x800u;                                                    // Tier 1: strip PROCESS_SUSPEND_RESUME only
          else if ( PsGetProcessSessionId(PsGetCurrentProcess()) == 0
                 && (v8 == qword_140109BD0 || ((v19 & 1) != 0 && *(_QWORD *)(qword_140109BE8 + 32) != 0)) )
            *v12 &= 0xFFFFF3C5;                                                 // Tier 2 (Session 0): strip 0x0C3A
          else
            *v12 &= 0xFFFFF345;                                                 // Tier 3 (Untrusted): strip 0x0CBA
        }
      }
    }
  }
  return 0; // OB_PREOP_SUCCESS
}
```

#### Thread Handle Stripper — Unvirtualized Native `.text` `sub_1400540CC`

```c
__int64 __fastcall sub_1400540CC(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  v5 = (qword_1401085C0 ^ qword_1401085C8)();
  v6 = (qword_140108D80 ^ qword_140108D88)(*(_QWORD *)(a2 + 8));
  v7 = (qword_140109030 ^ qword_140109038)(*(_QWORD *)(a2 + 8));
  if ( v6 != v5 )
  {
    v11 = 0;
    if ( (loc_140053568(qword_140109BE8, v6, &v11) != 0
       || v7 == qword_140109BD0 || v7 == qword_140109A60
       || *(_QWORD *)(a2 + 8) == qword_14010A588)
      && ((v11 & 2) == 0 || (qword_140109300 ^ qword_140109308)(v5) == 0)
      && sub_140053668(v8, v5) == 0 )
    {
      v9 = (*(_DWORD *)a2 == 1 || *(_DWORD *)a2 == 2) ? *(_DWORD **)(a2 + 32) : nullptr;
      if ( *(_QWORD *)(a2 + 8) == qword_14010A588
        || ((v11 & 1) != 0 && sub_140053DF8(*(_DWORD *)a2 - 1, v5) != 0) )
        *v9 &= ~2u;                                                             // Tier 1: strip THREAD_SUSPEND_RESUME
      else
        *v9 &= 0xFFFFFB44;                                                      // Tier 2: strip 0x04BB
    }
  }
  return 0;
}
```

Exact access rights stripped across both callbacks:

| Callback & Tier | Mask Applied | Bits Stripped (`~Mask`) | Stripped Windows Access Rights |
|---|---|---|---|
| Process Tier 1 (Allowlisted) | `&= ~0x800` | `0x00000800` | `PROCESS_SUSPEND_RESUME` |
| Process Tier 2 (Session 0 Service) | `&= 0xFFFFF3C5` | `0x00000C3A` | `CREATE_THREAD (0x2)`, `VM_OPERATION (0x8)`, `VM_READ (0x10)`, `VM_WRITE (0x20)`, `QUERY_INFO (0x400)`, `SUSPEND_RESUME (0x800)` |
| Process Tier 3 (Untrusted Caller) | `&= 0xFFFFF345` | `0x00000CBA` | Tier 2 + `PROCESS_CREATE_PROCESS (0x80)` |
| Thread Tier 1 (Worker / Allowlisted) | `&= ~0x2` | `0x00000002` | `THREAD_SUSPEND_RESUME` |
| Thread Tier 2 (Untrusted Caller) | `&= 0xFFFFFB44` | `0x000004BB` | `TERMINATE (0x1)`, `SUSPEND_RESUME (0x2)`, `GET_CONTEXT (0x8)`, `SET_CONTEXT (0x10)`, `SET_INFO (0x20)`, `SET_THREAD_TOKEN (0x80)`, `SET_LIMITED_INFO (0x400)` |

### 6.2 `FLT_REGISTRATION` (`0x1400A6170`), Minifilter `\\FACEIT`, and Unvirtualized `PreAcquireSection` + SSDT Check

`sub_14000813C` writes the minifilter registry configuration (`FACEIT\Instances\FACEIT`: `Altitude`, `Flags`, `DefaultInstance`, `Group`, `Start`) via `RtlWriteRegistryValue`, registers `unk_1400A6170` (`0x1400A6170`, `Size = 0x70`, `Version = 0x203`), opens communication port **`L"\\FACEIT"`** (`ConnectNotify = 0x140008AD0`, `DisconnectNotify = 0x140008AFC`), and calls `FltStartFiltering`:

```c
// 0x14000813C -> 0x144002870 (loc_144002870)
  do { imp_RtlWriteRegistryValue(1u, v8, v9, 1u, v10, 0x20u); --v5; } while ( v5 != 0 ); // loop pointers collapsed by lifter
  imp_FltRegisterFilter((void *)a1, &unk_1400A6170, &qword_140109C50);
  imp_FltBuildDefaultSecurityDescriptor(&SecurityDescriptor, 0x1F0001u);
  imp_FltCreateCommunicationPort(
    qword_140109C50, &qword_140109C30, L"\\FACEIT", nullptr,
    sub_140008AD0, sub_140008AFC);
  imp_FltFreeSecurityDescriptor(nullptr); // SecurityDescriptor folded to nullptr
  return (unsigned int)imp_FltStartFiltering(qword_140109C50);
```

Parsing `unk_1400A6170` and `unk_1400A6110` directly from `.rdata` maps the complete minifilter callback table:

| Slot | Callback / Major Function | Entry VA | Implementation Location | Role |
|---|---|---:|---|---|
| `FilterUnload` | Unload callback | `0x140008A40` | Devirtualized | Filter teardown |
| `InstanceSetup` | Volume attach | `0x140007930` | **Native `.text`** | Calls `FltGetDiskDeviceObject`, filters target disks via `loc_140049C30` |
| `Op[0]` Pre | `IRP_MJ_CREATE` (`0x00`) | `0x1400462E4` | **Native `.text`** | Checks `FltGetRequestorProcess` against protected set `sub_1400535E8` -> `sub_140046344` |
| `Op[0]` Post | `IRP_MJ_CREATE` (`0x00`) | `0x1400471C0` | **Native `.text`** | Matches `FltGetRequestorProcessIdEx() == qword_1401095B0` -> `sub_1400479D0` |
| `Op[1]` Pre | `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` (`0xFF`) | `0x140049388` | **Native `.text`** | Intercepts executable image mappings (`PAGE_EXECUTE`); PID `4` -> HVCI `0x67` (`0x140047E04`), game process -> **live SSDT syscall verification (`KTHREAD+0x80`)** |

Verbatim IDA decompilation of the unvirtualized `PreAcquireForSectionSynchronization` handler (`0x140049388`):

```c
__int64 __fastcall sub_140049388(__int64 a1, __int64 a2)
{
  v2 = *(_QWORD *)(a1 + 16);
  if ( *(_DWORD *)(v2 + 24) != 1 || (*(_DWORD *)(v2 + 28) & 0x10) == 0 )        // SyncTypeCreateSection && PAGE_EXECUTE
    return 1;                                                                    // FLT_PREOP_SUCCESS_NO_CALLBACK
  v5 = (qword_1401094C0 ^ qword_1401094C8)();
  v8 = (qword_140109240 ^ qword_140109248)(a1);
  if ( (_DWORD)v8 == 4 )                                                         // PID 4 (System): kernel driver load!
    return sub_140047E04(qword_140109CE8 + 24, a1, a2, v8);
  if ( v5 != 0
    && (unsigned __int8)sub_1400535E8(v7, v5) != 0                               // Protected game process
    && ((v10 = *((_DWORD *)KeGetCurrentThread() + 32)) == 0                      // KTHREAD.SystemCallNumber (+0x80)
     || *(_QWORD *)(qword_140109AE8 ^ qword_140109AF0)                           // KiServiceTable base
      + (*(int *)(*(_QWORD *)(qword_140109AE8 ^ qword_140109AF0) + 4LL * (v10 & 0xFFF)) >> 4)
      != (qword_140109110 ^ qword_140109118)) )                                  // Expected kernel syscall handler
  {
    return sub_14004890C(qword_140109CE8 + 15104, a1, ...);
  }
```

> **XOR-Global Scope Note:** `qword_140109110 ^ qword_140109118` (expected syscall handler) resides inside the 2-slot gap (`0x140109100..0x140109120`) not populated during `DriverEntry` (populated lazily/post-init), and `qword_140109AE8 ^ qword_140109AF0` (`KiServiceTable`) is a standalone XOR-encoded global located after the 267-entry IAT region (`0x140108370..0x140109570`); hence neither appears in Table 11.1.

### 6.3 Process Creation Notify (`0x140071CBC`), Registry Callback (`451337.1337`), Kernel APCs, `cs2.exe`, and `ZwTerminateProcess`

1. **`sub_140071CBC` (`0x140071CBC -> 0x1440118C0`):** Registered via `PsSetCreateProcessNotifyRoutineEx` (`0x140007A70` / `0x140071450`). On process launch, queries `IoQueryFileDosDeviceName`, maps the image via `ZwCreateSection` + `MmMapViewInSystemSpace`, validates Authenticode via **`CiValidateFileObject(FileObject, 0x20, 0, ...)`**, and hashes the image with `BCryptCreateHash` / `BCryptHashData`:
```c
  ++qword_140109C40;
  imp_IoQueryFileDosDeviceName(*(_QWORD *)(a3 + 40), (unsigned __int64)&a2a);
  imp_FltAcquirePushLockShared((void *)(qword_140107FD8 + 40));
  imp_FltReleasePushLock((void *)qword_140107FD8);
  imp_ObOpenObjectByPointer(*(void **)(a3 + 40), 0x240u, nullptr, 0, P, 191);
  imp_ZwCreateSection((unsigned __int64)a1a, 4u, (unsigned __int64)a3a, 0, 2u, 0x8000000u);
  imp_ObReferenceObjectByHandle(nullptr, 4u, nullptr, 0, &Object, ...); // handle folded to nullptr
  imp_MmMapViewInSystemSpace(..., &MappedBase, &ViewSize);
  imp_CiValidateFileObject(*(void **)(a3 + 40), 0x20u, 0, PolicyInfo, SigningPolicyInfo, Thumbprint, ThumbprintSize, v17);
  imp_CiFreePolicyInfo(PolicyInfo);
  imp_CiFreePolicyInfo(SigningPolicyInfo);
  // -> BCryptOpenAlgorithmProvider -> BCryptGetProperty -> BCryptCreateHash -> BCryptHashData
```

2. **`sub_14007393C` -> Native `sub_140073A78`:**
```c
// 0x14007393C -> 0x1440120D0
v4 = imp_CmRegisterCallbackEx(&sub_140073A78, L"451337.1337", a1, 0, &unk_14010A578, 0);

// Native .text 0x140073A78 (sub_140073A78)
__int64 __fastcall sub_140073A78(__int64 a1, __int64 a2, __int64 a3)
{
  if ( *(_BYTE *)(qword_140109C88 + 1923) == 0 )
    return sub_140067D70(qword_140109C88, a2, a2, a3);
  result = sub_14002B440(qword_140109C88 + 408, a2, a2, a3); // IOMMU / DMA registry guard
  if ( (_DWORD)result == 0 )
    return sub_140067D70(qword_140109C88, a2, a2, a3);
  return result;
}
```

3. **Kernel APC Injection (`0x1400053A4` + `0x1400054DC`):** Allocates a `0x58`-byte `KAPC`, wires `KernelRoutine = sub_1400054DC` (`0x1400054DC`, calls `ExFreePoolWithTag(Apc, 0)`), sets `NormalRoutine = a1`, and queues onto target threads via `KeInsertQueueApc`:
```c
  Pool = imp_ExAllocatePool(0x200u, 0x58u);
  imp_KeInitializeApc(Pool, Thread, 0, sub_1400054DC, nullptr, (void *)a1);
  imp_KeInsertQueueApc(Pool, nullptr, nullptr, 0);
```

4. **CS2 Launch Flag Audit (`0x140066D38`, `0x140066FFC`), `dwm.exe`/`csrss.exe` Checks (`0x140072AB4`, `0x140041168`), Named Callback (`0x140086C28`), and Async Process Termination (`0x140066424`):**
   - `0x140066D38` checks `L"%wZ -allow_third_party_software"` against `cs2.exe`; `0x140066FFC` scans process command lines via `wcsstr` for `-trusted`, `-vulkan`, `-nosrgb`, and `-testscript`.
   - `0x140072AB4` locks `qword_140107FD8 + 40` and checks `L"dwm.exe"`; `0x140041168` audits `csrss.exe` against the loaded module list `qword_140107FE0`.
   - `0x140086C28` opens/creates named kernel callback `L"\\Callback\\542875F90F9B47F497B64BA219CACF69"` via `ExCreateCallback`.
   - `0x140066424` (`IO_WORKITEM` worker) terminates flagged processes asynchronously:
```c
// 0x140066424 -> 0x144010100 (loc_144010100)
  imp_ObOpenObjectByPointer(*(void **)(a2 + 8), 0x200u, nullptr, 1u, ObjectType, 0); // a2+8 = PEPROCESS
  imp_ZwTerminateProcess(0, *(unsigned int *)(a2 + 16));                             // handle folded to 0; a2+16 = ExitStatus
  imp_ZwClose(nullptr);                                                              // handle folded to nullptr
  imp_ObfDereferenceObject(*(void **)(a2 + 8));
  imp_IoFreeWorkItem(*(_QWORD *)a2);                                                 // a2+0 = PIO_WORKITEM
  imp_ExFreePoolWithTag((void *)a2, 0);
```

---

## 7. IOMMU, PCIe Hardware DMA Detection, Kernel Object Directories, and PE/Driver Integrity

### 7.1 IOMMU & PCIe Anti-DMA Stack

1. **ACPI `MCFG` PCIe ECAM Discovery (`0x14005899C -> 0x14400E0A0`):** Queries `ZwQuerySystemInformation(0x4C)` (`SystemFirmwareTableInformation`) with Provider `'ACPI'` (`0x41435049`) and Table `'MCFG'` (`0x4746434D`), computing the count of 16-byte PCIe ECAM segments via `(Pool[5] - 44) >> 4`:
```c
  Pool = imp_ExAllocatePool(0x200u, 0x800u);
  Pool[1] = 1;            // SystemFirmwareTable_Get
  *Pool   = 0x41435049;   // 'ACPI'
  Pool[2] = 0x4746434D;   // 'MCFG'
  Pool[3] = 2048;
  imp_ZwQuerySystemInformation(0x4Cu, Pool, 0x800u, ReturnLength);
  *(_DWORD *)(a1 + 8) = (unsigned int)(Pool[5] - 44) >> 4;
```
2. **`IoGetIommuInterface` (`0x14002B654`) & `HalPrivateDispatchTable` (`0x140029348`, `0x14002952C`, IRQL wrapper `0x140012DB8`):** Calls `IoGetIommuInterface(1, ...)` directly and invokes `HalPrivateDispatchTable_Fn` (`0x140029348` / `0x14002952C` in Table 11.4), paired with `KfRaiseIrql(DISPATCH_LEVEL)` / `KeLowerIrql` (`0x140012DB8`).
3. **Kernel DMA Protection Property & Active Registry Enforcement (`0x1400633C0`, `0x1400297F0`, `0x14002A830`):**
   - `0x1400633C0`: Queries `IoGetDevicePropertyData` with `loc_140107F48` (`0x140107F48`: `{F0E20F09-D97A-49A9-8046-BB6E22E6BB2E}, pid = 2`).
   - `0x1400297F0`: Matches `RemappingFlags`, `RemappingSupported`, and `DmaRemappingCompatible` via `RtlEqualUnicodeString` + `ObQueryNameString`.
   - `0x14002A830`: Reads and **actively writes `IOMMUFlags`** (`REG_DWORD`) under `\Registry\Machine\System\CurrentControlSet\Control\GraphicsDrivers` *(note: the dynamic string capture below truncated the final two characters to `GraphicsDrive`)*:
```c
  imp_RtlQueryRegistryValues(0, L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\GraphicsDrive", QueryTable, nullptr, nullptr);
  imp_RtlWriteRegistryValue(0,  L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\GraphicsDrive", L"IOMMUFlags", 4u, ValueData, 4u);
  *(_BYTE *)(a1 + 120) = 1;
  return 17;
```
4. **PnP Physical Bus Topology & Physical IO Mapping (`0x1400566F8`, `0x1400977D0`, `0x14004F2BC`, `0x1400117E0`, `0x140017D0C`):**
   - `0x1400566F8` builds a raw `IRP_MJ_PNP` (`IRP_MN_QUERY_INTERFACE`) IRP with `loc_1400AEA60` (`{B52AF5FB-424B-4BB9-A160-5B38BE94E568}` @ `0x1400AEA60`).
   - `0x1400977D0` maps `0x30`-byte physical IO space via `MmMapIoSpaceEx(a1, 0x30u, 2u)`; `0x14004F2BC` maps 1-page MDLs via `MmAllocateMdlForIoSpace` + `MmMapLockedPagesSpecifyCache`; `0x140017D0C` opens `\Device\PhysicalMemory` (`0xF001F`).

### 7.2 Direct `OBJECT_DIRECTORY` PushLock Walkers and Core System Module Auditors

Four devirtualized scanners (`0x14000D818` `\Device`, `0x14000DC00` `\Driver`, `0x140010070` `\GLOBAL??`, `0x1400808B0` `\ObjectTypes`) open kernel object directories via `ZwOpenDirectoryObject`, resolve the `OBJECT_DIRECTORY` pointer via `ObReferenceObjectByHandle`, and **directly lock the undocumented `OBJECT_DIRECTORY.Lock` (`+0x128`) via `FltAcquirePushLockShared`** to inspect the 37 hash buckets for unlinked drivers, hidden devices, and hooked `OBJECT_TYPE` tables:

```c
// 0x140010070 -> 0x144004080 (sub_140010070)
  result = imp_ZwOpenDirectoryObject((unsigned __int64)a1a, 3u, (unsigned __int64)L"\\GLOBAL??");
  if ( (result & 0x80u) == 0LL )
  {
    imp_ObReferenceObjectByHandle(nullptr, 0xF000Fu, nullptr, 0, &Object, nullptr); // handle folded to nullptr
    imp_FltAcquirePushLockShared((void *)0x128); // Object(=NULL) + 0x128 -> OBJECT_DIRECTORY.Lock
    imp_FltReleasePushLock((void *)0x128);
    imp_ObfDereferenceObject(nullptr);           // Object folded to nullptr
    LODWORD(result) = imp_ZwClose(nullptr);
  }
```

Dedicated integrity auditors verify core Windows binaries and drivers:
- **`sub_14008B35C`:** Opens `L"\\SystemRoot\\system32\\ntdll.dll"` (`ZwOpenFile`), maps it as `SEC_IMAGE` (`ZwCreateSection(..., 0x20, 0x1000000)` -> `ZwMapViewOfSection`), and builds an `EventID = 18` (`SubType = 84`) telemetry record (`0x658` B) to detect user-mode `ntdll.dll` syscall-stub hooking.
- **`sub_140089E8C`:** Parses `ntoskrnl.exe` PE section headers from `qword_140107FE0`, matches `"CFGRO"` (Control Flow Guard read-only section), and pairs with native `sub_140089628`.
- **`0x140049EB8` (`netio.sys`), `0x140087F34` (`ndis.sys`), `0x14008E544` (`\Driver\ksecdd`), `0x14007969C` (`\SystemRoot\system32\ntoskrnl.exe`), `0x140079B18` (`dump_` crash-dump driver prefix), `0x140085754` (`FltEnumerateFilters`), `0x14007E9E0` (`\Device\WFP`):** Walk the loaded driver/minifilter lists under `qword_140107FE8` (module list `ERESOURCE`).

---

## 8. NMI Stack-Walking, Multi-Core Sweeps, HWID Suite, and Encrypted Telemetry

```mermaid
sequenceDiagram
    participant AC as FACEIT_AC.sys
    participant HAL as Windows HAL (HalSendNMI)
    participant ISR as Native .text NMI ISR
    participant CRYPTO as Crypto Pipeline

    AC->>AC: ExAllocatePool(1112 * CpuCount + 1120)
    AC->>HAL: KeRegisterNmiCallback(sub_1400896C4, Pool)
    AC->>HAL: HalSendNMI(AllCoresAffinity)
    HAL-->>ISR: Non-Maskable Interrupt on every logical core
    ISR->>ISR: Read gs:[0x188] (KTHREAD) + mov rax, cr3
    ISR->>ISR: memcpy pool_slot+0x60 (slot+0x58) from rsp+0x28 (max 0x400)
    ISR-->>HAL: lock inc [Pool], return TRUE
    AC->>AC: Delay, then audit stack frames vs modules
    AC->>CRYPTO: Format Event 18/38, AES-128-GCM + RSA-4096
    CRYPTO->>CRYPTO: ZwWriteFile + ZwFlushBuffersFile
```

### 8.1 NMI Broadcast (`0x140089B8C`), Native NMI ISR (`0x1400896C4`), and `RtlWalkFrameChain` (`0x140091714`)

`0x140089B8C` allocates `1112 * ActiveProcessorCount + 1120` bytes (`0x458` B/core), registers native `sub_1400896C4`, broadcasts `HalSendNMI`, delays execution, and audits captured stacks under `qword_140107FE8`:

```asm
; Native .text 0x1400896C4 — sub_1400896C4 (308 B)
0x1400896e5: imul  rdi, rax, 0x458                ; byte_off = CoreIdx * 1112 (slots begin at Pool+0x08)
...
0x1400896f7: mov   rax, qword ptr gs:[0x188]      ; Current KTHREAD -> Pool+byte_off+0x08 (slot+0x00)
0x140089700: mov   qword ptr [rdi + rbx + 8], rax
; ... (Pool+byte_off+0x10/+0x18 = ThreadId/ProcessId [slot+0x08/+0x10],
;      +0x28/+0x30/+0x38 = dynamic KTHREAD stack/trap pointers [slot+0x20/+0x28/+0x30], +0x40 = [KTHREAD+0x80] [slot+0x38])
0x14008978b: mov   rax, cr3                       ; Active CR3 -> Pool+byte_off+0x48 (slot+0x40)
0x14008978e: mov   qword ptr [rdi + rbx + 0x48], rax
...
0x140089798: mov   rax, qword ptr gs:[0x18]       ; KPCR -> [KPCR+0xE0] -> Pool+byte_off+0x50 (slot+0x48)
...
0x1400897c6: mov   ecx, 0x400                     ; Copy up to 1024 B of interrupted kernel stack
...
0x1400897de: call  0x1400a5700                    ; memcpy(Pool+byte_off+0x60 [slot+0x58], rsp+0x28, len)
0x1400897e3: mov   byte ptr [rdi + rbx + 0x20], 1 ; Captured = TRUE
0x1400897e8: lock inc dword ptr [rbx]             ; ++TotalCoresCaptured
```

For synchronous stack-capture events, `sub_140091714` populates a `0x658`-byte `EventID = 18` record (`SubType = (uint8_t)a3 + 151`) with 10 kernel frames from `RtlWalkFrameChain(buf, 10, 1)`, an ISO-8601 UTC timestamp (`L"%4d-%02d-%02dT%02d:%02d:%02dZ - %llx %Iu - %wZ"`), hex context (`L"%llx %llx %x %llx %x %x %x"`), caller/target PIDs, and `PsGetProcessExitStatus`:

```c
  Pool = (wchar_t *)imp_ExAllocatePool(0x200u, 0x658u);
  sub_144000000(Pool, 0x658u);
  *(_DWORD *)Pool = 18;
  *((_DWORD *)Pool + 4) = (unsigned __int8)a3 + 151;
  *((_QWORD *)Pool + 1) = ++qword_140109C40 + 1;
  v10 = imp_ExAllocatePool(0x200u, 0x50u);
  imp_RtlWalkFrameChain((unsigned __int64)v10, 0xAu, v11, v12);
  imp_RtlTimeToTimeFields(Time, TimeFields);
  imp_SeLocateProcessImageName((unsigned __int64)imp_PsGetCurrentProcess(), (unsigned __int64)a2a);
  imp__vsnwprintf(Pool + 270, 0x103u, L"%4d-%02d-%02dT%02d:%02d:%02dZ - %llx %Iu - %wZ", ArgList);
  imp__vsnwprintf(Pool + 530, 0x103u, L"%llx %llx %x %llx %x %x %x", ArgList);
  *((_DWORD *)Pool + 395) = (unsigned int)imp_PsGetCurrentThreadProcessId();
  *((_DWORD *)Pool + 396) = imp_PsGetProcessId(a4);
```

### 8.2 Hardware Fingerprinting (Disk, SMART, RAID/CSMI, NIC MAC, SMBIOS, and PnP)

| HWID Source | Address | IOCTL / Mechanism | Target / Detail |
|---|---|---|---|
| **Storage Device Descriptor** | `0x14004C29C`, `0x14004CB1C` | `0x2D1400` (`IOCTL_STORAGE_QUERY_PROPERTY`) | `0x228`-byte descriptor via `IoBuildDeviceIoControlRequest` + `IofCallDriver` |
| **ATA / SMART Serial** | `0x14004C49C`, `0x14004CB1C` | `0x7C088` (`SMART_RCV_DRIVE_DATA`) | Raw disk serial query |
| **SCSI Miniport & Intel/AMD RAID CSMI** | `0x14004C81C`, `0x14004CE2C`, `0x14004CF54`, `0x14004D390` | `0x4D008` (`IOCTL_SCSI_MINIPORT`) | Signatures `"SCSIDISK"` (`0x14004C81C`) and `"CSMIARY"` (`0x14004CF54`) against `\Driver\iaStorAC`, `\Driver\rcraid`, `\Driver\rcbottom`, `\Driver\spaceport`, `\Driver\volmgr` |
| **AMD RAID Raw Config Device** | `0x14004D7F0` | `IoCreateFileEx` + `ZwReadFile`/`ZwWriteFile` | Opens `L"\\GLOBAL??\\RCConfig0"`, allocates `64 KB`, writes command `{1, ..., 2, 1, 4096}`, reads raw RAID identity |
| **Volume Disk Extents** | `0x140090380` | `0x560000` (`IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`) | Maps `\Filesystem\RAW` / `\Driver\volmgr` logical volumes to physical disks |
| **NIC Permanent MAC** | `0x140057804`, `0x140056BDC`, `0x14005ED8C` | `0x170002` (`IOCTL_NDIS_QUERY_GLOBAL_STATS`) | Enumerates `unk_1400A6240` (`{AD498944-762F-11D0-8DCB-00C04FC3358C}` @ `0x1400A6240`) |
| **Kernel Streaming / Bus Devices** | `0x140056164`, `0x140056330`, `0x1400550E8` | `0x2F0003` (`IOCTL_KS_PROPERTY`) | Opens `\Driver\pci`, `\Driver\HDAudBus`, `\Driver\ksthunk`, `\Driver\Wdf01000` |
| **Physical BIOS / SMBIOS Scan** | `0x14004E020` | `MmMapVideoDisplay(0xE0000, 0x20000, 1)` | Maps physical `0xE0000..0x100000` legacy BIOS/SMBIOS/ACPI RSDP memory directly |
| **PnP Device Properties** | `0x140056474`, `0x14005EB40`, `0x14008EB60`, `0x1400908F8`, `0x1400A10D4` | `IoGetDevicePropertyData` | `DEVPKEY_Device_*` (`{A45C254E-DF1C-4EFD-8020-67D146A850E0}`, `pid = 3, 6, 12` — HardwareIds, Service, ConfigFlags) |

```c
// 0x14004D7F0 -> 0x14400BB00 (sub_14004D7F0)
  // Lifter substituted ObjectAttributes->ObjectName directly; FileHandle folded to nullptr below.
  imp_IoCreateFileEx(&FileHandle, 0x12019Fu, /* ObjectAttributes: */ L"\\GLOBAL??\\RCConfig0", IoStatusBlock, nullptr, 0x80u);
  Pool = imp_ExAllocatePool(0x200u, 0x10000u);
  sub_144000000(Pool, 0x10000u);
  imp_ZwReadFile(nullptr, nullptr, v5, v6, v13, Pool);
  *Pool = 1; Pool[6] = 2; Pool[7] = 1; Pool[8] = 4096;
  imp_ZwWriteFile(nullptr, nullptr, v7, v8, v13, Pool);
  sub_144000000(Pool, 0x10000u);
  imp_ZwReadFile(nullptr, nullptr, nullptr, v9, v13, Pool);
  imp_ExFreePoolWithTag(Pool, 0);
  return (unsigned int)imp_ZwClose(Handle);
```

### 8.3 Hybrid Telemetry Cryptography (`AES-128-GCM` + 4096-Bit `RSA1`)

Telemetry log entries formatted by `0x1400041A0..0x14000480C` (`L"T %d %d"`, `L"T %d %d %lld"`, `L"T %d %ls %hs"`, `L"T %d %wZ %d"`) are encrypted using CNG (`cng.sys`):

```c
// 0x140003A84 -> 0x144000410 (sub_140003A84)
  v5 = (_DWORD *)(a1 + 8);
  imp_KeQueryPerformanceCounter((unsigned __int64)a1a);
  // Note: RtlRandomEx return folded to 0 and v5 increment collapsed in lifted trace
  for ( v6 = 4; v6 != 0; --v6 ) { imp_RtlRandomEx((unsigned __int64)a1a); *v5 = 0; }
  imp_BCryptOpenAlgorithmProvider((void **)(a1 + 40), L"AES", nullptr, 1u);
  imp_BCryptSetProperty(*(void **)(a1 + 40), L"ChainingMode", L"ChainingModeGCM", 0x20u, 0);
  LODWORD(v7) = imp_BCryptGenerateSymmetricKey(*(void **)(a1 + 40), (void **)(a1 + 48), nullptr, 0, v5, 0x10u);

// 0x140003D68 -> 0x1440004D0 (sub_140003D68 — phAlgorithm/phKey/cbResult folded to 0 in lifted trace)
  imp_BCryptOpenAlgorithmProvider(&phAlgorithm, L"RSA", nullptr, 0);
  imp_BCryptImportKeyPair(nullptr, nullptr, L"RSAPUBLICBLOB", &phKey, &loc_140107110, 0x21Bu);
  imp_BCryptEncrypt(nullptr, (void *)(a1 + 8), 0x10u, pPaddingInfo, nullptr, 0); // size query
  Pool = imp_ExAllocatePool(0x200u, 0);                                          // cbResult folded to 0
  imp_BCryptEncrypt(nullptr, (void *)(a1 + 8), 0x10u, pPaddingInfo, nullptr, 0); // encrypt pass
  imp_ZwWriteFile(*(void **)a1, nullptr, nullptr, nullptr, IoStatusBlock, Buffer);
  imp_ZwWriteFile(*(void **)a1, nullptr, nullptr, nullptr, IoStatusBlock, Pool);
  imp_ZwFlushBuffersFile(*(_QWORD *)a1, (unsigned __int64)IoStatusBlock);
```

Raw header bytes of `loc_140107110` at `0x140107110` (`BCRYPT_RSAKEY_BLOB`, `539` bytes):
```text
0x140107110: 52 53 41 31  00 10 00 00  03 00 00 00  00 02 00 00   ; Magic="RSA1", BitLength=4096, cbPublicExp=3, cbModulus=512
0x140107120: 00 00 00 00  00 00 00 00  01 00 01 bd  06 d7 68 e9   ; Exp=0x010001 (65537), Modulus[0..4]=bd 06 d7 68 e9...
```

---

## 9. Recovered Kernel Data Structures and Global State Map

Reconstructed directly from field offsets verified across devirtualized decompiled C and native `.text` disassembly:

```c
// 1. Dynamic XOR IAT Pair (.data 0x140108370..0x140109570: 267 active 16B entries across 288 slots, 4,608 B total)
typedef struct _FACEIT_XOR_IAT_PAIR {
    uint64_t EncodedPtr;           // +0x00: TargetVA ^ XorKey
    uint64_t XorKey;               // +0x08: 64-bit key (9 fixed bits: AND=0x437600000000, ~OR=0x100000000)
} FACEIT_XOR_IAT_PAIR;             // sizeof = 0x10 (16 bytes)

// 2. Per-Core NMI Capture Pool & Slot (allocated 8 + (CpuCount + 1) * 1112 = 1112 * CpuCount + 1120 by 0x140089B8C, filled by native 0x1400896C4)
//    Note: Pool+0x00 holds the 8-byte header (lock-incremented uint32_t TotalCoresCaptured + 4B pad); per-core slots begin at Pool+0x08 (stride 0x458 = 1,112 B).
typedef struct _FACEIT_NMI_CORE_SLOT {
    void    *CurrentKthread;       // +0x00 (Pool+0x08): gs:[0x188]
    uint64_t ThreadId;             // +0x08 (Pool+0x10): PsGetCurrentThreadId()
    uint64_t ProcessId;            // +0x10 (Pool+0x18): PsGetCurrentProcessId()
    uint8_t  CapturedFlag;         // +0x18 (Pool+0x20): set to 1 by ISR
    uint8_t  Pad[7];               // +0x19..+0x1F
    uint64_t KthreadFieldA;        // +0x20 (Pool+0x28): dynamic KTHREAD offset (StackBase / InitialStack)
    uint64_t KthreadFieldB;        // +0x28 (Pool+0x30): dynamic KTHREAD offset (StackLimit)
    uint64_t KthreadFieldC;        // +0x30 (Pool+0x38): dynamic KTHREAD offset (TrapFrame)
    uint32_t SystemCallNumber;     // +0x38 (Pool+0x40): *(uint32_t*)(KTHREAD + 0x80)
    uint32_t Pad2;                 // +0x3C
    uint64_t Cr3;                  // +0x40 (Pool+0x48): mov rax, cr3
    uint32_t KpcrFieldE0;          // +0x48 (Pool+0x50): *(uint32_t*)(gs:[0x18] + 0xE0)
    uint32_t Pad3;                 // +0x4C
    uint64_t CopiedStackBytes;     // +0x50 (Pool+0x58): min(page_remaining, 0x400)
    uint8_t  StackSnapshot[0x400]; // +0x58..+0x457 (Pool+0x60..Pool+0x45F): raw interrupted kernel stack
} FACEIT_NMI_CORE_SLOT;            // sizeof = 0x458 (1,112 bytes)

// 3. Telemetry Event Header (EventID 18 = 0x658 B @ 0x140091714 / 0x14008B35C; EventID 38 = 0x4D8 B @ 0x140047E04 / 0x140011BE0)
typedef struct _FACEIT_TELEMETRY_EVENT_18 {
    uint32_t EventType;            // +0x00: 18 (Stackwalk / ntdll audit) or 38 (File/HVCI/EFI hash)
    uint32_t Pad0;                 // +0x04
    uint64_t SequenceId;           // +0x08: ++qword_140109C40
    uint32_t SubType;              // +0x10: (a3 + 151) for RtlWalkFrameChain, 84 for ntdll.dll
    uint8_t  Reserved[0x208];      // +0x14..+0x21B
    wchar_t  IsoTimestampMsg[260]; // +0x21C: L"%4d-%02d-%02dT%02d:%02d:%02dZ - %llx %Iu - %wZ"
    wchar_t  HexContextMsg[260];   // +0x424: L"%llx %llx %x %llx %x %x %x"
    uint32_t CallerPid;            // +0x62C: PsGetCurrentThreadProcessId()
    uint32_t TargetPid;            // +0x630: PsGetProcessId(a4)
    uint32_t Flags;                // +0x634
    uint8_t  TrailingContext[0x20];// +0x638..+0x657: ExitStatus & tail metadata
} FACEIT_TELEMETRY_EVENT_18;       // sizeof = 0x658 (1,624 bytes)

// 4. Hybrid AES-128-GCM / RSA-4096 Telemetry Session Context (0x140003A84 / 0x140003D68)
typedef struct _FACEIT_CRYPTO_CTX {
    HANDLE   LogFileHandle;        // +0x00: ZwWriteFile / ZwFlushBuffersFile target
    uint8_t  Aes128SessionKey[16]; // +0x08: 4 x RtlRandomEx(), RSA-4096 wrapped at 0x140003D68
    uint8_t  Reserved[16];         // +0x18
    void    *hAesAlgorithm;        // +0x28: BCryptOpenAlgorithmProvider(L"AES", ChainingModeGCM)
    void    *hAesKey;              // +0x30: BCryptGenerateSymmetricKey(...)
} FACEIT_CRYPTO_CTX;               // sizeof = 0x38 (56 bytes)

// 5. Async Process-Kill WorkItem Context (0x140066424)
typedef struct _FACEIT_WORKITEM_KILL_CTX {
    void    *IoWorkItem;           // +0x00: IoFreeWorkItem(...)
    void    *TargetEprocess;       // +0x08: ObOpenObjectByPointer -> ZwTerminateProcess
    int32_t  ExitStatus;           // +0x10: ZwTerminateProcess exit code
    uint32_t Pad14;                // +0x14: 8-byte alignment padding
} FACEIT_WORKITEM_KILL_CTX;        // sizeof = 0x18 (24 bytes)
```

Key global pointers resolved and named inside `FACEIT_AC.sys.i64`:

| `.data` / `.rdata` VA | Semantic Name | Architectural Role |
|---|---|---|
| `0x1400A6110` | `unk_1400A6110` | Minifilter `IRP_MJ_CREATE` + `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION` table |
| `0x1400A6170` | `unk_1400A6170` | `FLT_REGISTRATION` (`Size=0x70, Ver=0x203`) |
| `0x1400A6240` | `unk_1400A6240` | `{AD498944-762F-11D0-8DCB-00C04FC3358C}` |
| `0x1400AEA60` | `loc_1400AEA60` | `{B52AF5FB-424B-4BB9-A160-5B38BE94E568}` |
| `0x140107110` | `loc_140107110` | Plaintext 539-byte `RSA1` 4096-bit public key |
| `0x140107F48` | `loc_140107F48` | `{F0E20F09-D97A-49A9-8046-BB6E22E6BB2E}, pid=2` |
| `0x140107FD8` | `qword_140107FD8` | PushLock-protected tracked process list |
| `0x140107FE0` | `qword_140107FE0` | Internal loaded kernel driver list head |
| `0x140107FE8` | `qword_140107FE8` | `ERESOURCE` guarding module list |
| `0x1401095B0` | `qword_1401095B0` | Protected game PID (`cs2.exe`) |
| `0x140109A60` | `qword_140109A60` | `faceitclient.exe` PID |
| `0x140109BD0` | `qword_140109BD0` | `faceitservice.exe` PID |
| `0x140109BE8` | `qword_140109BE8` | `ObRegisterCallbacks` protection context & handle (`+0x18`) |
| `0x140109BF8` / `0x14010A0A0` / `0x140109C48` / `0x140109C60` | `qword_140109C60{Pte,Pde,Ppe,Pxe}BaseSelfMap` | 4-level kernel page-table self-map base pointers used by native `0x14009D410` |
| `0x140109C30` / `0x140109C50` | `qword_140109C30` / `qword_140109C50` | `\\FACEIT` server port & `PFLT_FILTER` |
| `0x14010A578` / `0x14010A588` | `unk_14010A578` / `qword_14010A588` | Registry callback cookie (`451337.1337`) & protected `ETHREAD` |

---

## 10. Obfuscation Weaknesses and Unvirtualized Native `.text` Functions

```mermaid
flowchart TD
    subgraph BLOAT["Protected by 59.26 MiB Griffin .grfn1"]
        G1["0x14000D42C: 16B stub\n134,002 VM insns (8,375 insns/B)"]
        G2["0x140015450: 32B stub\n138,137 VM insns (4,317 insns/B)"]
        G3["0x1400014D0: 1 API call\n230,009 VM insns"]
    end
    subgraph NAKED["Left Unvirtualized in Native .text / .data"]
        N1["0x14009D410 (219 B)\nFull 4-Level PML4->PTE NX Scanner"]
        N2["0x140053F2C + 0x1400540CC\nBOTH ObRegisterCallbacks Handle Strippers"]
        N3["0x140007930 / 462E4 / 471C0 / 49388\nALL 4 Minifilter Callbacks + SSDT Check"]
        N4["0x1400932DC (1,424 B) + 0x140073A78\nSection/Process Hook + CmCallback"]
        N5["0x140026B60 + 0x14000234C\nCentral Unsalted Recursive FNV-1a Resolver"]
        N6["0x140089628 + 0x1400896C4 + 0x1400A1BC0\nUnsigned Page Check · NMI ISR · Zydis · RSA1"]
    end
    G3 -->|"Calls native resolver"| N5
    N2 -->|"Reads adjacent q0^q1"| N5
```

### 10.1 Fourteen core callbacks and scanners left unvirtualized in `.text`

Every single one of these functions ships plaintext in original `.text` — untouched by Griffin — and yields clean IDA decompilation directly on the unmodified binary:

1. **`sub_14009D410` (`0x14009D410`, `219 B`, `seg = .text`):** Full 4-level x86-64 page-table walker (`PML4` `qword_140109C60` -> `PDPT` `qword_140109C48` -> `PD` `qword_14010A0A0` -> `PT` `qword_140109BF8`) detecting Present + Executable (`NX == 0`) 1 GB, 2 MB, and 4 KB pages:
```c
char __fastcall sub_14009D410(unsigned __int64 a1, __int64 a2)
{
  v2 = a1 + a2; v3 = a1;
  if ( a1 >= a1 + a2 ) return 0;
  while ( (*(_BYTE *)(qword_140109C60 + 8 * ((v3 >> 39) & 0x1FF)) & 1) == 0 ) { // PML4 (512 GiB)
    v3 += 0x8000000000LL; if ( v3 >= v2 ) return 0;
  }
  v5 = *(_QWORD *)(((v3 >> 27) & 0x1FFFF8) + qword_140109C48);                  // PDPT (1 GiB)
  if ( (v5 & 1) == 0 ) { v3 += 0x40000000; ... }
  if ( (v5 & 0x80u) != 0LL ) { if ( v5 >= 0 ) return 1; ... }                           // Huge + NX==0
  v6 = *(_QWORD *)(((v3 >> 18) & 0x3FFFFFF8) + qword_14010A0A0);                // PD (2 MiB)
  if ( (v6 & 1) == 0 ) { v3 += 0x200000; ... }
  if ( (v6 & 0x80u) != 0LL ) { if ( v6 >= 0 ) return 1; ... }                           // Large + NX==0
  v7 = *(_QWORD *)(((v3 >> 9) & 0x7FFFFFFFF8LL) + qword_140109BF8);             // PT (4 KiB)
  if ( (v7 & 1) == 0 || v7 < 0 ) { v3 += 4096; ... }
  return 1;
}
```
2. **`sub_140053F2C` & `sub_1400540CC`:** Both `ObRegisterCallbacks` handle-stripping engines with every protected PID global and every access-mask constant (`0xFFFFF3C5`, `0xFFFFF345`, `0xFFFFFB44`) exposed in plain `.text`.
3. **All Four Minifilter Callbacks (`0x140007930` `InstanceSetup`, `0x1400462E4` `PreCreate`, `0x1400471C0` `PostCreate`, `0x140049388` `PreAcquireForSectionSynchronization` + inline SSDT `KiServiceTable` verifier `0x140049430`):**
```asm
0x140049439: mov    eax, ecx
0x14004943b: and    eax, 0xfff          ; KTHREAD.SystemCallNumber & 0xFFF
0x140049440: mov    ecx, [r8 + rax*4]   ; KiServiceTable[idx]
...                                     ; loads expected handler (qword_140109110 ^ qword_140109118) into rax
0x140049452: sar    ecx, 4              ; signed 28-bit RVA
0x140049455: movsxd rdx, ecx
0x140049458: add    rdx, r8             ; resolved handler VA
0x14004945b: cmp    rdx, rax            ; verify against expected ntoskrnl target
```
4. **`sub_1400932DC` (`0x1400932DC`, `1,424 B` — Largest Native Function in the Driver):** Unvirtualized Section/Process hook calling `ObReferenceObjectByHandle(PsProcessType)`, `ZwQuerySection`, `SeLocateProcessImageName`, and `RtlCaptureStackBackTrace`, forwarding to the XOR-encrypted original target (`0x140093331: mov r11, [rax+8]; xor r11, [rax]`).
5. **`sub_140073A78`:** Unvirtualized Registry callback dispatcher.
6. **`sub_140089628` (`0x140089628`, `154 B`):** Normal-IRQL `MmGetPhysicalAddress` + `ntoskrnl` range verifier sitting right beside **`sub_1400896C4` (`0x1400896C4`, `308 B`)**.
7. **`sub_1400A1BC0` (`0x1400A1BC0`, `321 B`):** Embedded Zydis x86-64 decoder (`0x80200001` = `ZYDIS_STATUS_NO_MORE_DATA`).
8. **`sub_140026B60` & `sub_14000234C`:** The central lazy API resolver.

### 10.2 Non-tail-call recursive FNV-1a resolver (`sub_14000234C`)
Leaving an unsalted standard FNV-1a export resolver plaintext in `.text` undermined `59.26 MiB` of API obfuscation; failing to iterate (`sub rsp, 0x28; ...; call 0x14000234c`) burns `48` bytes of finite Ring-0 kernel stack per export-name character across `3,398` `ntoskrnl.exe` exports (out of `3,711` total exports across the 5 resolved kernel modules).

### 10.3 Virtualization overhead (`399.2x` `.devirt` / `379.2x` `.devirt+.dvrdata` ratio, up to `8,375` VM instructions/byte)

| Function VA | Recovered Name | Executed VM Insns | Final x64 Size | Bloat Ratio | Recovered APIs |
|---|---|---:|---:|---:|---|
| `0x14000D42C` | `sub_14000D42C` | `134,002` | `16 B` | **`8,375.1` insns/B** | *(none)* |
| `0x140015450` | `sub_140015450` | `138,137` | `32 B` | **`4,316.8` insns/B** | *(none)* |
| `0x140042944` | `sub_140042944` | `57,624` | `16 B` | **`3,601.5` insns/B** | *(none)* |
| `0x1400063E8` | `sub_1400063E8` | `573,066` | `160 B` | **`3,581.7` insns/B** | `MmGetSystemRoutineAddress`, `ZwQuerySystemInformation`, `ExAllocatePool` |
| `0x1400854F4` | `sub_1400854F4` | `91,534` | `32 B` | **`2,860.4` insns/B** | *(none)* |
| `0x1400274A0` | `sub_1400274A0` | `41,722` | `16 B` | **`2,607.6` insns/B** | *(none)* |
| `0x14007969C` | `sub_14007969C` | `121,023` | `48 B` | **`2,521.3` insns/B** | `RtlEqualUnicodeString` |
| `0x140040104` | `sub_140040104` | `161,262` | `64 B` | **`2,519.7` insns/B** | `ExAllocatePool`, `ExFreePoolWithTag` |

### 10.4 Adjacent `{ enc_ptr, xor_key }` storage and 9 fixed key bits
Storing `q0 = ptr ^ key` and `q1 = key` 8 bytes apart across `0x140108370..0x140109570` (`267` active 16-byte pairs across `288` slots) makes dumping all `267` resolved imports a 3-line XOR sweep, while `9 / 64` constant key bits (`AND = 0x437600000000`, `~OR = 0x100000000`) confirm unmixed `RDTSC` key generation.

### 10.5 Hardcoded altitudes (`L"13.37"`, `L"451337.1337"`), PDB path, and plaintext `RSA1` blob
The signed production driver registers `ObRegisterCallbacks` at altitude **`L"13.37"`** (`0x1400532BC`) and `CmRegisterCallbackEx` at **`L"451337.1337"`** (`0x14007393C`), retains its full CI build PDB path (`C:\b\18855235363\driver\x64\Release\FACEIT_AC.pdb`), and leaves its 539-byte 4096-bit `RSA1` public key unencrypted at `0x140107110`.

### 10.6 Plaintext stack-string reconstruction
Every obfuscated `.rdata` string decrypts into plaintext `UNICODE_STRING` / `OBJECT_ATTRIBUTES` buffers on the stack immediately before kernel API calls, automatically yielding `679` runtime string observations (`79` distinct runtime strings: `68` non-formatter literals + `11` format strings) without implementing a dedicated string decryptor.

---

## 11. Recovery Inventories

### 11.1 267-entry dynamic XOR IAT table (`.data 0x140108370..0x140109570`, 2 Entries per Row across 134 Rows; `#144` & `#261` both resolve `PsGetThreadProcess`)

| # | `.data` VA | Module | Resolved Symbol | # | `.data` VA | Module | Resolved Symbol |
|---:|---|---|---|---|---|---:|---|
| 1 | `0x140108370` | `ntoskrnl.exe` | `RtlDowncaseUnicodeString` | 135 | `0x140108CF0` | `ntoskrnl.exe` | `MmSectionObjectType` |
| 2 | `0x140108380` | `ntoskrnl.exe` | `KeLeaveCriticalRegion` | 136 | `0x140108D00` | `ntoskrnl.exe` | `PsSetLoadImageNotifyRoutine` |
| 3 | `0x140108390` | `ntoskrnl.exe` | `PsLookupProcessByProcessId` | 137 | `0x140108D10` | `ntoskrnl.exe` | `ExReleaseSpinLockExclusive` |
| 4 | `0x1401083A0` | `ntoskrnl.exe` | `PsReleaseProcessExitSynchronization` | 138 | `0x140108D20` | `ntoskrnl.exe` | `ExAcquireSpinLockShared` |
| 5 | `0x1401083B0` | `ntoskrnl.exe` | `MmCopyMemory` | 139 | `0x140108D30` | `cng.sys` | `BCryptDestroyHash` |
| 6 | `0x1401083C0` | `ntoskrnl.exe` | `ObfDereferenceObject` | 140 | `0x140108D40` | `ntoskrnl.exe` | `CmUnRegisterCallback` |
| 7 | `0x1401083D0` | `ntoskrnl.exe` | `IofCallDriver` | 141 | `0x140108D50` | `ntoskrnl.exe` | `RtlCaptureStackBackTrace` |
| 8 | `0x1401083E0` | `ntoskrnl.exe` | `_strnicmp` | 142 | `0x140108D60` | `ntoskrnl.exe` | `wcsrchr` |
| 9 | `0x1401083F0` | `ntoskrnl.exe` | `KeStackAttachProcess` | 143 | `0x140108D70` | `ntoskrnl.exe` | `ZwOpenKey` |
| 10 | `0x140108400` | `ntoskrnl.exe` | `IoGetDeviceObjectPointer` | 144 | `0x140108D80` | `ntoskrnl.exe` | `PsGetThreadProcess` |
| 11 | `0x140108410` | `ntoskrnl.exe` | `_vsnwprintf` | 145 | `0x140108D90` | `ntoskrnl.exe` | `KeGetCurrentProcessorNumberEx` |
| 12 | `0x140108420` | `ntoskrnl.exe` | `KeUnstackDetachProcess` | 146 | `0x140108DA0` | `FLTMGR.SYS` | `FltSendMessage` |
| 13 | `0x140108430` | `ntoskrnl.exe` | `KeInitializeEvent` | 147 | `0x140108DB0` | `ntoskrnl.exe` | `PsGetCurrentThreadId` |
| 14 | `0x140108440` | `ntoskrnl.exe` | `KeWaitForSingleObject` | 148 | `0x140108DC0` | `FLTMGR.SYS` | `FltGetDeviceObject` |
| 15 | `0x140108450` | `ntoskrnl.exe` | `PsAcquireProcessExitSynchronization` | 149 | `0x140108DD0` | `ntoskrnl.exe` | `PsSetCreateProcessNotifyRoutineEx` |
| 16 | `0x140108460` | `ntoskrnl.exe` | `ExAcquireResourceSharedLite` | 150 | `0x140108DE0` | `ntoskrnl.exe` | `wcsstr` |
| 17 | `0x140108470` | `ntoskrnl.exe` | `ExFreePoolWithTag` | 151 | `0x140108DF0` | `ntoskrnl.exe` | `KeReleaseInStackQueuedSpinLock` |
| 18 | `0x140108480` | `ntoskrnl.exe` | `ExReleaseResourceLite` | 152 | `0x140108E00` | `ntoskrnl.exe` | `IoGetDeviceInterfaces` |
| 19 | `0x140108490` | `ntoskrnl.exe` | `IoBuildDeviceIoControlRequest` | 153 | `0x140108E10` | `ntoskrnl.exe` | `ExReleasePushLockSharedEx` |
| 20 | `0x1401084A0` | `ntoskrnl.exe` | `KeEnterCriticalRegion` | 154 | `0x140108E20` | `ntoskrnl.exe` | `KeQueryTimeIncrement` |
| 21 | `0x1401084B0` | `CI.dll` | `**MODULE_BASE**` | 155 | `0x140108E30` | `ntoskrnl.exe` | `wcsncmp` |
| 22 | `0x1401084C0` | `ntoskrnl.exe` | `RtlUnicodeToUTF8N` | 156 | `0x140108E40` | `ntoskrnl.exe` | `ZwQuerySystemInformationEx` |
| 23 | `0x1401084D0` | `ntoskrnl.exe` | `ExAllocatePool` | 157 | `0x140108E50` | `FLTMGR.SYS` | `FltGetFileNameInformation` |
| 24 | `0x1401084E0` | `ntoskrnl.exe` | `IoFreeWorkItem` | 158 | `0x140108E60` | `ntoskrnl.exe` | `MmIsDriverVerifyingByAddress` |
| 25 | `0x1401084F0` | `cng.sys` | `BCryptEncrypt` | 159 | `0x140108E70` | `FLTMGR.SYS` | `FltFreePoolAlignedWithTag` |
| 26 | `0x140108500` | `ntoskrnl.exe` | `RtlRandomEx` | 160 | `0x140108E80` | `ntoskrnl.exe` | `NtReadFile` |
| 27 | `0x140108510` | `ntoskrnl.exe` | `KeQueryPerformanceCounter` | 161 | `0x140108E90` | `ntoskrnl.exe` | `ZwOpenProcess` |
| 28 | `0x140108520` | `ntoskrnl.exe` | `IoQueueWorkItem` | 162 | `0x140108EA0` | `ntoskrnl.exe` | `ExAllocatePoolWithQuota` |
| 29 | `0x140108530` | `ntoskrnl.exe` | `ZwClose` | 163 | `0x140108EB0` | `ntoskrnl.exe` | `KeEnterGuardedRegion` |
| 30 | `0x140108540` | `ntoskrnl.exe` | `ZwFlushBuffersFile` | 164 | `0x140108EC0` | `ntoskrnl.exe` | `RtlWalkFrameChain` |
| 31 | `0x140108550` | `ntoskrnl.exe` | `RtlTimeToTimeFields` | 165 | `0x140108ED0` | `ntoskrnl.exe` | `IoFreeIrp` |
| 32 | `0x140108560` | `ntoskrnl.exe` | `IoAllocateWorkItem` | 166 | `0x140108EE0` | `ntoskrnl.exe` | `PsGetThreadId` |
| 33 | `0x140108570` | `cng.sys` | `**MODULE_BASE**` | 167 | `0x140108EF0` | `ntoskrnl.exe` | `ExCreateCallback` |
| 34 | `0x140108580` | `ntoskrnl.exe` | `ZwWriteFile` | 168 | `0x140108F00` | `ntoskrnl.exe` | `RtlCompareMemory` |
| 35 | `0x140108590` | `ntoskrnl.exe` | `**MODULE_BASE**` | 169 | `0x140108F10` | `ntoskrnl.exe` | `PsGetProcessExitProcessCalled` |
| 36 | `0x1401085A0` | `ntoskrnl.exe` | `IoCreateFileEx` | 170 | `0x140108F20` | `ntoskrnl.exe` | `ExRaiseHardError` |
| 37 | `0x1401085B0` | `ntoskrnl.exe` | `ZwAllocateVirtualMemory` | 171 | `0x140108F30` | `ntoskrnl.exe` | `RtlCompareUnicodeString` |
| 38 | `0x1401085C0` | `ntoskrnl.exe` | `PsGetCurrentProcess` | 172 | `0x140108F40` | `ntoskrnl.exe` | `ZwUnmapViewOfSection` |
| 39 | `0x1401085D0` | `ntoskrnl.exe` | `KeTestAlertThread` | 173 | `0x140108F50` | `ntoskrnl.exe` | `towupper` |
| 40 | `0x1401085E0` | `ntoskrnl.exe` | `KeInsertQueueApc` | 174 | `0x140108F60` | `ntoskrnl.exe` | `RtlAppendUnicodeToString` |
| 41 | `0x1401085F0` | `ntoskrnl.exe` | `PsGetThreadTeb` | 175 | `0x140108F70` | `ntoskrnl.exe` | `KeLeaveGuardedRegion` |
| 42 | `0x140108600` | `ntoskrnl.exe` | `wcsncpy` | 176 | `0x140108F80` | `ntoskrnl.exe` | `_snprintf` |
| 43 | `0x140108610` | `ntoskrnl.exe` | `KeInitializeApc` | 177 | `0x140108F90` | `ntoskrnl.exe` | `PsGetProcessInheritedFromUniqueProcessId` |
| 44 | `0x140108620` | `ntoskrnl.exe` | `_snwprintf` | 178 | `0x140108FA0` | `ntoskrnl.exe` | `ZwCreateFile` |
| 45 | `0x140108630` | `ntoskrnl.exe` | `strncmp` | 179 | `0x140108FB0` | `ntoskrnl.exe` | `PsGetProcessImageFileName` |
| 46 | `0x140108640` | `ntoskrnl.exe` | `PsGetProcessWow64Process` | 180 | `0x140108FC0` | `ntoskrnl.exe` | `_wcsnicmp` |
| 47 | `0x140108650` | `ntoskrnl.exe` | `RtlImageDirectoryEntryToData` | 181 | `0x140108FD0` | `ntoskrnl.exe` | `ZwProtectVirtualMemory` |
| 48 | `0x140108660` | `ntoskrnl.exe` | `RtlGetVersion` | 182 | `0x140108FE0` | `ntoskrnl.exe` | `ZwQueryInformationFile` |
| 49 | `0x140108670` | `ntoskrnl.exe` | `IoGetRequestorProcess` | 183 | `0x140108FF0` | `ntoskrnl.exe` | `IoGetTopLevelIrp` |
| 50 | `0x140108680` | `ntoskrnl.exe` | `IofCompleteRequest` | 184 | `0x140109000` | `ntoskrnl.exe` | `FsRtlQueryInformationFile` |
| 51 | `0x140108690` | `ntoskrnl.exe` | `ZwCreateSection` | 185 | `0x140109010` | `ntoskrnl.exe` | `PsLookupThreadByThreadId` |
| 52 | `0x1401086A0` | `ntoskrnl.exe` | `KeAcquireSpinLockRaiseToDpc` | 186 | `0x140109020` | `ntoskrnl.exe` | `KeQueryPrcbAddress` |
| 53 | `0x1401086B0` | `ntoskrnl.exe` | `swprintf` | 187 | `0x140109030` | `ntoskrnl.exe` | `PsGetThreadProcessId` |
| 54 | `0x1401086C0` | `ntoskrnl.exe` | `IoCreateSymbolicLink` | 188 | `0x140109040` | `ntoskrnl.exe` | `ZwOpenFile` |
| 55 | `0x1401086D0` | `ntoskrnl.exe` | `MmMapViewInSystemSpace` | 189 | `0x140109050` | `ntoskrnl.exe` | `towlower` |
| 56 | `0x1401086E0` | `ntoskrnl.exe` | `KeReleaseGuardedMutex` | 190 | `0x140109060` | `ntoskrnl.exe` | `IoAllocateIrp` |
| 57 | `0x1401086F0` | `ntoskrnl.exe` | `PsReferenceProcessFilePointer` | 191 | `0x140109070` | `ntoskrnl.exe` | `IoInvalidateDeviceState` |
| 58 | `0x140108700` | `ntoskrnl.exe` | `KeDelayExecutionThread` | 192 | `0x140109080` | `cng.sys` | `BCryptCreateHash` |
| 59 | `0x140108710` | `ntoskrnl.exe` | `PsReferenceSiloContext` | 193 | `0x140109090` | `cng.sys` | `BCryptHashData` |
| 60 | `0x140108720` | `ntoskrnl.exe` | `strncpy` | 194 | `0x1401090A0` | `FLTMGR.SYS` | `FltQueryInformationFile` |
| 61 | `0x140108730` | `ntoskrnl.exe` | `PsGetCurrentThreadProcessId` | 195 | `0x1401090B0` | `ntoskrnl.exe` | `ZwSetInformationProcess` |
| 62 | `0x140108740` | `ntoskrnl.exe` | `MmUnmapViewInSystemSpace` | 196 | `0x1401090C0` | `ntoskrnl.exe` | `IoBuildSynchronousFsdRequest` |
| 63 | `0x140108750` | `FLTMGR.SYS` | `**MODULE_BASE**` | 197 | `0x1401090D0` | `ntoskrnl.exe` | `FsRtlCreateSectionForDataScan` |
| 64 | `0x140108760` | `ntoskrnl.exe` | `KeAcquireGuardedMutex` | 198 | `0x1401090E0` | `FLTMGR.SYS` | `FltCancelFileOpen` |
| 65 | `0x140108770` | `ntoskrnl.exe` | `IoReleaseCancelSpinLock` | 199 | `0x1401090F0` | `ntoskrnl.exe` | `ZwDuplicateToken` |
| 66 | `0x140108780` | `ntoskrnl.exe` | `IoCreateDevice` | 200 | `0x140109120` | `ntoskrnl.exe` | `PsGetProcessSessionId` |
| 67 | `0x140108790` | `ntoskrnl.exe` | `IoQueryFileDosDeviceName` | 201 | `0x140109130` | `ntoskrnl.exe` | `MmAllocateMdlForIoSpace` |
| 68 | `0x1401087A0` | `ntoskrnl.exe` | `ZwQuerySystemInformation` | 202 | `0x140109140` | `ntoskrnl.exe` | `RtlUnicodeStringToInteger` |
| 69 | `0x1401087B0` | `ntoskrnl.exe` | `ObReferenceObjectByHandle` | 203 | `0x140109150` | `FLTMGR.SYS` | `FltGetDiskDeviceObject` |
| 70 | `0x1401087C0` | `ntoskrnl.exe` | `KeReleaseSpinLock` | 204 | `0x140109160` | `ntoskrnl.exe` | `ZwReadFile` |
| 71 | `0x1401087D0` | `ntoskrnl.exe` | `IoDeleteDevice` | 205 | `0x140109170` | `ntoskrnl.exe` | `KeAcquireSpinLockAtDpcLevel` |
| 72 | `0x1401087E0` | `ntoskrnl.exe` | `IoGetRequestorProcessId` | 206 | `0x140109190` | `ntoskrnl.exe` | `IoReleaseRemoveLockEx` |
| 73 | `0x1401087F0` | `ntoskrnl.exe` | `IoDeleteSymbolicLink` | 207 | `0x1401091A0` | `ntoskrnl.exe` | `IoEnumerateDeviceObjectList` |
| 74 | `0x140108800` | `ntoskrnl.exe` | `ObOpenObjectByPointer` | 208 | `0x1401091B0` | `ntoskrnl.exe` | `CmRegisterCallbackEx` |
| 75 | `0x140108810` | `ntoskrnl.exe` | `IoDriverObjectType` | 209 | `0x1401091C0` | `ntoskrnl.exe` | `MmCopyVirtualMemory` |
| 76 | `0x140108820` | `FLTMGR.SYS` | `FltReleasePushLock` | 210 | `0x1401091D0` | `ntoskrnl.exe` | `IoReleaseRemoveLockAndWaitEx` |
| 77 | `0x140108830` | `ntoskrnl.exe` | `ObReferenceObjectByName` | 211 | `0x1401091E0` | `FLTMGR.SYS` | `FltAcquirePushLockExclusive` |
| 78 | `0x140108840` | `ntoskrnl.exe` | `IoDeviceObjectType` | 212 | `0x1401091F0` | `cng.sys` | `BCryptDecrypt` |
| 79 | `0x140108850` | `ntoskrnl.exe` | `PsGetProcessId` | 213 | `0x140109200` | `ntoskrnl.exe` | `PsWrapApcWow64Thread` |
| 80 | `0x140108860` | `ntoskrnl.exe` | `ObReferenceObjectByPointer` | 214 | `0x140109210` | `ntoskrnl.exe` | `NtClose` |
| 81 | `0x140108870` | `ntoskrnl.exe` | `ExEnumHandleTable` | 215 | `0x140109220` | `ntoskrnl.exe` | `PsGetCurrentProcessWow64Process` |
| 82 | `0x140108880` | `ntoskrnl.exe` | `IoGetDeviceAttachmentBaseRef` | 216 | `0x140109230` | `ntoskrnl.exe` | `PsSetCreateThreadNotifyRoutine` |
| 83 | `0x140108890` | `ntoskrnl.exe` | `ZwQuerySymbolicLinkObject` | 217 | `0x140109240` | `FLTMGR.SYS` | `FltGetRequestorProcessIdEx` |
| 84 | `0x1401088A0` | `ntoskrnl.exe` | `ZwQueryObject` | 218 | `0x140109250` | `ntoskrnl.exe` | `ExQueueWorkItem` |
| 85 | `0x1401088B0` | `ntoskrnl.exe` | `ExfUnblockPushLock` | 219 | `0x140109260` | `ntoskrnl.exe` | `ZwDuplicateObject` |
| 86 | `0x1401088C0` | `ntoskrnl.exe` | `ObQueryNameString` | 220 | `0x140109270` | `cng.sys` | `BCryptFinishHash` |
| 87 | `0x1401088D0` | `ntoskrnl.exe` | `KeAcquireQueuedSpinLock` | 221 | `0x140109280` | `ntoskrnl.exe` | `_vsnprintf` |
| 88 | `0x1401088E0` | `ntoskrnl.exe` | `KeReleaseQueuedSpinLock` | 222 | `0x140109290` | `ntoskrnl.exe` | `ProbeForRead` |
| 89 | `0x1401088F0` | `ntoskrnl.exe` | `MmSystemRangeStart` | 223 | `0x1401092A0` | `ntoskrnl.exe` | `PsResumeProcess` |
| 90 | `0x140108900` | `ntoskrnl.exe` | `ZwOpenDirectoryObject` | 224 | `0x1401092B0` | `ntoskrnl.exe` | `ZwQueryInformationProcess` |
| 91 | `0x140108910` | `ntoskrnl.exe` | `MmIsAddressValid` | 225 | `0x1401092C0` | `ntoskrnl.exe` | `MmGetPhysicalAddress` |
| 92 | `0x140108920` | `ntoskrnl.exe` | `IoGetDeviceProperty` | 226 | `0x1401092D0` | `FLTMGR.SYS` | `FltGetFileSystemType` |
| 93 | `0x140108930` | `ntoskrnl.exe` | `RtlPrefixUnicodeString` | 227 | `0x1401092E0` | `ntoskrnl.exe` | `ZwTerminateProcess` |
| 94 | `0x140108940` | `FLTMGR.SYS` | `FltAcquirePushLockShared` | 228 | `0x1401092F0` | `ntoskrnl.exe` | `KeQueryUnbiasedInterruptTimePrecise` |
| 95 | `0x140108950` | `ntoskrnl.exe` | `IoFileObjectType` | 229 | `0x140109300` | `ntoskrnl.exe` | `PsIsProtectedProcessLight` |
| 96 | `0x140108960` | `ntoskrnl.exe` | `RtlEqualUnicodeString` | 230 | `0x140109310` | `FLTMGR.SYS` | `FltGetFileNameInformationUnsafe` |
| 97 | `0x140108970` | `ntoskrnl.exe` | `ZwOpenSymbolicLinkObject` | 231 | `0x140109320` | `ntoskrnl.exe` | `PsSuspendProcess` |
| 98 | `0x140108980` | `ntoskrnl.exe` | `ObGetObjectType` | 232 | `0x140109330` | `ntoskrnl.exe` | `ZwQuerySection` |
| 99 | `0x140108990` | `hal.dll` | `**MODULE_BASE**` | 233 | `0x140109340` | `FLTMGR.SYS` | `FltReleaseFileNameInformation` |
| 100 | `0x1401089A0` | `ntoskrnl.exe` | `KeLowerIrql` | 234 | `0x140109350` | `ntoskrnl.exe` | `PsIsThreadTerminating` |
| 101 | `0x1401089B0` | `ntoskrnl.exe` | `KeSetTimer` | 235 | `0x140109360` | `ntoskrnl.exe` | `MmGetVirtualForPhysical` |
| 102 | `0x1401089C0` | `ntoskrnl.exe` | `ZwWaitForSingleObject` | 236 | `0x140109370` | `ntoskrnl.exe` | `RtlLookupFunctionEntry` |
| 103 | `0x140108A10` | `ntoskrnl.exe` | `KfRaiseIrql` | 237 | `0x140109380` | `ntoskrnl.exe` | `KeIpiGenericCall` |
| 104 | `0x140108A40` | `ntoskrnl.exe` | `PsTerminateSystemThread` | 238 | `0x140109390` | `ntoskrnl.exe` | `ZwQueryDirectoryObject` |
| 105 | `0x140108A60` | `ntoskrnl.exe` | `KeWaitForMultipleObjects` | 239 | `0x1401093A0` | `ntoskrnl.exe` | `ZwOpenProcessTokenEx` |
| 106 | `0x140108A80` | `ntoskrnl.exe` | `KeSetBasePriorityThread` | 240 | `0x1401093B0` | `FLTMGR.SYS` | `FltAllocatePoolAlignedWithTag` |
| 107 | `0x140108AC0` | `ntoskrnl.exe` | `KeSetEvent` | 241 | `0x1401093C0` | `ntoskrnl.exe` | `RtlUTF8ToUnicodeN` |
| 108 | `0x140108B10` | `ntoskrnl.exe` | `KeInitializeTimer` | 242 | `0x1401093D0` | `ntoskrnl.exe` | `ExAcquirePushLockSharedEx` |
| 109 | `0x140108B30` | `ntoskrnl.exe` | `KeCancelTimer` | 243 | `0x1401093E0` | `ntoskrnl.exe` | `MmUnmapVideoDisplay` |
| 110 | `0x140108B50` | `ntoskrnl.exe` | `PsThreadType` | 244 | `0x1401093F0` | `ntoskrnl.exe` | `RtlVirtualUnwind` |
| 111 | `0x140108B70` | `ntoskrnl.exe` | `ZwQueryVirtualMemory` | 245 | `0x140109400` | `FLTMGR.SYS` | `FltReadFile` |
| 112 | `0x140108B80` | `ntoskrnl.exe` | `ZwQueryInformationThread` | 246 | `0x140109410` | `ntoskrnl.exe` | `ZwFreeVirtualMemory` |
| 113 | `0x140108B90` | `ntoskrnl.exe` | `SeLocateProcessImageName` | 247 | `0x140109420` | `ntoskrnl.exe` | `KeQueryActiveProcessorCount` |
| 114 | `0x140108BA0` | `ntoskrnl.exe` | `MmUserProbeAddress` | 248 | `0x140109430` | `ntoskrnl.exe` | `PsRemoveCreateThreadNotifyRoutine` |
| 115 | `0x140108BB0` | `ntoskrnl.exe` | `swprintf_s` | 249 | `0x140109440` | `ntoskrnl.exe` | `RtlCreateUnicodeString` |
| 116 | `0x140108BC0` | `ntoskrnl.exe` | `RtlCompareUnicodeStrings` | 250 | `0x140109450` | `ntoskrnl.exe` | `IoAcquireRemoveLockEx` |
| 117 | `0x140108BD0` | `ntoskrnl.exe` | `MmProtectMdlSystemAddress` | 251 | `0x140109460` | `ntoskrnl.exe` | `KeReleaseSpinLockFromDpcLevel` |
| 118 | `0x140108BE0` | `ntoskrnl.exe` | `PsInitialSystemProcess` | 252 | `0x140109470` | `ntoskrnl.exe` | `PsGetProcessPeb` |
| 119 | `0x140108BF0` | `ntoskrnl.exe` | `ZwAssignProcessToJobObject` | 253 | `0x140109480` | `ntoskrnl.exe` | `PsIsSystemThread` |
| 120 | `0x140108C00` | `ntoskrnl.exe` | `ZwMapViewOfSection` | 254 | `0x140109490` | `ntoskrnl.exe` | `RtlAnsiStringToUnicodeString` |
| 121 | `0x140108C10` | `ntoskrnl.exe` | `MmMapIoSpaceEx` | 255 | `0x1401094A0` | `ntoskrnl.exe` | `KeAcquireInStackQueuedSpinLock` |
| 122 | `0x140108C20` | `ntoskrnl.exe` | `PsRemoveLoadImageNotifyRoutine` | 256 | `0x1401094B0` | `ntoskrnl.exe` | `IoReplaceFileObjectName` |
| 123 | `0x140108C30` | `ntoskrnl.exe` | `ZwOpenSection` | 257 | `0x1401094C0` | `FLTMGR.SYS` | `FltGetRequestorProcess` |
| 124 | `0x140108C40` | `ntoskrnl.exe` | `MmMapLockedPagesSpecifyCache` | 258 | `0x1401094D0` | `ntoskrnl.exe` | `FsRtlMupGetProviderInfoFromFileObject` |
| 125 | `0x140108C50` | `ntoskrnl.exe` | `PsProcessType` | 259 | `0x1401094E0` | `ntoskrnl.exe` | `IoInitializeRemoveLockEx` |
| 126 | `0x140108C60` | `ntoskrnl.exe` | `MmUnmapLockedPages` | 260 | `0x1401094F0` | `ntoskrnl.exe` | `KeGetProcessorIndexFromNumber` |
| 127 | `0x140108C70` | `ntoskrnl.exe` | `IoFreeMdl` | 261 | `0x140109500` | `ntoskrnl.exe` | `PsGetThreadProcess` |
| 128 | `0x140108C80` | `ntoskrnl.exe` | `MmMapVideoDisplay` | 262 | `0x140109510` | `ntoskrnl.exe` | `PsGetThreadWin32Thread` |
| 129 | `0x140108C90` | `ntoskrnl.exe` | `ExAcquireSpinLockExclusive` | 263 | `0x140109520` | `ntoskrnl.exe` | `MmGetSystemRoutineAddress` |
| 130 | `0x140108CA0` | `ntoskrnl.exe` | `MmUnlockPages` | 264 | `0x140109530` | `ntoskrnl.exe` | `IoCreateFileSpecifyDeviceObjectHint` |
| 131 | `0x140108CB0` | `ntoskrnl.exe` | `IoAllocateMdl` | 265 | `0x140109540` | `ntoskrnl.exe` | `ZwQueryDirectoryFile` |
| 132 | `0x140108CC0` | `ntoskrnl.exe` | `MmProbeAndLockPages` | 266 | `0x140109550` | `ntoskrnl.exe` | `IoGetDevicePropertyData` |
| 133 | `0x140108CD0` | `ntoskrnl.exe` | `ZwLoadDriver` | 267 | `0x140109560` | `FLTMGR.SYS` | `FltParseFileNameInformation` |
| 134 | `0x140108CE0` | `ntoskrnl.exe` | `ExReleaseSpinLockShared` | | | | |

### 11.2 Recovered Decrypted Runtime Strings (79 Unique Strings: 68 Non-Formatter Literals + 11 Format Strings)

| String Literal | First Observed Call Sites |
|---|---|
| `%04hx:%04hx` | `0x14005F4FC` (`ExFreePoolWithTag`), `0x14005F4FC` (`KeAcquireGuardedMutex`) |
| `%p %p %p` | `0x1400819F4` (`_vsnwprintf`) |
| `%s%wZ` | `0x140011BE0` (`_vsnwprintf`), `0x140012058` (`_vsnwprintf`) |
| `%wZ` | `0x14009EB50` (`_vsnwprintf`) |
| `%wZ %llx %llx` | `0x14006DD04` (`PsGetCurrentProcess`), `0x14006DD04` (`PsGetProcessId`) |
| `%wZ %llx %llx %x` | `0x140069C3C` (`KeAcquireGuardedMutex`), `0x140069C3C` (`KeReleaseGuardedMutex`) |
| `%wZ %x %llx` | `0x1400697F4` (`_vsnwprintf`), `0x1400699EC` (`_vsnwprintf`) |
| `%wZ -allow_third_party_software` | `0x140066D38` (`ExAllocatePool`), `0x140066D38` (`_vsnwprintf`) |
| `%wZ+%x ` | `0x1400A00BC` (`_vsnwprintf`) |
| `%wZ.bak` | `0x1400A029C` (`_snwprintf`) |
| `%x - %x - %x %x %x %x %x %x %x %x` | `0x140026E10` (`_snwprintf`) |
| `-nosrgb` | `0x140066FFC` (`wcsstr`) |
| `-testscript` | `0x140066FFC` (`wcsstr`) |
| `-trusted` | `0x140066FFC` (`wcsstr`) |
| `-vulkan` | `0x140066FFC` (`wcsstr`) |
| `.data` | `0x140081600` (`_strnicmp`), `0x140081FAC` (`_strnicmp`) |
| `.rdata` | `0x14001A390` (`_strnicmp`) |
| `.text` | `0x140001C4C` (`_strnicmp`), `0x1400290EC` (`_strnicmp`) |
| `451337.1337` | `0x14007393C` (`CmRegisterCallbackEx`) |
| `\Callback\542875F90F9B47F497B64BA219CACF69` | `0x140086C28` (`ExCreateCallback`), `0x140086C28` (`ObfDereferenceObject`) |
| `\Device` | `0x14000D818` (`ZwOpenDirectoryObject`), `0x140010198` (`ZwOpenDirectoryObject`) |
| `\Device\AswVmm` | `0x1400014D0` (`IoGetDeviceObjectPointer`), `0x140001C4C` (`IoGetDeviceObjectPointer`) |
| `\Device\PhysicalMemory` | `0x140017D0C` (`ZwOpenSection`), `0x140064504` (`ZwOpenSection`) |
| `\Device\WFP` | `0x14007E9E0` (`IoGetDeviceObjectPointer`) |
| `\Driver` | `0x14000DC00` (`ZwOpenDirectoryObject`) |
| `\Driver\HDAudBus` | `0x1400550E8` (`ObReferenceObjectByName`), `0x14005EE9C` (`ObReferenceObjectByName`) |
| `\Driver\iaStorAC` | `0x1400904DC` (`ObReferenceObjectByName`) |
| `\Driver\ksecdd` | `0x14008E544` (`ObReferenceObjectByName`), `0x14008E6F0` (`ObReferenceObjectByName`) |
| `\Driver\ksthunk` | `0x1400550E8` (`ObReferenceObjectByName`), `0x14005EE9C` (`ObReferenceObjectByName`) |
| `\Driver\pci` | `0x1400550E8` (`ObReferenceObjectByName`), `0x140056BDC` (`ObReferenceObjectByName`) |
| `\Driver\rcbottom` | `0x14005F3BC` (`ObReferenceObjectByName`), `0x140090CF0` (`ObReferenceObjectByName`) |
| `\Driver\rcraid` | `0x1400904DC` (`ObReferenceObjectByName`) |
| `\Driver\spaceport` | `0x1400908F8` (`ObReferenceObjectByName`) |
| `\Driver\volmgr` | `0x1400900AC` (`ObReferenceObjectByName`) |
| `\Driver\Wdf01000` | `0x1400548D8` (`ObReferenceObjectByName`) |
| `\FACEIT` | `0x14000813C` (`FltCreateCommunicationPort`), `0x14000813C` (`FltFreeSecurityDescriptor`) |
| `\Filesystem\RAW` | `0x1400900AC` (`ObReferenceObjectByName`) |
| `\GLOBAL??` | `0x140010070` (`ZwOpenDirectoryObject`), `0x14005F0F8` (`ZwOpenDirectoryObject`) |
| `\GLOBAL??\RCConfig0` | `0x14004D7F0` (`IoCreateFileEx`) |
| `\ObjectTypes` | `0x1400808B0` (`ZwOpenDirectoryObject`) |
| `\Registry\Machine\System\CurrentControlSet\Control\GraphicsDrive` | `0x14002A830` (`RtlQueryRegistryValues`), `0x14002A830` (`RtlWriteRegistryValue`) |
| `\SystemRoot\system32\ntdll.dll` | `0x14008B35C` (`ZwOpenFile`) |
| `\SystemRoot\system32\ntoskrnl.exe` | `0x14007969C` (`RtlEqualUnicodeString`), `0x1400881A0` (`RtlEqualUnicodeString`) |
| `AES` | `0x140003A84` (`BCryptOpenAlgorithmProvider`) |
| `Altitude` | `0x14000813C` (`RtlWriteRegistryValue`) |
| `CFGRO` | `0x140089E8C` (`_strnicmp`), `0x14008B21C` (`_strnicmp`) |
| `ChainingMode` | `0x140003A84` (`BCryptSetProperty`) |
| `ChainingModeGCM` | `0x140003A84` (`BCryptSetProperty`) |
| `cs2.exe` | `0x140066D38` (`towlower`), `0x140066D38` (`towupper`) |
| `CSMIARY` | `0x14004CF54` (`strncpy_s`) |
| `csrss.exe` | `0x140041168` (`towlower`), `0x140041168` (`towupper`) |
| `DefaultInstance` | `0x14000813C` (`RtlWriteRegistryValue`) |
| `DmaRemappingCompatible` | `0x1400297F0` (`RtlEqualUnicodeString`) |
| `dump_` | `0x140079B18` (`RtlPrefixUnicodeString`) |
| `dwm.exe` | `0x140072AB4` (`towlower`), `0x140072AB4` (`towupper`) |
| `ExAllocatePool` | `0x1400063E8` (`MmGetSystemRoutineAddress`), `0x14001ECAC` (`MmGetSystemRoutineAddress`) |
| `FACEIT` | `0x14000813C` (`RtlWriteRegistryValue`) |
| `FACEIT\Instances` | `0x14000813C` (`RtlWriteRegistryValue`) |
| `FACEIT\Instances\FACEIT` | `0x14000813C` (`RtlWriteRegistryValue`) |
| `FACEITService` | `0x140003414` (`RtlQueryRegistryValues`), `0x140003628` (`RtlQueryRegistryValues`) |
| `Flags` | `0x14000813C` (`RtlWriteRegistryValue`) |
| `Group` | `0x14000813C` (`RtlWriteRegistryValue`) |
| `HashDigestLength` | `0x1400119A4` (`BCryptGetProperty`), `0x140011BE0` (`BCryptGetProperty`) |
| `InitSafeBootMode` | `0x1400063E8` (`MmGetSystemRoutineAddress`) |
| `IOMMUFlags` | `0x14002A830` (`RtlWriteRegistryValue`) |
| `ndis.sys` | `0x140087F34` (`ExReleaseResourceLite`), `0x140087F34` (`KeLeaveCriticalRegion`) |
| `netio.sys` | `0x140049EB8` (`RtlEqualUnicodeString`), `0x14004B720` (`RtlEqualUnicodeString`) |
| `ntdll.dll` | `0x140016418` (`PsGetCurrentProcess`) |
| `PAGE` | `0x14004E020` (`_strnicmp`), `0x140074BF8` (`_strnicmp`) |
| `RemappingFlags` | `0x1400297F0` (`PsGetCurrentThreadId`), `0x1400297F0` (`RtlEqualUnicodeString`) |
| `RemappingSupported` | `0x1400297F0` (`RtlEqualUnicodeString`) |
| `RSA` | `0x140003D68` (`BCryptOpenAlgorithmProvider`) |
| `RSAPUBLICBLOB` | `0x140003D68` (`BCryptImportKeyPair`) |
| `SCSIDISK` | `0x14004C81C` (`strncpy`), `0x14004CB1C` (`strncpy`) |
| `SHA1` | `0x1400119A4` (`BCryptOpenAlgorithmProvider`), `0x140011BE0` (`BCryptOpenAlgorithmProvider`) |
| `SHA256` | `0x1400119A4` (`BCryptOpenAlgorithmProvider`), `0x140011BE0` (`BCryptOpenAlgorithmProvider`) |
| `SHA384` | `0x1400119A4` (`BCryptOpenAlgorithmProvider`), `0x140011BE0` (`BCryptOpenAlgorithmProvider`) |
| `SHA512` | `0x1400119A4` (`BCryptOpenAlgorithmProvider`), `0x140011BE0` (`BCryptOpenAlgorithmProvider`) |
| `Start` | `0x14000813C` (`RtlWriteRegistryValue`) |

### 11.3 177-API kernel import table (`.dvimp` @ `0x144028000..0x144029000`)

`BCryptCloseAlgorithmProvider`, `BCryptCreateHash`, `BCryptDestroyKey`, `BCryptEncrypt`, `BCryptFinishHash`, `BCryptGenerateSymmetricKey`, `BCryptGetProperty`, `BCryptHashData`, `BCryptImportKeyPair`, `BCryptOpenAlgorithmProvider`, `BCryptSetProperty`, `CiFreePolicyInfo`, `CiValidateFileObject`, `CmRegisterCallbackEx`, `CmUnRegisterCallback`, `ExAcquirePushLockSharedEx`, `ExAcquireResourceSharedLite`, `ExAcquireSpinLockExclusive`, `ExAllocatePool`, `ExCreateCallback`, `ExFreePoolWithTag`, `ExQueueWorkItem`, `ExRaiseHardError`, `ExReleasePushLockSharedEx`, `ExReleaseResourceLite`, `ExfUnblockPushLock`, `FltAcquirePushLockExclusive`, `FltAcquirePushLockShared`, `FltBuildDefaultSecurityDescriptor`, `FltCloseClientPort`, `FltCreateCommunicationPort`, `FltEnumerateFilters`, `FltFreeSecurityDescriptor`, `FltGetFileNameInformation`, `FltGetFileNameInformationUnsafe`, `FltRegisterFilter`, `FltReleaseFileNameInformation`, `FltReleasePushLock`, `FltStartFiltering`, `FsRtlQueryInformationFile`, `HalPrivateDispatchTable_Fn`, `HalSendNMI`, `IoAllocateIrp`, `IoAllocateWorkItem`, `IoBuildDeviceIoControlRequest`, `IoCreateFileEx`, `IoFreeMdl`, `IoFreeWorkItem`, `IoGetDeviceAttachmentBaseRef`, `IoGetDeviceInterfaces`, `IoGetDeviceObjectPointer`, `IoGetDeviceProperty`, `IoGetDevicePropertyData`, `IoGetIommuInterface`, `IoGetRequestorProcess`, `IoGetTopLevelIrp`, `IoQueryFileDosDeviceName`, `IofCallDriver`, `IofCompleteRequest`, `KeAcquireGuardedMutex`, `KeAcquireInStackQueuedSpinLockAtDpcLevel`, `KeAcquireQueuedSpinLock`, `KeAcquireSpinLockAtDpcLevel`, `KeAcquireSpinLockRaiseToDpc`, `KeAddProcessorAffinityEx`, `KeAreAllApcsDisabled`, `KeDelayExecutionThread`, `KeEnterCriticalRegion`, `KeGetCurrentIrql`, `KeInitializeAffinityEx`, `KeInitializeApc`, `KeInitializeEvent`, `KeInitializeSpinLock`, `KeInitializeTimer`, `KeInsertQueueApc`, `KeLeaveCriticalRegion`, `KeLowerIrql`, `KeQueryActiveProcessorCount`, `KeQueryActiveProcessorCountEx`, `KeQueryPerformanceCounter`, `KeQueryPrcbAddress`, `KeQueryTimeIncrement`, `KeRegisterNmiCallback`, `KeReleaseGuardedMutex`, `KeReleaseQueuedSpinLock`, `KeReleaseSpinLock`, `KeReleaseSpinLockFromDpcLevel`, `KeRevertToUserAffinityThreadEx`, `KeSetBasePriorityThread`, `KeSetEvent`, `KeSetSystemAffinityThreadEx`, `KeSetTimer`, `KeStackAttachProcess`, `KeUnstackDetachProcess`, `KeWaitForMultipleObjects`, `KeWaitForSingleObject`, `KfRaiseIrql`, `MmAllocateMdlForIoSpace`, `MmCopyMemory`, `MmGetPhysicalAddress`, `MmGetSystemRoutineAddress`, `MmIsAddressValid`, `MmMapIoSpaceEx`, `MmMapLockedPagesSpecifyCache`, `MmMapVideoDisplay`, `MmMapViewInSystemSpace`, `MmUnmapLockedPages`, `MmUnmapViewInSystemSpace`, `ObGetObjectType`, `ObOpenObjectByPointer`, `ObQueryNameString`, `ObReferenceObjectByHandle`, `ObReferenceObjectByName`, `ObReferenceObjectByPointer`, `ObRegisterCallbacks`, `ObUnRegisterCallbacks`, `ObfDereferenceObject`, `PsAcquireProcessExitSynchronization`, `PsCreateSystemThread`, `PsGetCurrentProcess`, `PsGetCurrentThreadId`, `PsGetCurrentThreadProcessId`, `PsGetProcessExitStatus`, `PsGetProcessId`, `PsGetProcessPeb`, `PsGetProcessWow64Process`, `PsGetThreadId`, `PsGetThreadProcess`, `PsGetThreadProcessId`, `PsIsThreadTerminating`, `PsLookupProcessByProcessId`, `PsLookupThreadByThreadId`, `PsReferenceProcessFilePointer`, `PsReferenceSiloContext`, `PsSetCreateProcessNotifyRoutineEx`, `RtlAnsiStringToUnicodeString`, `RtlCompareMemory`, `RtlCompareUnicodeString`, `RtlDowncaseUnicodeString`, `RtlEqualUnicodeString`, `RtlImageDirectoryEntryToData`, `RtlPrefixUnicodeString`, `RtlQueryRegistryValues`, `RtlRandomEx`, `RtlTimeToTimeFields`, `RtlWalkFrameChain`, `RtlWriteRegistryValue`, `SeLocateProcessImageName`, `ZwAllocateVirtualMemory`, `ZwClose`, `ZwCreateSection`, `ZwFlushBuffersFile`, `ZwMapViewOfSection`, `ZwOpenDirectoryObject`, `ZwOpenFile`, `ZwOpenProcess`, `ZwOpenSection`, `ZwQueryInformationProcess`, `ZwQueryInformationThread`, `ZwQuerySystemInformation`, `ZwQueryVirtualMemory`, `ZwReadFile`, `ZwSetInformationProcess`, `ZwTerminateProcess`, `ZwWriteFile`, `_snwprintf`, `_strnicmp`, `_vsnprintf`, `_vsnwprintf`, `_vsnwprintf_s`, `strncmp`, `strncpy`, `strncpy_s`, `towlower`, `towupper`, `wcsncpy`, `wcsstr`

### 11.4 All 419 API-Bearing Devirtualized Functions

| # | Orig `.text` VA | `.devirt` VA | x64 Size | Stop | SSA | Recovered Kernel APIs |
|---:|---|---|---:|---|---|---|
| 1 | `0x1400014D0` | `0x144000080` | `48 B` | `RET` | PASS | `IoGetDeviceObjectPointer` |
| 2 | `0x140001C4C` | `0x1440000b0` | `128 B` | `RET` | PASS | `IoGetDeviceObjectPointer`, `ObfDereferenceObject`, `_strnicmp` |
| 3 | `0x1400026DC` | `0x144000140` | `208 B` | `RET` | PASS | `CiFreePolicyInfo`, `CiValidateFileObject` |
| 4 | `0x140002E44` | `0x144000240` | `144 B` | `UNMAPPED_0x8` | PASS | `ExAllocatePool` |
| 5 | `0x140003414` | `0x1440002d0` | `192 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `RtlQueryRegistryValues`, `RtlTimeToTimeFields` |
| 6 | `0x14000358C` | `0x144000390` | `48 B` | `RET` | PASS | `ZwClose` |
| 7 | `0x140003628` | `0x1440003c0` | `80 B` | `RET` | PASS | `RtlQueryRegistryValues`, `RtlTimeToTimeFields` |
| 8 | `0x140003A84` | `0x144000410` | `192 B` | `RET` | PASS | `BCryptGenerateSymmetricKey`, `BCryptOpenAlgorithmProvider`, `BCryptSetProperty`, `KeQueryPerformanceCounter`, `RtlRandomEx` |
| 9 | `0x140003D68` | `0x1440004d0` | `336 B` | `RET` | DIFF | `BCryptCloseAlgorithmProvider`, `BCryptDestroyKey`, `BCryptEncrypt`, `BCryptImportKeyPair`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `ExFreePoolWithTag`, `ZwFlushBuffersFile` *(+1 more)* |
| 10 | `0x1400041A0` | `0x144000620` | `736 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `RtlTimeToTimeFields`, `_vsnwprintf` |
| 11 | `0x1400042B8` | `0x144000900` | `736 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `RtlTimeToTimeFields`, `_vsnwprintf` |
| 12 | `0x1400043F4` | `0x144000be0` | `736 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `RtlTimeToTimeFields`, `_vsnwprintf` |
| 13 | `0x140004550` | `0x144000ec0` | `736 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `RtlTimeToTimeFields`, `_vsnwprintf` |
| 14 | `0x1400046C8` | `0x1440011a0` | `384 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `RtlTimeToTimeFields`, `_vsnwprintf` |
| 15 | `0x14000480C` | `0x144001320` | `384 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `RtlTimeToTimeFields`, `_vsnwprintf` |
| 16 | `0x14000494C` | `0x1440014a0` | `896 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `RtlTimeToTimeFields`, `_vsnwprintf`, `_vsnwprintf_s` |
| 17 | `0x140004AC8` | `0x144001820` | `224 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `IoFreeWorkItem`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql` |
| 18 | `0x140004B34` | `0x144001900` | `512 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `RtlTimeToTimeFields`, `_vsnwprintf` |
| 19 | `0x140004D68` | `0x144001b00` | `160 B` | `RET` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql` |
| 20 | `0x140005040` | `0x144001ba0` | `64 B` | `RET` | PASS | `BCryptEncrypt` |
| 21 | `0x140005140` | `0x144001be0` | `48 B` | `RET` | PASS | `RtlImageDirectoryEntryToData` |
| 22 | `0x140005228` | `0x144001c10` | `352 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `_snwprintf`, `wcsncpy` |
| 23 | `0x1400053A4` | `0x144001d70` | `144 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeInitializeApc`, `KeInsertQueueApc` |
| 24 | `0x1400054DC` | `0x144001e00` | `32 B` | `RET` | PASS | `ExFreePoolWithTag` |
| 25 | `0x140005864` | `0x144001e20` | `80 B` | `UNMAPPED_0x0` | PASS | `ZwAllocateVirtualMemory` |
| 26 | `0x140005BB8` | `0x144001e80` | `32 B` | `RET` | PASS | `PsGetCurrentProcess`, `PsGetProcessWow64Process` |
| 27 | `0x1400060B4` | `0x144001ea0` | `80 B` | `RET` | PASS | `ExAcquirePushLockSharedEx`, `ExReleasePushLockSharedEx`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` |
| 28 | `0x1400062E8` | `0x144001ef0` | `1696 B` | `MAX_INSNS` | PASS | `KeQueryPerformanceCounter`, `RtlRandomEx` |
| 29 | `0x1400063E8` | `0x144002590` | `160 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `MmGetSystemRoutineAddress`, `ZwQuerySystemInformation` |
| 30 | `0x140007A70` | `0x144002630` | `576 B` | `UNMAPPED_0x3d58` | PASS | `BCryptEncrypt`, `CmUnRegisterCallback`, `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql` *(+3 more)* |
| 31 | `0x14000813C` | `0x144002870` | `224 B` | `RET` | PASS | `FltBuildDefaultSecurityDescriptor`, `FltCreateCommunicationPort`, `FltFreeSecurityDescriptor`, `FltRegisterFilter`, `FltStartFiltering`, `RtlWriteRegistryValue` |
| 32 | `0x140008AFC` | `0x144002980` | `48 B` | `RET` | PASS | `FltCloseClientPort` |
| 33 | `0x140008B44` | `0x1440029b0` | `32 B` | `EXC:Unhandled CPU ` | PASS | `KeAcquireGuardedMutex` |
| 34 | `0x140008C50` | `0x1440029d0` | `208 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `IoGetRequestorProcess`, `IofCompleteRequest`, `KeDelayExecutionThread` |
| 35 | `0x140008E0C` | `0x144002aa0` | `224 B` | `EXC:Unhandled CPU ` | PASS | `KeAcquireGuardedMutex` |
| 36 | `0x140008F18` | `0x144002b80` | `48 B` | `RET` | PASS | `IofCompleteRequest` |
| 37 | `0x140008FD8` | `0x144002bb0` | `32 B` | `MAX_INSNS` | PASS | `KeAcquireSpinLockRaiseToDpc` |
| 38 | `0x1400090AC` | `0x144002bd0` | `32 B` | `MAX_INSNS` | PASS | `KeAcquireSpinLockRaiseToDpc` |
| 39 | `0x140009238` | `0x144002bf0` | `352 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoCreateFileEx`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `MmMapViewInSystemSpace`, `MmUnmapViewInSystemSpace`, `ObReferenceObjectByHandle` *(+3 more)* |
| 40 | `0x14000B628` | `0x144002da0` | `64 B` | `RET` | PASS | `IofCompleteRequest` |
| 41 | `0x14000C2E0` | `0x144002df0` | `48 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 42 | `0x14000C5FC` | `0x144002e20` | `608 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 43 | `0x14000C9D8` | `0x1440030a0` | `112 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `MmCopyMemory`, `MmIsAddressValid` |
| 44 | `0x14000CB18` | `0x144003110` | `240 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `FltAcquirePushLockExclusive`, `KeQueryTimeIncrement` |
| 45 | `0x14000D244` | `0x144003210` | `64 B` | `UNMAPPED_0x10` | PASS | `FltAcquirePushLockShared`, `KeEnterCriticalRegion` |
| 46 | `0x14000D818` | `0x144003260` | `880 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockShared`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+5 more)* |
| 47 | `0x14000DC00` | `0x1440035d0` | `1216 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltAcquirePushLockShared`, `FltReleasePushLock`, `KeEnterCriticalRegion` *(+6 more)* |
| 48 | `0x14000E4AC` | `0x144003a90` | `1232 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltAcquirePushLockShared`, `FltReleasePushLock`, `KeEnterCriticalRegion` *(+6 more)* |
| 49 | `0x14000E648` | `0x144003f60` | `80 B` | `UNMAPPED_0x0` | PASS | `ExAllocatePool`, `KeEnterCriticalRegion` |
| 50 | `0x14000F908` | `0x144003fb0` | `32 B` | `RET` | PASS | `ObGetObjectType` |
| 51 | `0x14000FAFC` | `0x144003fd0` | `64 B` | `RET` | PASS | `ExfUnblockPushLock`, `ObGetObjectType` |
| 52 | `0x14000FB68` | `0x144004010` | `112 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `ZwQuerySystemInformation` |
| 53 | `0x140010070` | `0x144004080` | `144 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ZwClose`, `ZwOpenDirectoryObject` |
| 54 | `0x140010198` | `0x144004110` | `128 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ZwClose`, `ZwOpenDirectoryObject` |
| 55 | `0x1400108F8` | `0x144004190` | `1200 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 56 | `0x140010A54` | `0x144004640` | `64 B` | `RET` | PASS | `ExfUnblockPushLock`, `ObGetObjectType` |
| 57 | `0x140010D68` | `0x1440046b0` | `320 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `FltAcquirePushLockExclusive`, `KeQueryTimeIncrement`, `_vsnwprintf` |
| 58 | `0x1400117E0` | `0x144004810` | `48 B` | `RET` | PASS | `MmGetPhysicalAddress`, `MmMapVideoDisplay` |
| 59 | `0x1400118E8` | `0x144004840` | `112 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `ZwQuerySystemInformation` |
| 60 | `0x1400119A4` | `0x1440048b0` | `528 B` | `MAX_INSNS` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `IoCreateFileEx`, `MmMapViewInSystemSpace` *(+3 more)* |
| 61 | `0x140011BE0` | `0x144004ac0` | `800 B` | `MAX_INSNS` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `ExFreePoolWithTag`, `IoCreateFileEx` *(+6 more)* |
| 62 | `0x140012058` | `0x144004de0` | `816 B` | `MAX_INSNS` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `ExFreePoolWithTag`, `IoCreateFileEx` *(+6 more)* |
| 63 | `0x140012340` | `0x144005110` | `144 B` | `RET` | PASS | `BCryptGetProperty`, `BCryptOpenAlgorithmProvider` |
| 64 | `0x140012850` | `0x1440051b0` | `144 B` | `RET` | PASS | `ObReferenceObjectByHandle`, `PsCreateSystemThread`, `ZwClose` |
| 65 | `0x140012928` | `0x144005240` | `176 B` | `RET` | PASS | `ExFreePoolWithTag`, `KeSetEvent`, `KeWaitForSingleObject`, `ObfDereferenceObject` |
| 66 | `0x140012B20` | `0x144005370` | `64 B` | `RET` | PASS | `KeDelayExecutionThread` |
| 67 | `0x140012BE0` | `0x1440053b0` | `192 B` | `MAX_INSNS` | PASS | `KeSetBasePriorityThread`, `KeSetTimer`, `KeWaitForMultipleObjects` |
| 68 | `0x140012DB8` | `0x144005470` | `112 B` | `RET` | PASS | `KeLowerIrql`, `KfRaiseIrql` |
| 69 | `0x140014B44` | `0x1440055d0` | `784 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `_vsnwprintf` |
| 70 | `0x140015560` | `0x144005900` | `2208 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 71 | `0x1400157F0` | `0x1440061a0` | `176 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `KeInitializeSpinLock` |
| 72 | `0x1400161DC` | `0x144006270` | `80 B` | `UNMAPPED_0x4` | PASS | `PsGetCurrentProcess`, `PsGetProcessPeb`, `PsGetProcessWow64Process` |
| 73 | `0x140016418` | `0x1440062c0` | `80 B` | `UNMAPPED_0x4` | PASS | `PsGetCurrentProcess`, `PsGetProcessPeb`, `PsGetProcessWow64Process` |
| 74 | `0x140016894` | `0x144006310` | `128 B` | `UNMAPPED_0x4` | PASS | `PsGetCurrentProcess`, `PsGetProcessPeb`, `PsGetProcessWow64Process`, `ZwQueryInformationProcess` |
| 75 | `0x140016A18` | `0x144006390` | `128 B` | `UNMAPPED_0x4` | PASS | `PsGetCurrentProcess`, `PsGetProcessPeb`, `PsGetProcessWow64Process`, `ZwQueryInformationProcess` |
| 76 | `0x1400173D8` | `0x144006420` | `112 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockShared`, `ObReferenceObjectByHandle`, `ZwOpenDirectoryObject` |
| 77 | `0x14001767C` | `0x1440064a0` | `112 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockShared`, `ObReferenceObjectByHandle`, `ZwOpenDirectoryObject` |
| 78 | `0x140017D0C` | `0x144006510` | `160 B` | `RET` | PASS | `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ZwClose`, `ZwOpenSection` |
| 79 | `0x140017F30` | `0x1440065b0` | `208 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAcquireSpinLockExclusive`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` |
| 80 | `0x1400181E0` | `0x144006680` | `64 B` | `UNMAPPED_0x0` | PASS | `PsLookupProcessByProcessId`, `SeLocateProcessImageName` |
| 81 | `0x140019B74` | `0x1440066c0` | `144 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `RtlDowncaseUnicodeString` |
| 82 | `0x140019BD8` | `0x144006750` | `160 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `RtlDowncaseUnicodeString` |
| 83 | `0x14001A390` | `0x1440067f0` | `16 B` | `RET` | PASS | `_strnicmp` |
| 84 | `0x14001B2E0` | `0x144006810` | `64 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` |
| 85 | `0x14001ECAC` | `0x144006880` | `112 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `MmGetSystemRoutineAddress`, `ZwQuerySystemInformation` |
| 86 | `0x140023DF4` | `0x144006900` | `112 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `MmGetSystemRoutineAddress`, `ZwQuerySystemInformation` |
| 87 | `0x140026E10` | `0x1440069b0` | `1312 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `_snwprintf` |
| 88 | `0x140027288` | `0x144006ed0` | `1184 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `KeAcquireQueuedSpinLock`, `PsReferenceSiloContext` |
| 89 | `0x140027674` | `0x144007430` | `64 B` | `RET` | PASS | `ExAcquirePushLockSharedEx`, `KeEnterCriticalRegion` |
| 90 | `0x1400276D4` | `0x144007470` | `48 B` | `RET` | PASS | `ExReleasePushLockSharedEx`, `KeLeaveCriticalRegion` |
| 91 | `0x1400278B4` | `0x1440074b0` | `128 B` | `RET` | PASS | `ExAllocatePool` |
| 92 | `0x14002797C` | `0x144007530` | `576 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 93 | `0x140027A78` | `0x144007770` | `768 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `ObQueryNameString` |
| 94 | `0x140027BB0` | `0x144007a70` | `64 B` | `RET` | PASS | `IoGetDeviceProperty` |
| 95 | `0x140027CF0` | `0x144007ab0` | `1824 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 96 | `0x140028548` | `0x1440081d0` | `64 B` | `EXC:Invalid instru` | DIFF | `KeStackAttachProcess`, `PsAcquireProcessExitSynchronization` |
| 97 | `0x140028BF8` | `0x144008240` | `64 B` | `RET` | PASS | `KeAcquireSpinLockRaiseToDpc`, `KeGetCurrentIrql`, `KeReleaseSpinLock` |
| 98 | `0x140028CD0` | `0x144008280` | `896 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `KeAcquireQueuedSpinLock`, `KeAcquireSpinLockRaiseToDpc`, `KeGetCurrentIrql`, `KeReleaseQueuedSpinLock`, `KeReleaseSpinLock`, `PsReferenceSiloContext` |
| 99 | `0x140028E24` | `0x144008600` | `64 B` | `RET` | PASS | `ExAcquirePushLockSharedEx`, `ExReleasePushLockSharedEx`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` |
| 100 | `0x140028F1C` | `0x144008640` | `96 B` | `RET` | PASS | `KeAcquireSpinLockRaiseToDpc`, `KeGetCurrentIrql`, `KeReleaseSpinLock` |
| 101 | `0x1400290EC` | `0x1440086a0` | `96 B` | `MAX_INSNS` | PASS | `_strnicmp` |
| 102 | `0x140029348` | `0x144008700` | `176 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `HalPrivateDispatchTable_Fn` |
| 103 | `0x14002952C` | `0x1440087b0` | `192 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `HalPrivateDispatchTable_Fn` |
| 104 | `0x1400297F0` | `0x144008870` | `176 B` | `RET` | PASS | `ObQueryNameString`, `PsGetCurrentThreadId`, `RtlEqualUnicodeString` |
| 105 | `0x14002A830` | `0x144008940` | `128 B` | `RET` | PASS | `RtlQueryRegistryValues`, `RtlWriteRegistryValue` |
| 106 | `0x14002AB78` | `0x1440089c0` | `32 B` | `RET` | PASS | `PsGetCurrentThreadProcessId` |
| 107 | `0x14002B004` | `0x1440089e0` | `32 B` | `RET` | PASS | `PsGetCurrentThreadProcessId` |
| 108 | `0x14002B654` | `0x144008a20` | `80 B` | `RET` | DIFF | `IoGetIommuInterface` |
| 109 | `0x14002B710` | `0x144008a70` | `896 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `KeAcquireQueuedSpinLock`, `KeAcquireSpinLockRaiseToDpc`, `KeGetCurrentIrql`, `KeReleaseQueuedSpinLock`, `KeReleaseSpinLock`, `PsReferenceSiloContext` |
| 110 | `0x14003F9B0` | `0x144008e00` | `144 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 111 | `0x14003FA78` | `0x144008e90` | `192 B` | `UNMAPPED_0x494` | PASS | `FltAcquirePushLockExclusive`, `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 112 | `0x14003FE04` | `0x144008f50` | `192 B` | `RET` | PASS | `FltAcquirePushLockExclusive`, `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 113 | `0x140040104` | `0x144009030` | `64 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag` |
| 114 | `0x1400403D4` | `0x144009070` | `96 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `strncmp` |
| 115 | `0x140040488` | `0x1440090d0` | `432 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 116 | `0x1400408F4` | `0x144009280` | `48 B` | `UNMAPPED_0x494` | DIFF | `FltAcquirePushLockExclusive` |
| 117 | `0x140040C08` | `0x1440092b0` | `80 B` | `EXC:Unhandled CPU ` | PASS | `ExAllocatePool`, `FltAcquirePushLockExclusive`, `strncpy` |
| 118 | `0x140041018` | `0x144009460` | `96 B` | `UNMAPPED_0x0` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 119 | `0x140041168` | `0x1440094d0` | `1472 B` | `MAX_INSNS` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag` *(+19 more)* |
| 120 | `0x140041884` | `0x144009a90` | `112 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltGetFileNameInformationUnsafe`, `FltReleaseFileNameInformation`, `IoGetTopLevelIrp`, `IoQueryFileDosDeviceName` |
| 121 | `0x140041A80` | `0x144009b00` | `176 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 122 | `0x140041E50` | `0x144009bb0` | `80 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 123 | `0x140041EF4` | `0x144009c00` | `80 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 124 | `0x140042038` | `0x144009c50` | `160 B` | `RET` | PASS | `ExAllocatePool`, `FltAcquirePushLockExclusive`, `FltAcquirePushLockShared`, `FltReleasePushLock`, `strncpy` |
| 125 | `0x140042138` | `0x144009cf0` | `176 B` | `MAX_INSNS` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 126 | `0x140043B88` | `0x144009de0` | `48 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 127 | `0x140043FB0` | `0x144009e10` | `48 B` | `UNMAPPED_0x494` | PASS | `FltAcquirePushLockShared` |
| 128 | `0x140045954` | `0x144009e40` | `256 B` | `UNMAPPED_0x0` | PASS | `ExAllocatePool`, `KeStackAttachProcess`, `PsAcquireProcessExitSynchronization`, `PsLookupProcessByProcessId`, `SeLocateProcessImageName` |
| 129 | `0x140047E04` | `0x144009f40` | `832 B` | `UNMAPPED_0x0` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockShared` *(+8 more)* |
| 130 | `0x140049498` | `0x14400a280` | `32 B` | `RET` | PASS | `wcsncpy` |
| 131 | `0x1400494F8` | `0x14400a2a0` | `32 B` | `RET` | PASS | `wcsncpy` |
| 132 | `0x140049D4C` | `0x14400a3c0` | `128 B` | `MAX_INSNS` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive` |
| 133 | `0x140049EB8` | `0x14400a440` | `144 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `RtlEqualUnicodeString` |
| 134 | `0x14004A178` | `0x14400a4d0` | `1152 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 135 | `0x14004AE64` | `0x14400a950` | `1136 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 136 | `0x14004B390` | `0x14400adc0` | `704 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockExclusive` |
| 137 | `0x14004B720` | `0x14400b0a0` | `1088 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `ObReferenceObjectByPointer` *(+3 more)* |
| 138 | `0x14004C29C` | `0x14400b4f0` | `128 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent` |
| 139 | `0x14004C49C` | `0x14400b570` | `96 B` | `RET` | PASS | `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent` |
| 140 | `0x14004C81C` | `0x14400b5d0` | `144 B` | `MAX_INSNS` | PASS | `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent`, `strncpy` |
| 141 | `0x14004CB1C` | `0x14400b660` | `336 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent`, `strncpy` |
| 142 | `0x14004CE2C` | `0x14400b7c0` | `112 B` | `RET` | PASS | `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent` |
| 143 | `0x14004CF54` | `0x14400b830` | `192 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent`, `strncpy_s` |
| 144 | `0x14004D390` | `0x14400b8f0` | `192 B` | `RET` | PASS | `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent` |
| 145 | `0x14004D694` | `0x14400b9b0` | `336 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `_snwprintf` |
| 146 | `0x14004D7F0` | `0x14400bb00` | `304 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoCreateFileEx`, `ZwClose`, `ZwReadFile`, `ZwWriteFile` |
| 147 | `0x14004E020` | `0x14400bc40` | `112 B` | `MAX_INSNS` | PASS | `MmMapVideoDisplay`, `_strnicmp` |
| 148 | `0x14004EC6C` | `0x14400bd00` | `768 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `_vsnwprintf`, `wcsncpy` |
| 149 | `0x14004F2BC` | `0x14400c010` | `112 B` | `RET` | PASS | `IoFreeMdl`, `MmAllocateMdlForIoSpace`, `MmMapLockedPagesSpecifyCache`, `MmUnmapLockedPages` |
| 150 | `0x14004FAA8` | `0x14400c0c0` | `176 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `_vsnwprintf` |
| 151 | `0x140050748` | `0x14400c170` | `96 B` | `RET` | PASS | `_vsnprintf` |
| 152 | `0x140050958` | `0x14400c1d0` | `720 B` | `UNMAPPED_0x8` | DIFF | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `_vsnwprintf`, `wcsncpy` |
| 153 | `0x140050E38` | `0x14400c4b0` | `1328 B` | `MAX_INSNS` | PASS | `BCryptEncrypt`, `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeAreAllApcsDisabled` *(+8 more)* |
| 154 | `0x14005127C` | `0x14400c9e0` | `1152 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 155 | `0x1400524A4` | `0x14400ce60` | `64 B` | `RET` | PASS | `MmCopyMemory` |
| 156 | `0x140052800` | `0x14400cea0` | `112 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockExclusive`, `KeQueryTimeIncrement` |
| 157 | `0x14005297C` | `0x14400cf10` | `384 B` | `UNMAPPED_0x0` | PASS | `ExAllocatePool`, `FltAcquirePushLockExclusive`, `KeQueryTimeIncrement` |
| 158 | `0x140052ADC` | `0x14400d090` | `32 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockExclusive` |
| 159 | `0x140052C0C` | `0x14400d0b0` | `32 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockExclusive` |
| 160 | `0x140052D34` | `0x14400d0d0` | `96 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockExclusive`, `KeQueryTimeIncrement` |
| 161 | `0x1400531E0` | `0x14400d130` | `160 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeSetTimer`, `KeWaitForSingleObject`, `ObUnRegisterCallbacks`, `ObfDereferenceObject` |
| 162 | `0x1400532BC` | `0x14400d1d0` | `48 B` | `RET` | PASS | `ObRegisterCallbacks` |
| 163 | `0x14005346C` | `0x14400d200` | `144 B` | `RET` | PASS | `ExAllocatePool`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `PsGetProcessId` |
| 164 | `0x140053B28` | `0x14400d290` | `96 B` | `RET` | PASS | `KeSetTimer`, `KeWaitForSingleObject`, `ObfDereferenceObject` |
| 165 | `0x1400543F0` | `0x14400d310` | `32 B` | `RET` | PASS | `ExfUnblockPushLock` |
| 166 | `0x1400548D8` | `0x14400d340` | `80 B` | `RET` | PASS | `ObReferenceObjectByName`, `PsReferenceSiloContext` |
| 167 | `0x140054E14` | `0x14400d390` | `96 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockShared`, `ObReferenceObjectByHandle`, `ZwOpenDirectoryObject` |
| 168 | `0x1400550E8` | `0x14400d3f0` | `160 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 169 | `0x140056164` | `0x14400d4a0` | `304 B` | `RET` | PASS | `IoBuildDeviceIoControlRequest`, `IoCreateFileEx`, `IofCallDriver`, `KeAcquireQueuedSpinLock`, `KeInitializeEvent`, `KeReleaseQueuedSpinLock`, `ObReferenceObjectByHandle`, `ObfDereferenceObject` *(+2 more)* |
| 170 | `0x140056330` | `0x14400d5d0` | `128 B` | `RET` | PASS | `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent` |
| 171 | `0x140056474` | `0x14400d650` | `112 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoGetDevicePropertyData` |
| 172 | `0x1400566B4` | `0x14400d6c0` | `32 B` | `RET` | PASS | `KeSetEvent` |
| 173 | `0x1400566F8` | `0x14400d6e0` | `192 B` | `UNMAPPED_0x0` | PASS | `IoAllocateIrp`, `IofCallDriver`, `KeInitializeEvent` |
| 174 | `0x1400568A0` | `0x14400d7a0` | `1136 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 175 | `0x140056BDC` | `0x14400dc10` | `112 B` | `UNMAPPED_0x0` | PASS | `IoGetDeviceInterfaces`, `ObReferenceObjectByName` |
| 176 | `0x14005716C` | `0x14400dc80` | `32 B` | `UNMAPPED_0x0` | PASS | `KeAcquireSpinLockRaiseToDpc` |
| 177 | `0x140057344` | `0x14400dca0` | `192 B` | `RET` | PASS | `ExAllocatePool` |
| 178 | `0x140057600` | `0x14400dd60` | `160 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `RtlEqualUnicodeString` |
| 179 | `0x14005770C` | `0x14400de00` | `64 B` | `RET` | PASS | `ExAllocatePool` |
| 180 | `0x140057804` | `0x14400de40` | `128 B` | `RET` | PASS | `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent` |
| 181 | `0x140057948` | `0x14400dec0` | `32 B` | `UNMAPPED_0x0` | PASS | `KeAcquireSpinLockRaiseToDpc` |
| 182 | `0x140057B64` | `0x14400dee0` | `208 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 183 | `0x140057F14` | `0x14400dfb0` | `80 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 184 | `0x14005845C` | `0x14400e000` | `80 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 185 | `0x1400586EC` | `0x14400e050` | `80 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 186 | `0x14005899C` | `0x14400e0a0` | `496 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `KeInitializeEvent`, `ZwQuerySystemInformation` |
| 187 | `0x140058CE0` | `0x14400e290` | `80 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 188 | `0x140058EC4` | `0x14400e2e0` | `96 B` | `UNMAPPED_0x0` | DIFF | `FltAcquirePushLockExclusive`, `KeGetCurrentIrql`, `KeStackAttachProcess`, `PsAcquireProcessExitSynchronization` |
| 189 | `0x140059080` | `0x14400e350` | `112 B` | `UNMAPPED_0x148` | DIFF | `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `ObReferenceObjectByName` |
| 190 | `0x1400590C4` | `0x14400e3c0` | `224 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 191 | `0x1400591C4` | `0x14400e4a0` | `432 B` | `EXC:Invalid instru` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `MmMapVideoDisplay` |
| 192 | `0x14005C444` | `0x14400e670` | `80 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 193 | `0x14005D09C` | `0x14400e6e0` | `64 B` | `MAX_INSNS` | PASS | `ExAllocatePool` |
| 194 | `0x14005D338` | `0x14400e720` | `144 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `RtlCompareUnicodeString` |
| 195 | `0x14005E624` | `0x14400e7e0` | `80 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 196 | `0x14005EB40` | `0x14400e830` | `144 B` | `RET` | PASS | `IoGetDevicePropertyData`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 197 | `0x14005ED8C` | `0x14400e8c0` | `112 B` | `UNMAPPED_0x0` | PASS | `IoGetDeviceInterfaces`, `ObReferenceObjectByName` |
| 198 | `0x14005EE9C` | `0x14400e930` | `160 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 199 | `0x14005EFE8` | `0x14400e9d0` | `80 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 200 | `0x14005F0F8` | `0x14400ea20` | `400 B` | `UNMAPPED_0x60` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ZwClose`, `ZwOpenDirectoryObject` |
| 201 | `0x14005F3BC` | `0x14400ebb0` | `224 B` | `UNMAPPED_0x8` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `ObReferenceObjectByHandle`, `ObReferenceObjectByName`, `ObfDereferenceObject`, `ZwClose`, `ZwOpenDirectoryObject` |
| 202 | `0x14005F4FC` | `0x14400ec90` | `448 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `_snwprintf` |
| 203 | `0x14005F960` | `0x14400ee60` | `240 B` | `UNMAPPED_0x3140` | DIFF | `ExAllocatePool`, `ExFreePoolWithTag`, `IoGetDevicePropertyData`, `KeAcquireSpinLockAtDpcLevel`, `KeQueryActiveProcessorCount`, `KeQueryPrcbAddress`, `KfRaiseIrql` |
| 204 | `0x14005FF90` | `0x14400ef60` | `224 B` | `MAX_INSNS` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `ObfDereferenceObject` |
| 205 | `0x140060174` | `0x14400f040` | `80 B` | `UNMAPPED_0x148` | DIFF | `ObReferenceObjectByName` |
| 206 | `0x140060354` | `0x14400f090` | `80 B` | `UNMAPPED_0x0` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 207 | `0x140060390` | `0x14400f0e0` | `64 B` | `UNMAPPED_0x0` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 208 | `0x140060950` | `0x14400f120` | `128 B` | `UNMAPPED_0x8` | PASS | `KeInitializeEvent`, `KeWaitForSingleObject`, `ObReferenceObjectByName` |
| 209 | `0x140060A6C` | `0x14400f1a0` | `432 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoFreeWorkItem`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `_snwprintf` |
| 210 | `0x140060AB4` | `0x14400f350` | `128 B` | `UNMAPPED_0x8` | PASS | `KeInitializeEvent`, `KeWaitForSingleObject`, `ObReferenceObjectByName` |
| 211 | `0x140061060` | `0x14400f3e0` | `96 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockShared`, `FltReleasePushLock`, `IoFreeWorkItem` |
| 212 | `0x1400612DC` | `0x14400f440` | `160 B` | `RET` | PASS | `KeAcquireSpinLockAtDpcLevel`, `KeLowerIrql`, `KeReleaseSpinLockFromDpcLevel`, `KfRaiseIrql` |
| 213 | `0x140061438` | `0x14400f4e0` | `144 B` | `RET` | PASS | `KeAcquireSpinLockAtDpcLevel`, `KeLowerIrql`, `KeReleaseSpinLockFromDpcLevel`, `KfRaiseIrql` |
| 214 | `0x1400614EC` | `0x14400f570` | `32 B` | `RET` | PASS | `KeGetCurrentIrql` |
| 215 | `0x140062218` | `0x14400f590` | `48 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 216 | `0x140062380` | `0x14400f5c0` | `80 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 217 | `0x1400633C0` | `0x14400f610` | `64 B` | `RET` | PASS | `IoGetDevicePropertyData` |
| 218 | `0x1400634EC` | `0x14400f650` | `112 B` | `UNMAPPED_0x3140` | DIFF | `KeAcquireSpinLockAtDpcLevel`, `KeQueryActiveProcessorCount`, `KeQueryPrcbAddress`, `KfRaiseIrql` |
| 219 | `0x140064504` | `0x14400f6f0` | `112 B` | `RET` | PASS | `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ZwClose`, `ZwOpenSection` |
| 220 | `0x140064DC0` | `0x14400f780` | `128 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `ZwQueryVirtualMemory` |
| 221 | `0x140064EC4` | `0x14400f800` | `96 B` | `UNMAPPED_0x0` | PASS | `ZwAllocateVirtualMemory` |
| 222 | `0x140065004` | `0x14400f860` | `64 B` | `RET` | PASS | `ZwQueryInformationProcess` |
| 223 | `0x1400650CC` | `0x14400f8a0` | `176 B` | `UNMAPPED_0x328` | PASS | `FltAcquirePushLockExclusive`, `KeStackAttachProcess`, `PsAcquireProcessExitSynchronization`, `PsLookupProcessByProcessId`, `ZwOpenProcess`, `ZwQueryInformationProcess` |
| 224 | `0x140065298` | `0x14400f950` | `592 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `IoAllocateWorkItem` |
| 225 | `0x14006539C` | `0x14400fba0` | `64 B` | `RET` | PASS | `ZwQueryInformationProcess` |
| 226 | `0x140065650` | `0x14400fbe0` | `48 B` | `UNMAPPED_0x210` | DIFF | `FltAcquirePushLockExclusive` |
| 227 | `0x1400660BC` | `0x14400fc10` | `160 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeInitializeApc`, `KeInsertQueueApc`, `ObfDereferenceObject`, `PsGetThreadProcessId`, `PsLookupThreadByThreadId` |
| 228 | `0x140066324` | `0x14400fcb0` | `1104 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `IoAllocateWorkItem` |
| 229 | `0x140066424` | `0x144010100` | `128 B` | `RET` | PASS | `ExFreePoolWithTag`, `IoFreeWorkItem`, `ObOpenObjectByPointer`, `ObfDereferenceObject`, `ZwClose`, `ZwTerminateProcess` |
| 230 | `0x140066504` | `0x144010180` | `176 B` | `UNMAPPED_0x20` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive` |
| 231 | `0x140066BB4` | `0x144010230` | `64 B` | `RET` | PASS | `ZwQueryInformationProcess` |
| 232 | `0x140066D38` | `0x144010270` | `240 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `_vsnwprintf`, `towlower`, `towupper`, `wcsncpy` |
| 233 | `0x140066FFC` | `0x144010360` | `96 B` | `RET` | PASS | `wcsstr` |
| 234 | `0x1400678B4` | `0x1440103c0` | `176 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `ObfDereferenceObject`, `PsReferenceProcessFilePointer`, `PsReferenceSiloContext` |
| 235 | `0x1400679A8` | `0x144010470` | `64 B` | `MAX_INSNS` | PASS | `ObOpenObjectByPointer` |
| 236 | `0x1400689FC` | `0x1440104b0` | `128 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `towlower`, `towupper`, `wcsncpy` |
| 237 | `0x140069400` | `0x144010530` | `208 B` | `UNMAPPED_0x4` | PASS | `ExAllocatePool`, `PsGetCurrentProcess`, `PsGetProcessPeb`, `PsGetProcessWow64Process`, `SeLocateProcessImageName` |
| 238 | `0x1400697F4` | `0x144010600` | `608 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `PsGetCurrentProcess`, `PsGetProcessId`, `_vsnwprintf` |
| 239 | `0x1400699EC` | `0x144010860` | `880 B` | `RET` | PASS | `CiFreePolicyInfo`, `CiValidateFileObject`, `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `IoCreateFileEx`, `ObReferenceObjectByHandle` *(+5 more)* |
| 240 | `0x140069C3C` | `0x144010bd0` | `448 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `PsGetCurrentProcess`, `PsGetProcessId`, `_vsnwprintf`, `wcsncpy` |
| 241 | `0x14006A76C` | `0x144010da0` | `144 B` | `UNMAPPED_0x4` | PASS | `PsGetCurrentProcess`, `PsGetProcessPeb`, `PsGetProcessWow64Process`, `RtlAnsiStringToUnicodeString`, `RtlDowncaseUnicodeString` |
| 242 | `0x14006CEE0` | `0x144010e40` | `496 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoCreateFileEx`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `MmMapViewInSystemSpace`, `MmUnmapViewInSystemSpace`, `ObReferenceObjectByHandle` *(+4 more)* |
| 243 | `0x14006D3F4` | `0x144011030` | `64 B` | `UNMAPPED_0x4` | PASS | `PsGetCurrentProcess`, `PsGetProcessPeb`, `PsGetProcessWow64Process` |
| 244 | `0x14006D9D0` | `0x144011070` | `176 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `PsGetCurrentProcess`, `PsGetProcessId`, `ZwQueryInformationProcess` |
| 245 | `0x14006DC14` | `0x144011140` | `112 B` | `UNMAPPED_0x0` | PASS | `ZwQueryVirtualMemory` |
| 246 | `0x14006DD04` | `0x1440111b0` | `464 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `PsGetCurrentProcess`, `PsGetProcessId`, `_vsnwprintf` |
| 247 | `0x14006E7F8` | `0x144011380` | `336 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `PsGetCurrentProcess`, `PsGetProcessId`, `SeLocateProcessImageName`, `ZwQueryVirtualMemory` *(+1 more)* |
| 248 | `0x14006EB84` | `0x1440114d0` | `80 B` | `RET` | PASS | `MmGetPhysicalAddress` |
| 249 | `0x14006ECAC` | `0x144011520` | `80 B` | `RET` | PASS | `MmCopyMemory`, `MmGetPhysicalAddress` |
| 250 | `0x14006EDFC` | `0x144011570` | `64 B` | `MAX_INSNS` | PASS | `MmCopyMemory` |
| 251 | `0x14006EF60` | `0x1440115b0` | `80 B` | `MAX_INSNS` | PASS | `MmCopyMemory` |
| 252 | `0x14006F8B0` | `0x144011610` | `64 B` | `RET` | PASS | `ZwQueryVirtualMemory` |
| 253 | `0x1400700EC` | `0x144011670` | `128 B` | `RET` | PASS | `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ZwClose`, `ZwOpenSection` |
| 254 | `0x140070A98` | `0x144011710` | `112 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `ZwQuerySystemInformation` |
| 255 | `0x1400712C4` | `0x144011780` | `48 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 256 | `0x140071450` | `0x1440117b0` | `176 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `PsSetCreateProcessNotifyRoutineEx` |
| 257 | `0x140071574` | `0x144011860` | `80 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 258 | `0x140071CBC` | `0x1440118c0` | `688 B` | `MAX_INSNS` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `CiFreePolicyInfo`, `CiValidateFileObject`, `ExAllocatePool` *(+9 more)* |
| 259 | `0x1400725C8` | `0x144011b80` | `64 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 260 | `0x140072834` | `0x144011bc0` | `64 B` | `RET` | PASS | `towlower`, `towupper` |
| 261 | `0x140072AB4` | `0x144011c00` | `96 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `towlower`, `towupper` |
| 262 | `0x140072BDC` | `0x144011c60` | `80 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 263 | `0x140072CD8` | `0x144011cb0` | `64 B` | `RET` | DIFF | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 264 | `0x140072DC0` | `0x144011cf0` | `656 B` | `MAX_INSNS` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `CiFreePolicyInfo`, `CiValidateFileObject`, `ExAllocatePool` *(+7 more)* |
| 265 | `0x14007344C` | `0x144011f80` | `48 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 266 | `0x140073668` | `0x144011fb0` | `160 B` | `UNMAPPED_0x0` | PASS | `ExAllocatePool`, `FltAcquirePushLockShared`, `KeStackAttachProcess`, `PsAcquireProcessExitSynchronization`, `PsLookupProcessByProcessId` |
| 267 | `0x140073838` | `0x144012050` | `128 B` | `RET` | PASS | `ExAllocatePool` |
| 268 | `0x14007393C` | `0x1440120d0` | `80 B` | `RET` | PASS | `CmRegisterCallbackEx` |
| 269 | `0x140073AC4` | `0x144012120` | `160 B` | `RET` | PASS | `KeInitializeTimer`, `ObReferenceObjectByHandle`, `PsCreateSystemThread`, `ZwClose` |
| 270 | `0x140073BA4` | `0x1440121c0` | `832 B` | `UNMAPPED_0x18` | PASS | `BCryptEncrypt`, `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockShared`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `KeSetBasePriorityThread`, `RtlTimeToTimeFields` *(+1 more)* |
| 271 | `0x140074260` | `0x144012500` | `1056 B` | `UNMAPPED_0x18` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltAcquirePushLockShared`, `FltReleasePushLock`, `KeEnterCriticalRegion` *(+2 more)* |
| 272 | `0x14007456C` | `0x144012920` | `1040 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `IoAllocateWorkItem` |
| 273 | `0x140074BF8` | `0x144012d40` | `80 B` | `MAX_INSNS` | PASS | `_strnicmp` |
| 274 | `0x14007917C` | `0x144012df0` | `1008 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `MmCopyMemory` |
| 275 | `0x1400793AC` | `0x1440131e0` | `368 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockShared`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `KeStackAttachProcess`, `PsAcquireProcessExitSynchronization`, `PsReferenceSiloContext` *(+1 more)* |
| 276 | `0x140079500` | `0x144013350` | `1152 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 277 | `0x14007969C` | `0x1440137d0` | `48 B` | `RET` | PASS | `RtlEqualUnicodeString` |
| 278 | `0x140079B18` | `0x144013830` | `32 B` | `RET` | PASS | `RtlPrefixUnicodeString` |
| 279 | `0x14007B3F0` | `0x144013850` | `800 B` | `UNMAPPED_0x38` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `ExFreePoolWithTag`, `MmCopyMemory` *(+1 more)* |
| 280 | `0x14007B7A0` | `0x144013b70` | `112 B` | `UNMAPPED_0x8` | PASS | `ExAllocatePool`, `_vsnwprintf` |
| 281 | `0x14007C944` | `0x144013be0` | `816 B` | `RET` | PASS | `BCryptEncrypt`, `CiFreePolicyInfo`, `CiValidateFileObject`, `ExAllocatePool`, `ExFreePoolWithTag`, `KeAreAllApcsDisabled`, `KeGetCurrentIrql`, `ObReferenceObjectByHandle` *(+2 more)* |
| 282 | `0x14007CABC` | `0x144013f10` | `192 B` | `RET` | DIFF | `MmMapViewInSystemSpace`, `MmUnmapViewInSystemSpace`, `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ZwClose`, `ZwCreateSection` |
| 283 | `0x14007CD2C` | `0x144013fd0` | `592 B` | `RET` | PASS | `BCryptEncrypt`, `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `KeAcquireGuardedMutex`, `KeAreAllApcsDisabled`, `KeEnterCriticalRegion` *(+5 more)* |
| 284 | `0x14007D060` | `0x144014220` | `1296 B` | `UNMAPPED_0x31` | DIFF | `BCryptEncrypt`, `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FsRtlQueryInformationFile`, `IoCreateFileEx`, `KeAcquireGuardedMutex` *(+12 more)* |
| 285 | `0x14007D2CC` | `0x144014730` | `80 B` | `MAX_INSNS` | PASS | `_strnicmp` |
| 286 | `0x14007DDCC` | `0x144014780` | `304 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `_snwprintf` |
| 287 | `0x14007DFD4` | `0x1440148b0` | `1344 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `ObReferenceObjectByPointer` |
| 288 | `0x14007E3DC` | `0x144014df0` | `1120 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+2 more)* |
| 289 | `0x14007E4A4` | `0x144015250` | `736 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `KeQueryTimeIncrement`, `ObReferenceObjectByPointer` *(+1 more)* |
| 290 | `0x14007E600` | `0x144015530` | `128 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag` |
| 291 | `0x14007E7DC` | `0x1440155b0` | `1664 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+2 more)* |
| 292 | `0x14007E9E0` | `0x144015c30` | `768 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `IoGetDeviceObjectPointer`, `KeAcquireGuardedMutex`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+4 more)* |
| 293 | `0x14007EF00` | `0x144015f30` | `720 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `KeQueryTimeIncrement`, `ObReferenceObjectByPointer` *(+1 more)* |
| 294 | `0x14007F35C` | `0x144016210` | `1344 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeAcquireGuardedMutex`, `KeEnterCriticalRegion` *(+5 more)* |
| 295 | `0x14007F9EC` | `0x144016750` | `128 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag` |
| 296 | `0x14007FBC0` | `0x1440167d0` | `1344 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `ObReferenceObjectByPointer` |
| 297 | `0x14007FFD0` | `0x144016d10` | `48 B` | `RET` | PASS | `KeEnterCriticalRegion` |
| 298 | `0x140080094` | `0x144016d40` | `48 B` | `UNMAPPED_0x0` | PASS | `FltAcquirePushLockShared` |
| 299 | `0x140080394` | `0x144016d80` | `128 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag` |
| 300 | `0x14008070C` | `0x144016e00` | `128 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag` |
| 301 | `0x1400808B0` | `0x144016e80` | `112 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockShared`, `ObReferenceObjectByHandle`, `ZwOpenDirectoryObject` |
| 302 | `0x140081078` | `0x144016f00` | `592 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `KeQueryActiveProcessorCount`, `KeRevertToUserAffinityThreadEx` *(+3 more)* |
| 303 | `0x140081240` | `0x144017150` | `48 B` | `UNMAPPED_0x0` | PASS | `KeQueryActiveProcessorCount`, `KeSetSystemAffinityThreadEx`, `MmIsAddressValid` |
| 304 | `0x140081600` | `0x144017180` | `1920 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `_strnicmp` |
| 305 | `0x1400819F4` | `0x144017900` | `240 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `FltAcquirePushLockExclusive`, `KeQueryTimeIncrement`, `_vsnwprintf` |
| 306 | `0x140081C38` | `0x1440179f0` | `1056 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `MmCopyMemory`, `_vsnwprintf` |
| 307 | `0x140081FAC` | `0x144017e10` | `1920 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `_strnicmp` |
| 308 | `0x14008398C` | `0x1440185b0` | `1168 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 309 | `0x140084310` | `0x144018a40` | `48 B` | `MAX_INSNS` | PASS | `_strnicmp` |
| 310 | `0x140084680` | `0x144018a70` | `512 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `ObReferenceObjectByPointer`, `_strnicmp` |
| 311 | `0x14008480C` | `0x144018c70` | `1312 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeAcquireGuardedMutex`, `KeEnterCriticalRegion` *(+5 more)* |
| 312 | `0x140084D54` | `0x144019190` | `240 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `MmCopyMemory` |
| 313 | `0x14008510C` | `0x144019280` | `1392 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeAcquireGuardedMutex`, `KeEnterCriticalRegion` *(+6 more)* |
| 314 | `0x140085450` | `0x1440197f0` | `176 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 315 | `0x140085754` | `0x1440198c0` | `1232 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltEnumerateFilters`, `FltReleasePushLock`, `KeAcquireGuardedMutex` *(+5 more)* |
| 316 | `0x140085D2C` | `0x144019d90` | `96 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `MmCopyMemory` |
| 317 | `0x1400860FC` | `0x144019e20` | `832 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `KeAcquireGuardedMutex`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `KeReleaseGuardedMutex` *(+3 more)* |
| 318 | `0x140086C28` | `0x14401a160` | `80 B` | `EXC:Unhandled CPU ` | PASS | `ExCreateCallback`, `ObfDereferenceObject` |
| 319 | `0x1400870CC` | `0x14401a1d0` | `48 B` | `RET` | PASS | `ZwQuerySystemInformation` |
| 320 | `0x140087DFC` | `0x14401a210` | `80 B` | `MAX_INSNS` | PASS | `_strnicmp` |
| 321 | `0x140087F34` | `0x14401a260` | `144 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `RtlEqualUnicodeString` |
| 322 | `0x1400881A0` | `0x14401a2f0` | `64 B` | `RET` | PASS | `RtlEqualUnicodeString` |
| 323 | `0x140088284` | `0x14401a330` | `592 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `ObReferenceObjectByPointer`, `RtlDowncaseUnicodeString`, `_strnicmp` |
| 324 | `0x14008856C` | `0x14401a580` | `560 B` | `UNMAPPED_0x0` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `KeEnterCriticalRegion` |
| 325 | `0x140088814` | `0x14401a7b0` | `2208 B` | `MAX_INSNS` | PASS | `ExAllocatePool` |
| 326 | `0x140088A58` | `0x14401b050` | `2048 B` | `MAX_INSNS` | PASS | `ExAllocatePool` |
| 327 | `0x140089144` | `0x14401b850` | `1408 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 328 | `0x140089B8C` | `0x14401bde0` | `1264 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `HalSendNMI`, `KeAcquireGuardedMutex`, `KeAddProcessorAffinityEx`, `KeDelayExecutionThread` *(+8 more)* |
| 329 | `0x140089E8C` | `0x14401c2d0` | `1984 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `_strnicmp` |
| 330 | `0x14008A11C` | `0x14401ca90` | `112 B` | `RET` | PASS | `_strnicmp` |
| 331 | `0x14008A36C` | `0x14401cb00` | `384 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 332 | `0x14008A5B4` | `0x14401cc80` | `384 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 333 | `0x14008A9E8` | `0x14401ce00` | `384 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 334 | `0x14008ADC0` | `0x14401cf80` | `1856 B` | `MAX_INSNS` | PASS | `ExAllocatePool` |
| 335 | `0x14008B21C` | `0x14401d940` | `1952 B` | `MAX_INSNS` | PASS | `ExAllocatePool`, `_strnicmp` |
| 336 | `0x14008B35C` | `0x14401e0e0` | `384 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `ZwClose`, `ZwCreateSection`, `ZwMapViewOfSection`, `ZwOpenFile` |
| 337 | `0x14008B788` | `0x14401e260` | `896 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `IoGetDeviceObjectPointer`, `KeAcquireGuardedMutex`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+5 more)* |
| 338 | `0x14008B958` | `0x14401e5e0` | `1632 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 339 | `0x14008C130` | `0x14401ec70` | `3008 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag` |
| 340 | `0x14008C260` | `0x14401f830` | `1344 B` | `MAX_INSNS` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion`, `ObReferenceObjectByPointer` |
| 341 | `0x14008C5A0` | `0x14401fd70` | `1424 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 342 | `0x14008C844` | `0x144020300` | `80 B` | `MAX_INSNS` | PASS | `_strnicmp` |
| 343 | `0x14008CC8C` | `0x144020350` | `1856 B` | `MAX_INSNS` | PASS | `ExAllocatePool` |
| 344 | `0x14008D1C8` | `0x144020a90` | `64 B` | `MAX_INSNS` | PASS | `_strnicmp` |
| 345 | `0x14008D5BC` | `0x144020ad0` | `368 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 346 | `0x14008D908` | `0x144020c40` | `1136 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 347 | `0x14008E544` | `0x1440211c0` | `80 B` | `UNMAPPED_0xe0` | PASS | `ObReferenceObjectByName` |
| 348 | `0x14008E6F0` | `0x144021210` | `80 B` | `UNMAPPED_0xe0` | PASS | `ObReferenceObjectByName` |
| 349 | `0x14008EB60` | `0x144021280` | `128 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoGetDevicePropertyData` |
| 350 | `0x14008FD94` | `0x144021300` | `464 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoGetDeviceAttachmentBaseRef`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `ObReferenceObjectByName` |
| 351 | `0x1400900AC` | `0x1440214d0` | `112 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 352 | `0x140090380` | `0x144021540` | `112 B` | `RET` | PASS | `IoBuildDeviceIoControlRequest`, `IofCallDriver`, `KeInitializeEvent` |
| 353 | `0x1400904DC` | `0x1440215b0` | `336 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoGetDeviceAttachmentBaseRef`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `ObReferenceObjectByName` |
| 354 | `0x1400907B0` | `0x144021700` | `96 B` | `UNMAPPED_0x8` | PASS | `KeAcquireQueuedSpinLock`, `KeReleaseQueuedSpinLock` |
| 355 | `0x1400908F8` | `0x144021760` | `208 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoGetDevicePropertyData`, `ObReferenceObjectByName` |
| 356 | `0x140090BD0` | `0x144021830` | `96 B` | `RET` | PASS | `ExAllocatePool` |
| 357 | `0x140090CF0` | `0x144021890` | `112 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 358 | `0x140091714` | `0x144021920` | `752 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `PsGetCurrentProcess`, `PsGetCurrentThreadProcessId`, `PsGetProcessExitStatus`, `PsGetProcessId` *(+4 more)* |
| 359 | `0x140091E40` | `0x144021c10` | `64 B` | `RET` | PASS | `PsGetCurrentThreadProcessId`, `PsGetProcessId` |
| 360 | `0x140092284` | `0x144021c50` | `144 B` | `UNMAPPED_0x0` | PASS | `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `PsGetCurrentThreadProcessId`, `PsGetProcessId` |
| 361 | `0x1400930DC` | `0x144021d00` | `240 B` | `UNMAPPED_0x0` | PASS | `ExAllocatePool`, `PsGetCurrentThreadProcessId`, `PsLookupProcessByProcessId`, `SeLocateProcessImageName` |
| 362 | `0x140093B6C` | `0x144021e10` | `176 B` | `UNMAPPED_0x20` | PASS | `ExAllocatePool`, `ZwQueryInformationProcess` |
| 363 | `0x140094550` | `0x144021ee0` | `208 B` | `UNMAPPED_0x0` | PASS | `ExAllocatePool`, `PsGetCurrentProcess`, `SeLocateProcessImageName` |
| 364 | `0x140094878` | `0x144021fb0` | `64 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 365 | `0x140094D24` | `0x144021ff0` | `48 B` | `RET` | PASS | `FltAcquirePushLockShared` |
| 366 | `0x1400956E4` | `0x144022070` | `160 B` | `RET` | PASS | `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 367 | `0x1400957E0` | `0x144022110` | `416 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 368 | `0x1400959C0` | `0x1440222b0` | `80 B` | `RET` | PASS | `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 369 | `0x140095A6C` | `0x144022300` | `48 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 370 | `0x140095AAC` | `0x144022330` | `368 B` | `RET` | PASS | `ExAllocatePool`, `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 371 | `0x140095DBC` | `0x1440224a0` | `64 B` | `RET` | DIFF | `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 372 | `0x140095E38` | `0x1440224e0` | `64 B` | `RET` | PASS | `FltAcquirePushLockExclusive`, `FltReleasePushLock` |
| 373 | `0x140095EA0` | `0x144022520` | `48 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock` |
| 374 | `0x1400964E4` | `0x144022600` | `80 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` |
| 375 | `0x1400967B8` | `0x144022650` | `80 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` |
| 376 | `0x140096A74` | `0x1440226a0` | `64 B` | `MAX_INSNS` | PASS | `KeAcquireInStackQueuedSpinLockAtDpcLevel`, `KfRaiseIrql` |
| 377 | `0x140096D08` | `0x1440226e0` | `80 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` |
| 378 | `0x140096FCC` | `0x144022730` | `80 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExReleaseResourceLite`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` |
| 379 | `0x140097288` | `0x144022780` | `64 B` | `MAX_INSNS` | PASS | `KeAcquireInStackQueuedSpinLockAtDpcLevel`, `KfRaiseIrql` |
| 380 | `0x140097550` | `0x1440227c0` | `1152 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 381 | `0x1400977D0` | `0x144022c40` | `32 B` | `RET` | PASS | `MmMapIoSpaceEx` |
| 382 | `0x140097870` | `0x144022c60` | `48 B` | `RET` | PASS | `KeGetCurrentIrql` |
| 383 | `0x140097BE8` | `0x144022c90` | `80 B` | `RET` | PASS | `KeGetCurrentIrql` |
| 384 | `0x140097CC4` | `0x144022ce0` | `144 B` | `MAX_INSNS` | PASS | `ExQueueWorkItem`, `KeInitializeEvent`, `KeWaitForSingleObject`, `_strnicmp` |
| 385 | `0x140097E88` | `0x144022d70` | `64 B` | `UNMAPPED_0x30` | PASS | `ZwQueryInformationThread` |
| 386 | `0x1400986C0` | `0x144022db0` | `80 B` | `RET` | PASS | `MmGetPhysicalAddress`, `MmMapVideoDisplay` |
| 387 | `0x140098938` | `0x144022e00` | `112 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireSpinLockRaiseToDpc`, `KeReleaseSpinLock` |
| 388 | `0x1400990AC` | `0x144022e70` | `96 B` | `MAX_INSNS` | PASS | `ExAllocatePool` |
| 389 | `0x14009934C` | `0x144022ed0` | `80 B` | `RET` | PASS | `FltAcquirePushLockShared`, `FltReleasePushLock`, `PsGetThreadId`, `PsGetThreadProcess` |
| 390 | `0x140099554` | `0x144022f20` | `32 B` | `UNMAPPED_0x0` | PASS | `PsGetThreadId` |
| 391 | `0x1400997D0` | `0x144022f40` | `256 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireSpinLockRaiseToDpc`, `KeReleaseSpinLock`, `KeStackAttachProcess`, `KeUnstackDetachProcess`, `ObOpenObjectByPointer`, `PsGetThreadId` *(+4 more)* |
| 392 | `0x140099FBC` | `0x144023040` | `64 B` | `RET` | PASS | `ExfUnblockPushLock`, `ObGetObjectType` |
| 393 | `0x14009A07C` | `0x144023080` | `1072 B` | `UNMAPPED_0x0` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+2 more)* |
| 394 | `0x14009A254` | `0x1440234b0` | `176 B` | `UNMAPPED_0x5980` | PASS | `ExAllocatePool`, `KeAcquireSpinLockAtDpcLevel`, `KeEnterCriticalRegion`, `KeLowerIrql`, `KeQueryActiveProcessorCount`, `KeQueryPrcbAddress`, `KfRaiseIrql` |
| 395 | `0x14009A8E0` | `0x144023560` | `1040 B` | `UNMAPPED_0x0` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+1 more)* |
| 396 | `0x14009AA64` | `0x144023970` | `32 B` | `MAX_INSNS` | PASS | `FltAcquirePushLockExclusive` |
| 397 | `0x14009B084` | `0x144023990` | `80 B` | `RET` | PASS | `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `ObfDereferenceObject`, `PsLookupProcessByProcessId` |
| 398 | `0x14009BA9C` | `0x1440239e0` | `48 B` | `UNMAPPED_0x8` | DIFF | `FltAcquirePushLockExclusive` |
| 399 | `0x14009CD2C` | `0x144023a10` | `400 B` | `RET` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `ExFreePoolWithTag`, `_vsnprintf` |
| 400 | `0x14009CEBC` | `0x144023ba0` | `384 B` | `MAX_INSNS` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `_vsnprintf` |
| 401 | `0x14009D06C` | `0x144023d20` | `384 B` | `MAX_INSNS` | PASS | `BCryptCreateHash`, `BCryptFinishHash`, `BCryptGetProperty`, `BCryptHashData`, `BCryptOpenAlgorithmProvider`, `ExAllocatePool`, `_vsnprintf` |
| 402 | `0x14009D318` | `0x144023ea0` | `96 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `ZwQuerySystemInformation` |
| 403 | `0x14009D4EC` | `0x144023f00` | `96 B` | `RET` | PASS | `MmCopyMemory`, `MmGetPhysicalAddress` |
| 404 | `0x14009DCF4` | `0x144023f60` | `96 B` | `RET` | DIFF | `ExAllocatePool`, `ZwQuerySystemInformation` |
| 405 | `0x14009E4F4` | `0x144023fc0` | `80 B` | `MAX_INSNS` | PASS | `RtlCompareMemory` |
| 406 | `0x14009EB50` | `0x144024030` | `608 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex`, `PsGetCurrentProcess`, `PsGetProcessId`, `_vsnwprintf` |
| 407 | `0x14009EEC4` | `0x144024290` | `160 B` | `RET` | PASS | `FsRtlQueryInformationFile`, `IoCreateFileEx`, `ObOpenObjectByPointer` |
| 408 | `0x14009F07C` | `0x144024330` | `64 B` | `RET` | PASS | `IoCreateFileEx` |
| 409 | `0x14009F8F0` | `0x1440243c0` | `432 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 410 | `0x14009FE18` | `0x144024590` | `128 B` | `RET` | PASS | `ExRaiseHardError`, `ZwSetInformationProcess` |
| 411 | `0x14009FFDC` | `0x144024610` | `80 B` | `RET` | PASS | `KeInitializeEvent`, `KeWaitForSingleObject` |
| 412 | `0x1400A003C` | `0x144024660` | `32 B` | `UNMAPPED_0x0` | PASS | `SeLocateProcessImageName` |
| 413 | `0x1400A00BC` | `0x144024680` | `592 B` | `MAX_INSNS` | PASS | `_vsnwprintf` |
| 414 | `0x1400A029C` | `0x1440248d0` | `384 B` | `RET` | DIFF | `ExAllocatePool`, `ExFreePoolWithTag`, `IoCreateFileEx`, `MmMapViewInSystemSpace`, `MmUnmapViewInSystemSpace`, `ObReferenceObjectByHandle`, `ObfDereferenceObject`, `ZwClose` *(+2 more)* |
| 415 | `0x1400A0800` | `0x144024a70` | `80 B` | `UNMAPPED_0x8` | PASS | `ObReferenceObjectByName` |
| 416 | `0x1400A0CF4` | `0x144024ac0` | `1152 B` | `RET` | PASS | `ExAcquireResourceSharedLite`, `ExAllocatePool`, `ExFreePoolWithTag`, `ExReleaseResourceLite`, `FltAcquirePushLockExclusive`, `FltReleasePushLock`, `KeEnterCriticalRegion`, `KeLeaveCriticalRegion` *(+3 more)* |
| 417 | `0x1400A10D4` | `0x144024f40` | `400 B` | `RET` | PASS | `ExAllocatePool`, `ExFreePoolWithTag`, `IoGetDevicePropertyData`, `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 418 | `0x1400A1340` | `0x1440250d0` | `48 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |
| 419 | `0x1400A1448` | `0x144025100` | `64 B` | `RET` | PASS | `KeAcquireGuardedMutex`, `KeReleaseGuardedMutex` |

### 11.5 All 28 Memory / Global-State Routines (No API Calls)

| # | Orig `.text` VA | `.devirt` VA | x64 Size | Stop | SSA | Stores |
|---:|---|---|---:|---|---|---:|
| 1 | `0x140008AD0` | `0x144002970` | `16 B` | `RET` | PASS | `1` |
| 2 | `0x140009580` | `0x144002d60` | `32 B` | `RET` | PASS | `256` |
| 3 | `0x1400129C8` | `0x1440052f0` | `128 B` | `RET` | DIFF | `11` |
| 4 | `0x14001364C` | `0x144005540` | `48 B` | `RET` | DIFF | `2` |
| 5 | `0x1400136D8` | `0x144005570` | `48 B` | `RET` | PASS | `2` |
| 6 | `0x140015450` | `0x1440058e0` | `32 B` | `RET` | PASS | `1` |
| 7 | `0x14001EC58` | `0x144006850` | `48 B` | `RET` | DIFF | `2` |
| 8 | `0x140026D1C` | `0x144006980` | `48 B` | `RET` | PASS | `12` |
| 9 | `0x1400275E4` | `0x144007390` | `160 B` | `UNMAPPED_0x0` | PASS | `7` |
| 10 | `0x14003FFB4` | `0x144009010` | `32 B` | `MAX_INSNS` | PASS | `1` |
| 11 | `0x140040E90` | `0x144009300` | `352 B` | `RET` | PASS | `13364` |
| 12 | `0x14004955C` | `0x14400a2c0` | `32 B` | `RET` | PASS | `2` |
| 13 | `0x1400496B8` | `0x14400a2e0` | `48 B` | `RET` | PASS | `7` |
| 14 | `0x1400498A0` | `0x14400a310` | `96 B` | `RET` | DIFF | `10` |
| 15 | `0x14004999C` | `0x14400a370` | `48 B` | `RET` | PASS | `3` |
| 16 | `0x14004EBC4` | `0x14400bcb0` | `80 B` | `RET` | PASS | `3` |
| 17 | `0x14005B510` | `0x14400e660` | `16 B` | `UNMAPPED_0x0` | DIFF | `1` |
| 18 | `0x14005D674` | `0x14400e7b0` | `16 B` | `RET` | PASS | `1` |
| 19 | `0x140064084` | `0x14400f6c0` | `48 B` | `RET` | PASS | `2` |
| 20 | `0x14008B148` | `0x14401d6c0` | `640 B` | `UNMAPPED_0x4` | PASS | `792` |
| 21 | `0x14008BC28` | `0x14401ec40` | `32 B` | `MAX_INSNS` | PASS | `2` |
| 22 | `0x14008DDF4` | `0x1440210c0` | `48 B` | `RET` | DIFF | `2` |
| 23 | `0x14008DE48` | `0x1440210f0` | `48 B` | `RET` | DIFF | `2` |
| 24 | `0x14008DE9C` | `0x144021120` | `48 B` | `RET` | DIFF | `2` |
| 25 | `0x14008DEF0` | `0x144021150` | `48 B` | `RET` | DIFF | `2` |
| 26 | `0x140095F1C` | `0x144022550` | `48 B` | `RET` | PASS | `4` |
| 27 | `0x1400960B8` | `0x144022590` | `64 B` | `RET` | PASS | `1` |
| 28 | `0x14009632C` | `0x1440225e0` | `32 B` | `MAX_INSNS` | PASS | `2` |

### 11.6 All 118 Pure Compute, Timing (`RDTSC`), and Input-Gated Stubs

> **Inventory Reconciliation:** `419` (11.4) + `28` (11.5) + `118` (11.6) = **`565`** total lifted functions (`151,744 B` = `148.19 KiB` raw x64 code, page-aligned to the `152 KiB` `.devirt` section). Across 11.4–11.5, `284` functions terminate at `RET` (`262 + 22`) and `420` pass bit-exact SSA (`401 + 19`, `27` `DIFF`); the remaining `89 / 118` `RET` completions and `117 / 118` SSA `PASS` (`1` `DIFF`) in this section reconcile exactly with the Section 4.2 scorecard (`373 / 565` `RET`, `537 / 565` `SSA PASS`).

`0x14000237C`->`0x144000130` (16B) · `0x140002B84`->`0x144000210` (48B) · `0x140005B5C`->`0x144001e70` (16B) · `0x140008A40`->`0x144002950` (32B) · `0x140009544`->`0x144002d50` (16B) · `0x1400095E4`->`0x144002d80` (16B) · `0x14000B284`->`0x144002d90` (16B) · `0x14000C21C`->`0x144002de0` (16B) · `0x14000C694`->`0x144003080` (16B) · `0x14000C6DC`->`0x144003090` (16B) · `0x14000D06C`->`0x144003200` (16B) · `0x14000D42C`->`0x144003250` (16B) · `0x140010C50`->`0x144004680` (16B) · `0x140010D08`->`0x144004690` (32B) · `0x140010FA8`->`0x1440047f0` (16B) · `0x140011210`->`0x144004800` (16B) · `0x1400127A4`->`0x1440051a0` (16B) · `0x1400130AC`->`0x1440054e0` (80B) · `0x1400134B4`->`0x144005530` (16B) · `0x140013820`->`0x1440055a0` (16B) · `0x140013884`->`0x1440055b0` (32B) · `0x140015F20`->`0x144006250` (16B) · `0x14001608C`->`0x144006260` (16B) · `0x140016BA4`->`0x144006410` (16B) · `0x140017628`->`0x144006490` (16B) · `0x14001A614`->`0x144006800` (16B) · `0x14001F2A8`->`0x1440068f0` (16B) · `0x140026CC8`->`0x144006970` (16B) · `0x1400274A0`->`0x144007370` (16B) · `0x1400274EC`->`0x144007380` (16B) · `0x14002772C`->`0x1440074a0` (16B) · `0x140028668`->`0x144008210` (16B) · `0x140028A0C`->`0x144008220` (16B) · `0x140028B98`->`0x144008230` (16B) · `0x140029E38`->`0x144008920` (16B) · `0x14002A738`->`0x144008930` (16B) · `0x14002B4CC`->`0x144008a00` (16B) · `0x14002B578`->`0x144008a10` (16B) · `0x14002B7F4`->`0x144008df0` (16B) · `0x140041090`->`0x1440094c0` (16B) · `0x1400425E4`->`0x144009da0` (32B) · `0x140042944`->`0x144009dc0` (16B) · `0x140042E34`->`0x144009dd0` (16B) · `0x140049AA4`->`0x14400a3a0` (16B) · `0x140049B18`->`0x14400a3b0` (16B) · `0x14004B55C`->`0x14400b080` (32B) · `0x14004BFB8`->`0x14400b4e0` (16B) · `0x14004CBA0`->`0x14400b7b0` (16B) · `0x14004DF50`->`0x14400bc30` (16B) · `0x14004EF94`->`0x14400c000` (16B) · `0x14004F3CC`->`0x14400c080` (16B) · `0x14004F82C`->`0x14400c090` (16B) · `0x14004F960`->`0x14400c0a0` (16B) · `0x14004FA08`->`0x14400c0b0` (16B) · `0x140050AB0`->`0x14400c4a0` (16B) · `0x140053CB8`->`0x14400d2f0` (16B) · `0x1400541F0`->`0x14400d300` (16B) · `0x14005457C`->`0x14400d330` (16B) · `0x14005597C`->`0x14400d490` (16B) · `0x140058F00`->`0x14400e340` (16B) · `0x140059A30`->`0x14400e650` (16B) · `0x14005C810`->`0x14400e6c0` (16B) · `0x14005CA88`->`0x14400e6d0` (16B) · `0x14005DD54`->`0x14400e7c0` (32B) · `0x14005F8B4`->`0x14400ee50` (16B) · `0x14005FF08`->`0x14400ef50` (16B) · `0x140060EB0`->`0x14400f3d0` (16B) · `0x14006475C`->`0x14400f760` (32B) · `0x140069ED8`->`0x144010d90` (16B) · `0x14006A9A4`->`0x144010e30` (16B) · `0x14006DAC8`->`0x144011120` (32B) · `0x14006F7F0`->`0x144011600` (16B) · `0x14006FD64`->`0x144011650` (32B) · `0x140070478`->`0x1440116f0` (16B) · `0x140070758`->`0x144011700` (16B) · `0x140071934`->`0x1440118b0` (16B) · `0x1400722DC`->`0x144011b70` (16B) · `0x1400745E8`->`0x144012d30` (16B) · `0x140075620`->`0x144012d90` (16B) · `0x140075790`->`0x144012da0` (32B) · `0x1400761A8`->`0x144012dc0` (32B) · `0x140078C94`->`0x144012de0` (16B) · `0x140079A44`->`0x144013800` (48B) · `0x14007F0E4`->`0x144016200` (16B) · `0x1400801B8`->`0x144016d70` (16B) · `0x140080E90`->`0x144016ef0` (16B) · `0x14008323C`->`0x144018590` (16B) · `0x1400833B0`->`0x1440185a0` (16B) · `0x1400854F4`->`0x1440198a0` (32B) · `0x140085E64`->`0x144019df0` (16B) · `0x140085FDC`->`0x144019e00` (32B) · `0x140086EA8`->`0x14401a1b0` (32B) · `0x140087C30`->`0x14401a200` (16B) · `0x1400897F8`->`0x14401bdd0` (16B) · `0x14008BE2C`->`0x14401ec60` (16B) · `0x14008DAF0`->`0x1440210b0` (16B) · `0x14008DF88`->`0x144021180` (16B) · `0x14008E2A0`->`0x144021190` (16B) · `0x14008E3E0`->`0x1440211a0` (32B) · `0x14008E88C`->`0x144021260` (16B) · `0x14008E964`->`0x144021270` (16B) · `0x1400910A8`->`0x144021900` (16B) · `0x140091464`->`0x144021910` (16B) · `0x1400925BC`->`0x144021ce0` (32B) · `0x1400938EC`->`0x144021df0` (32B) · `0x140093E00`->`0x144021ec0` (16B) · `0x1400940B0`->`0x144021ed0` (16B) · `0x140094FC8`->`0x144022020` (16B) · `0x1400951D4`->`0x144022030` (32B) · `0x140095530`->`0x144022050` (32B) · `0x140095F9C`->`0x144022580` (16B) · `0x1400961C0`->`0x1440225d0` (16B) · `0x14009E658`->`0x144024010` (32B) · `0x14009F3FC`->`0x144024370` (64B) · `0x14009F808`->`0x1440243b0` (16B) · `0x14009FBC4`->`0x144024570` (32B) · `0x1400A0578`->`0x144024a50` (16B) · `0x1400A0668`->`0x144024a60` (16B)
