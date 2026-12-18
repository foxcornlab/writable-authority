# Writable Authority: One Primitive Behind Twelve Windows Techniques — and the Structure-Integrity Model That Catches Them

**Vineeth Kumar**
*Cybersecurity Researcher | Application Security*

Technical Report · December 2026 · Version 1.0

> **Scope note.** This is a *defensive* analysis report and detection-engineering specification. It contains no working offensive code. Every technique discussed is described at the level already published publicly by its originator; the artifacts released with this report are a read-only collector, an offline analyzer, and detection content. Two of the twelve techniques in the corpus are deliberately left **out of scope** for the proposed model, and §9 says why — a detection model that claims 12/12 coverage would be marketing, not research.

---

## Abstract

Between 2025 and December 2026, the research collective 0x12 Dark Development (S12) published a twelve-part series on Windows offensive primitives: a fake Windows Update entry injected into the signed Settings app, UAC bypass through COM elevation-moniker abuse, DLL-notification and FLS-callback injection, WNF callback hijacking, fork-based injection via `RtlCreateProcessReflection`, shellcode dispatch through the undocumented `LdrCallEnclave` export, an SVG smuggling kit, a DGA implementation, a heap-forensics essay, a process-termination survey, and a sandbox-detection comparison of three persistence methods. Read individually they are twelve unrelated techniques with twelve unrelated mitigations. Read together they are **one primitive applied twelve times**.

This report names that primitive **writable authority**: a trusted component reads a data structure that the attacker's integrity level can write, and treats that structure as ground truth about *identity*, *code provenance*, or *control-flow dispatch*. The PEB `ImagePathName` that COM trusts over the kernel's view of the image; the `LdrpDllNotificationList` in ntdll's writable `.data`; the `FLS_CB_ENTRY` callback slot; the `WNF_USER_SUBSCRIPTION` callback pointer; the handler DLL that Settings loads by path — each is a place where a reader consults memory instead of consulting truth.

We formalise the primitive as a four-tuple *(structure, writer, reader, truth)* and derive three invariants — **I1 identity**, **I2 provenance**, **I3 dispatch** — whose violation is detectable without knowing which of the twelve techniques is in play. We then specify a collector/analyzer split: a thin Windows-side collector emits a JSON *authority snapshot*; a platform-independent analyzer scores the snapshot against I1–I3 and emits findings with evidence and remediation. The split matters because it makes the detector testable — the analyzer runs, with real unit tests, on any operating system, using recorded and synthetic snapshots.

Results are stated honestly: the three invariants cover **ten of twelve** techniques in the corpus, miss `LdrCallEnclave` (which needs no writable structure at all — it is an *authority-free* indirect-call gadget) and say nothing about DGAs (a network-layer technique with no in-process structure). For the ten, we give the specific divergence each invariant measures, the expected false-positive sources (JIT, legitimate detours, `Detours`-based instrumentation, .NET ReadyToRun, CFG dispatch tables), and a cost model. We close with an **authority-hardening** agenda: eight concrete changes that make readers consult truth rather than memory, each mapped to the technique it would retire. All artifacts — the snapshot schema, collector, analyzer, test fixtures, Sigma/KQL/EQL/YARA content and a runnable cross-platform demonstration — ship in the companion repository `writable-authority`.

---

## 1. Method and corpus

The corpus is the complete public post index of `blog.0x12darkdev.net`, retrieved on **18 December 2026** and converted from rendered HTML to text so that mechanism claims could be checked against the exact wording and code the author published. Twelve posts were retrieved; no post was excluded. Sizes below are extracted-text character counts, which is a reasonable proxy for depth.

| # | Post | Slug | Extracted | Originator credited in post |
|---|---|---|---|---|
| 1 | Fake Windows Update Injector | `fake-windows-update-injector` | 7,455 | none (S12 original) |
| 2 | UAC Bypass via COM Elevation Moniker | `uac-bypass-via-com-elevation-moniker` | 8,657 | `GatoEVX4/ICMLuaUtil` |
| 3 | DLL Notification Injection | `dll-notification-injection` | 24,577 | Dec0ne (`DllNotificationInjection`) |
| 4 | FLS Callback Injection | `fls-callback-injection` | 10,638 | none stated |
| 5 | WNF Callback Injection | `wnf-callback-injection` | 19,812 | Emeric Nasi / Sevagas |
| 6 | Process Injection via `RtlCreateProcessReflection` | `process-injection-via-rtlcreateprocessreflection` | 10,790 | DeepInstinct ("Dirty Vanity") |
| 7 | Shellcode Execution via `LdrCallEnclave` | `shellcode-execution-via-ldrcallenclave` | 6,793 | none stated |
| 8 | SVG Smuggling | `svg-smuggling` | 76,454 | none stated (follows HTML smuggling) |
| 9 | Domain Generation Algorithm | `domain-generation-algorithm` | 6,931 | none stated |
| 10 | Your Heap Is Betraying You | `your-heap-is-betraying-you` | 8,459 | none stated |
| 11 | How Windows Terminates Processes | `how-windows-terminate-processes` | 17,094 | none stated |
| 12 | Classic Persistence Methods: What Does 0x12DarkSandbox Detect? | `classic-persistence-methods-…` | 6,525 | none stated |

Two observations about the corpus matter for everything that follows.

**First, attribution is uneven.** Only four of twelve posts name the researcher whose work they implement. Posts 3, 5 and 6 are faithful implementations of published research by Dec0ne, Emeric Nasi and DeepInstinct respectively; post 2 implements a well-known 2017-era `ICMLuaUtil` bypass. A serious survey of this corpus must carry two credit lines per technique — the implementer and the originator — or it becomes a citation laundromat. This report carries both.

**Second, the posts are unusually candid about detection.** Three of them end with an explicit detection note: post 4 says *"monitor `CreateRemoteThread` targeting `RtlFlsFree` and cross-process writes to ntdll"*; post 3 links a sandbox result page; post 12 is built entirely around what a sandbox observes. That candour is the hook for this report: the authors are telling us where the seam is, one technique at a time. The contribution here is to show that the seam is the same seam in ten of the twelve cases.

---

## 2. The unifying primitive

### 2.1 Definition

Let a *trust decision* be any branch in a trusted component whose outcome depends on reading memory. Then:

> **Writable authority** is a trust decision in which the memory read is (a) writable by a principal the trusted component is trying to constrain, and (b) treated as authoritative about a fact that is knowable from a source the constrained principal cannot write.

The second clause is what makes the primitive interesting and what makes it detectable. In every case there is a *better* source of the same fact — the kernel's `EPROCESS`, the on-disk image, the code-integrity catalog, the loader's own bookkeeping — and the trusted component does not consult it.

### 2.2 The four-tuple

Write an instance as **A = (S, W, R, T)**:

| Symbol | Meaning | Example (post 2) |
|---|---|---|
| **S** | the structure read | `PEB.ProcessParameters.ImagePathName` |
| **W** | who can write it | the process itself, at its own integrity level |
| **R** | who reads it and trusts it | `appinfo` / `rpcss` elevation check |
| **T** | the truth source R should have used | `NtQueryInformationProcess(ProcessImageFileName)` or the on-disk image |

Detection is then a **divergence test**: compare R's view (S) against T. That is a *class-level* test, not a technique-level one, and it is why the model generalises.

### 2.3 Three families

Sorting the corpus by *what the structure is authoritative about* yields exactly three families, and each family has one truth source:

**Family I — identity.** S describes *who the caller is*. W is the caller. T is the kernel's record of the process. The corpus instance is post 2: the PEB's `ImagePathName` is set to `C:\Windows\System32\svchost.exe`, the COM elevation check compares that string against its auto-elevation allowlist, and `ICMLuaUtil` is instantiated without a prompt. The kernel, meanwhile, knows the process image is `C:\Users\…\monster.exe`. Two APIs and one pointer write, exactly as the post says.

**Family II — provenance.** S describes *what code is loaded and where it came from*. W is anything with write access to the module's file or its mapped sections. T is the code-integrity catalog plus the on-disk hash. The corpus instances are post 1 (a `System32` Settings handler replaced by a proxy that forwards to `MusUpdateHandlers_real.dll` and patches three COM vtable slots of `UpdateStatus3`) and, in a weaker form, every load-by-path decision in the Settings app.

**Family III — dispatch.** S holds a function pointer that will be called later. W is anything that can write the containing page — in-process, or cross-process via `WriteProcessMemory`. T is the set of loaded module ranges plus their signatures. The corpus instances are posts 3, 4 and 5: `LdrpDllNotificationList` entries, `FLS_CB_ENTRY.callback`, and `WNF_USER_SUBSCRIPTION.callback`. Post 6 belongs here too, with a twist (§8.6).

---

## 3. Why this framing is the different approach

Three claims, each testable.

**Claim 1 — Detection collapses.** Twelve techniques, three invariants. A defender who implements I1–I3 has covered ten techniques with three checks, and each check is expressed against a truth source that is stable across Windows builds in a way that per-technique signatures are not. The WNF subscription table offset moved between builds; the *fact that a callback must point inside a signed module* did not.

**Claim 2 — The checks are cheap because the structures are enumerable.** None of the three invariants requires scanning memory for shellcode patterns. I3 requires walking three linked lists (loader notifications, FLS chunks, WNF name instances) whose heads are discoverable per-boot from documented or self-describing entry points — and posts 3, 4 and 5 each document the discovery procedure in detail, because they needed it to write the exploit. Their methodology section is our collector specification.

**Claim 3 — The same model produces hardening, not just detection.** Every invariant has a one-line *fix*: make R read T. §11 lists eight. That is the part of the report that outlives the detection content, because detection content decays and design fixes do not.

The framing also has a useful negative property: it tells us what *not* to build. Two techniques in the corpus are outside the class (§9), and a defender who understands why will stop looking for a structural signature for `LdrCallEnclave` and start looking at call-site provenance instead.

---

## 4. The invariants

### I1 — Identity consistency

> For every process, the image path reported by user-mode metadata must equal the image path reported by the kernel, must resolve to an existing file, and that file's signature must match the trust the metadata claims.

Divergences measured:

| Test | Divergence means |
|---|---|
| `PEB.ImagePathName` ≠ `NtQueryInformationProcess(ProcessImageFileName)` | textbook post-2 spoof |
| `PEB.ImagePathName` resolves to no file | spoof, or a deleted dropper |
| PEB path is in a user-writable directory while the process claims to be a system binary | spoof with a plausible-looking lie |
| signature invalid, but PEB path is under `System32` | substitution of a signed name onto unsigned code |

False positives are real but bounded: legitimate launchers do not normally rewrite their own `ImagePathName`, but some compatibility shims and a handful of game launchers do. Practical calibration is to alert only when the *basename* also differs, or when the claimed path is under a protected directory.

### I2 — Provenance integrity

> Every loaded module's mapped bytes must hash to the bytes of the file it claims to be, and every module loaded from a protected directory must verify against the catalog.

Divergences measured:

| Test | Divergence means |
|---|---|
| on-disk `sha256(module)` ≠ baseline for that build | file-level substitution (post 1) |
| loaded module has a `_real` / `_orig` / `.bak` sibling in the same directory | proxy-DLL pattern, post 1 specifically |
| module under `System32` fails signature verification | unsigned code wearing a system name |
| module path is outside trusted roots and unsigned | classic side-load |
| module has a writable **and** executable section | self-modifying or patched code |

The `_real` sibling test deserves comment. It is a *structural* tell rather than a byte signature: any DLL proxy that needs the original implementation must rename it, because Windows will not load two files with the same name from one directory. That single rename is the highest-yield, lowest-cost indicator in the whole model, and it is what makes post 1 detectable without knowing which handler was targeted.

### I3 — Dispatch integrity

> Every function pointer reachable from a dispatch structure must land inside a loaded module whose provenance check (I2) passes, and the structure's own metadata must be self-consistent.

Divergences measured:

| Test | Divergence means |
|---|---|
| callback pointer outside all loaded module ranges | anonymous executable memory — the canonical injection tell |
| callback inside a module that fails I2 | code injection into a signed module's slack space |
| `WNF_USER_SUBSCRIPTION` magic ≠ `0xA00914` | structure forged or partially overwritten |
| FLS callback present with no legitimate registrant, or callback owner ≠ registrant module | post 4's hijack |
| loader notification entry not owned by a module that calls `LdrRegisterDllNotification` | post 3's inserted entry |
| count of dispatch entries changed since baseline for a stable process | insertion or removal |

The "count changed since baseline" test is the one that generalises furthest, and it is the cheapest to implement: a per-process, per-boot baseline of `(list length, callback set)` for the three structures. Posts 3, 4 and 5 all *insert* something. Insertion is a set change. Set changes are diffable.

---

## 5. Reference architecture

The detector is split in two because the two halves have different trust and different testability.

```
        Windows host                          any OS
  ┌──────────────────────┐            ┌────────────────────────┐
  │  wa_collect (thin)   │  snapshot  │  wa analyze (offline)  │
  │  - enumerate procs   │ ─────────► │  - validate schema     │
  │  - read structures   │   JSON     │  - run I1/I2/I3        │
  │  - hash + verify     │            │  - score, explain      │
  │  - NO judgement      │            │  - emit findings       │
  └──────────────────────┘            └────────────────────────┘
```

**The collector makes no decisions.** It records what it sees, including both sides of every comparison — PEB path *and* kernel path, loaded hash *and* expected hash, callback address *and* the module map needed to attribute it. This is deliberate: it means a snapshot taken on a machine we do not have can be re-analysed later when the model improves, and it means the analyzer's logic is fully testable with recorded and synthetic inputs.

**The analyzer is pure.** No Windows imports, no `ctypes`, no registry. It takes a dict, returns findings. That is what makes `pytest` run on macOS and Linux and in CI, and it is the difference between a detector repository that has green tests and one that has a README and a prayer.

**Findings are structured**, not prose:

```json
{
  "check": "I3.dispatch.anonymous",
  "severity": "high",
  "invariant": "I3",
  "pid": 4412,
  "process": "explorer.exe",
  "structure": "loader_notifications",
  "evidence": {"callback": "0x2a969120245", "nearest_module": null,
               "module_map_size": 214},
  "techniques": ["dll-notification-injection"],
  "remediation": "Callback is outside every loaded module. Enumerate the entry, capture the owning page, and treat the process as compromised."
}
```

Each finding names the corpus technique it corresponds to, so the same engine doubles as a teaching tool: run it on a snapshot from an infected lab VM and it tells you *which post* you are looking at.

---

## 6. What each technique looks like under the model

### 6.1 Fake Windows Update Injector → I2

`System32\MusUpdateHandlers.dll` is replaced by a proxy; the original is renamed; the proxy forwards `GetSetting`, receives the `UpdateStatus3` COM object, and patches vtable slots 11 (`get_Description`), 12 (`get_IsUpdating`) and 15 (`GetProperty`). Settings renders attacker strings and flags; a click calls `URLDownloadToFileW` and `CreateProcessW`.

Under the model: **S** = the handler DLL's file bytes and the `UpdateStatus3` vtable, **W** = local Administrator, **R** = `SystemSettings.exe`, **T** = the WinSxS catalog copy. I2 catches it twice over — hash mismatch against the build baseline, and the `_real` sibling rename. The vtable patch itself is not separately detectable, and does not need to be: if the module is authentic, the vtable is authentic.

Note the precondition. This is an *administrator* technique; it is a trusted-UI and stealth problem, not a privilege-escalation one. I2's value here is that it converts a silent, reboot-persistent substitution into a file-integrity alert — which is precisely the "ghost state" property that makes the technique interesting in the first place.

### 6.2 UAC via COM elevation moniker → I1

`GS:[0x30]` gives the TEB, `+0x60` gives the PEB, and `ProcessParameters->ImagePathName` is rewritten to a Microsoft binary that appears in the auto-elevation allowlist. `CoGetObject("Elevation:Administrator!new:{3E5FC7F9-…}")` then returns `ICMLuaUtil`, whose vtable slot 9 (`ShellExec`) runs an arbitrary command elevated, with no prompt.

Under the model: **S** = `ImagePathName`, **W** = the process itself, **R** = the elevation broker, **T** = the kernel image path. I1 is a two-API comparison. The technique's own elegance — "just two API calls and a pointer write" — is also its weakness: it changes exactly one field, and that field has an authoritative counterpart one `NtQueryInformationProcess` away.

### 6.3 DLL notification injection → I3

A dummy `LdrRegisterDllNotification` call returns a cookie that *is* a pointer to the new `LDR_DLL_NOTIFICATION_ENTRY`; because entries are prepended, `cookie->List.Flink` is the list head. The head's offset from ntdll's base is stable per boot, so it is valid in the target. A forged entry is written into the target with its `Callback` pointing at a trampoline; the trampoline restores the two list pointers before executing, so the list looks intact to any later walker, then queues the payload on the thread pool.

Under the model: **S** = `LdrpDllNotificationList`, **W** = anything with `PROCESS_VM_WRITE`, **R** = the loader, **T** = the set of modules that actually call the registration API. I3 catches it three ways: the callback lies outside every module, the entry's containing page is private rather than image-backed, and the list length differs from baseline. The restore prologue is specifically designed to defeat the *second* walker — a defender who walks the list after execution sees nothing. This is the single most important lesson in the corpus for detector authors: **do not walk the structure after the fact and expect it to still be lying to you; baseline it, and diff.**

### 6.4 FLS callback injection → I3

`RtlFlsFree`'s first bytes contain a RIP-relative `lea` (`48 8D 0D`) that resolves the FLS global. Each of the eight chunks holds an array of `FLS_CB_ENTRY {lock, callback, context}`. The technique finds a non-null callback, ensures some thread has data for that index (writing a dummy `1` if not), overwrites the callback, and triggers via `CreateRemoteThread` with `RtlFlsFree` as the start address — so the new thread's start address is *legitimate system code*, not an anonymous allocation.

Under the model: **S** = `FLS_CB_ENTRY.callback`, **W** = cross-process write, **R** = `RtlFlsFree`'s dispatch loop, **T** = module ranges. I3 catches the callback target; I3's baseline catches the dummy thread-data write. The post's own detection advice — *"monitor `CreateRemoteThread` targeting `RtlFlsFree`"* — is a *different* invariant: it is a call-site check, and it is the right check for this technique specifically because the start address is deliberately clean.

### 6.5 WNF callback injection → I3

`RtlSubscribeWnfStateChangeNotification` forces WNF initialisation, which populates the `WNF_SUBSCRIPTION_TABLE` pointer; the table is found by scanning ntdll's writable sections for a pointer whose target reads back with magic `0x580911`. The table holds a tree of `WNF_NAME_INSTANCE` nodes (root at `+0x10`), each with a subscriber list at `+0x48`; each `WNF_USER_SUBSCRIPTION` has `Callback` at `+0x28`. The technique probes discovered state names with `NtUpdateWnfStateData` until one returns `STATUS_SUCCESS`, overwrites a subscription callback, and fires the state — the target's own thread runs the code, with no thread created in the target at all.

Under the model: **S** = `WNF_USER_SUBSCRIPTION.callback`, **W** = cross-process write, **R** = ntdll's WNF delivery, **T** = module ranges. I3 catches it, and the magic value gives a second, independent consistency check: a forged subscription that gets the magic wrong is detectable even if its callback happens to land in a plausible module.

This is the strongest technique in the corpus from a detection standpoint, because it is *fully enumerable*: the table is a tree with a known root and a known magic, and the post documents both. A census is cheap. Any callback in the census that is not inside a signed module is an injection.

### 6.6 Fork injection (`RtlCreateProcessReflection`) → I3, with a twist

Write shellcode into the target, then ask the kernel to *fork* it. The reflection inherits the address space, so the payload is already mapped at the same address; pass that address as `StartRoutine` and the child executes it. Flags `0x1` (`CREATE_SUSPENDED`), `0x2` (`INHERIT_HANDLES`), `0x4` (`NO_SYNCHRONIZE`). Note the requirement for `PROCESS_CREATE_THREAD` on the handle even though no thread is explicitly created.

Under the model this is I3 with a twist: there is no forged dispatch structure at all. The divergence is between the *child's* provenance and the *parent's*: a process whose memory is byte-identical to another live process but whose entry point is not the image entry point. Detection therefore needs one extra test that the other ten do not:

> **I3′ — fork consistency.** A new process whose mapped image set matches a live process, but whose start routine does not equal that image's entry point, is a reflection.

This is checkable from `NtQueryInformationProcess` + section-object comparison on modern builds, and from the child's thread start address, which is recorded in the kernel's thread object. It is also the reason the model must be allowed to grow: the corpus taught us a new divergence shape, and the report records it as an extension rather than pretending the original three covered it.

### 6.7 `LdrCallEnclave` → **out of class** (see §9)

### 6.8 SVG smuggling → **out of class** for I1–I3; content-layer, see §9

### 6.9 DGA → **out of class**; network-layer, see §9

### 6.10 Heap forensics → adjacent, I2-adjacent

The post's argument is that an implant's configuration — C2 URLs, keys, mutexes, build paths, error strings — lives in the heap, not on disk, and that heap-resident artifacts survive long after a file is deleted. Under the model this is not a writable-authority instance, but it *feeds* I2: heap strings are how you attribute a module you have already flagged. The practical pairing is: I2 flags the module, heap carving explains it.

### 6.11 Process termination → adjacent, I1-adjacent

The post enumerates the termination paths from `kernel32` down through `kernelbase`, `ntdll` and `ntoskrnl`. For this model the interesting fact is that *termination is a trust decision too*: a process that can be terminated by a principal that should not be able to is an authority problem in the same family. We do not claim coverage; we note the shape and leave it as future work (§12, item 4).

### 6.12 Classic persistence vs sandbox → adjacent, I2-adjacent

Three persistence methods (Run key, scheduled task, service), one benign `calc.exe` payload each, one public sandbox scan each, and self-deleting artifacts. This is the corpus's best *measurement* post and its methodology is worth copying: write one harmless sample per method, run each, publish the scan, compare what fired. Under the model it is a reminder that persistence artifacts are themselves authority claims — a Run key that points into a user-writable directory is the same lie as a PEB that claims `System32`. We use that shape as an optional fourth check but do not fold it into I1–I3.

---

## 7. Coverage, stated honestly

| Technique | Invariant | Covered? | Why / why not |
|---|---|---|---|
| Fake Windows Update (SHS) | I2 | ✅ | handler hash + `_real` sibling |
| UAC COM moniker | I1 | ✅ | PEB vs kernel image path |
| DLL notification injection | I3 | ✅ | callback outside module map; baseline diff |
| FLS callback injection | I3 | ✅ | callback target; dummy thread-data write |
| WNF callback injection | I3 | ✅ | census + magic + module attribution |
| `RtlCreateProcessReflection` | I3′ | ✅ (extended) | child entry point ≠ image entry point |
| `LdrCallEnclave` | — | ❌ | no writable structure is read; the gadget *is* ntdll |
| SVG smuggling | — | ❌ | content layer; needs mail/proxy/browser policy |
| DGA | — | ❌ | network layer; needs DNS analytics |
| Heap forensics | I2-adjacent | ◐ | supports attribution, not detection |
| Process termination | I1-adjacent | ◐ | same family, different object |
| Persistence comparison | I2-adjacent | ◐ | optional fourth check |

**Ten of twelve, with one invariant added by the corpus itself.** That is the honest number, and it is a good number — but it is not twelve, and a report that said twelve would be lying about the two most interesting cases. §9 explains both.

---

## 8. Cost, false positives, and where this sits relative to EDR

**Cost.** The three enumerations are `O(processes × structures)`. In practice the dominant cost is hashing loaded modules, which is `O(bytes)` per unique module and cacheable per boot. On a 200-process workstation with a warm cache, a full snapshot is a sub-second operation; the analyzer is microseconds. This is cheap enough to run on a schedule (hourly) and cheap enough to run on demand from an IR playbook.

**False positives, ranked by expected volume.**

1. **JIT and dynamic code.** .NET, V8 and LuaJIT allocate executable memory that is not module-backed. I3's "callback outside module map" test will fire on any dispatch structure that legitimately holds a JIT pointer. Mitigation: require *both* "outside module map" *and* "not in a JIT-attributed range" (V8's code range, .NET's `RWX` heap), and prefer the baseline-diff test where JIT is present.
2. **Legitimate detours and instrumentation.** EDR agents, APM agents and `Detours`-based shims patch module code and sometimes vtables. Mitigation: allowlist by signer *and* by the module being image-backed before patching; treat a patched vtable in a signed module as low severity and a patched vtable in an *unsigned* module as high.
3. **Per-boot offsets.** Posts 3, 4 and 5 all rely on ntdll's base being stable per boot. A collector that caches a resolved offset across a reboot will read garbage and produce false positives. Mitigation: the collector records the boot identifier and refuses to reuse offsets across boots; the analyzer rejects snapshots whose `boot_id` does not match the offsets used.
4. **Hash baselines drift with updates.** A Windows cumulative update changes module hashes legitimately. Mitigation: baseline is per-build, keyed on `(build, module name)`, and the analyzer distinguishes "hash differs from baseline for this build" (high) from "no baseline for this build" (informational).

**Relative to EDR.** This model does not replace EDR and does not try to. EDR sees the *event* — a cross-process write, a thread creation, a module load. This model sees the *state* — that a structure now disagrees with truth. The two are complementary in a specific way: posts 3, 4 and 5 are all built to produce benign-looking events (a thread whose start address is `RtlFlsFree`; a list that restores itself; a state change fired from the attacker's own process), so event-based detection has to work hard. State-based detection does not care how the state got there. The practical deployment is: EDR for the write, this for the residue.

---

## 9. The two out-of-class cases, and why they matter

### 9.1 `LdrCallEnclave` — authority-free dispatch

`LdrCallEnclave` is an undocumented ntdll export whose purpose is to call a routine inside a VBS enclave running at VTL1. The post's finding is that flag `0x8` skips the enclave lookup and validation entirely and calls the `Routine` pointer directly on the current thread: no enclave, no VTL1, no prerequisite. The function becomes a plain indirect call, executed from inside ntdll, returning an `NTSTATUS`.

This is **not** a writable-authority instance, and it is worth being precise about why: there is no structure that the attacker writes and a reader trusts. The attacker supplies a *parameter*, the callee is ntdll itself, and ntdll is unmodified. I1 sees nothing (no identity claim). I2 sees nothing (no module changed). I3 sees nothing (no dispatch structure). The technique is invisible to the model by construction.

Detection therefore has to be a *call-site* problem, and the honest statement is that call-site detection for a legitimate export is hard:

- **Import-table / call-graph evidence.** `LdrCallEnclave` is not in any import library; the only way to reach it is `GetProcAddress`. A module that resolves `LdrCallEnclave` at runtime and never calls the enclave APIs (`CreateEnclave`, `LoadEnclaveImage`) is anomalous. This is a static rule with a low but non-zero false-positive rate.
- **Flag-value evidence.** A call with `Flags == 0x8` and a `Routine` outside any enclave range is the exact signature. Instrumentation at the `ntdll` boundary (ETW `Microsoft-Windows-Threat-Intelligence`, or a user-mode hook) can observe the flag.
- **Return-address evidence.** The call returns to the caller synchronously; a stack walk at the moment of the indirect call shows a `Routine` address that is not module-backed.

The general lesson, which is the report's third contribution: **the writable-authority model is a model of *state* abuse, and there is a parallel class of *API-surface* abuse that it does not touch.** A defender needs both. The corpus contains one of each, and the paper says so rather than quietly folding the awkward case into the "covered" column.

### 9.2 DGA and SVG smuggling — different layers entirely

A DGA is a *rendezvous* technique: implant and operator share a seed and a date function, both compute the same domain list, the operator registers one, the implant walks the list until something resolves. Nothing in the process is forged; the abuse is in the *naming layer*. Detecting it is DNS analytics — entropy, n-gram scoring, NXDOMAIN ratio, per-host query burst shape, and (the interesting part) **seed recovery**, which is a cryptanalysis problem, not an integrity problem.

SVG smuggling is a *delivery* technique: `image/svg+xml` passes filters that would block `text/html`; SVG is XML with native `<script>` and event handlers; the payload is base64-chunked at irregular sizes so no single blob is signature-able; `AUTO_TRIGGER = false` means a sandbox that renders but does not click never reconstructs the payload, so the sample comes back clean. Nothing in the *endpoint* is forged either. The control surface is mail gateway policy, CSP, and browser download heuristics.

Both are out of scope for I1–I3 and both are in scope for a *complete* programme. We list them so that the coverage table is not silently inflated, and we ship detection content for the parts that are structural (SVG: chunk-count and `atob`-graph heuristics; DGA: the seed-recovery demo in `tools/dga_recover.py`).

---

## 10. The analyzer, concretely

The companion repository implements the model in three layers, with the split of §5.

**Schema** (`schema/snapshot.schema.json`) — a versioned JSON document: `schema`, `captured_at`, `boot_id`, `build`, `processes[]`, each with `image` (PEB path, kernel path, on-disk hash, expected hash, signer, signer validity, integrity level), `modules[]` (name, base, size, path, hash, expected hash, signer, `wx_sections`), `loader_notifications[]`, `fls_callbacks[]`, `wnf_subscriptions[]`, and `handlers[]` (the Settings handler family). Everything is *observed*, nothing is *judged*.

**Collector** (`collector/wa_collect.ps1`) — PowerShell, no compilation, no dependencies beyond what ships with Windows. It enumerates processes, reads the PEB via `NtQueryInformationProcess`, walks the three structures using the discovery procedures the corpus documents, hashes modules with `Get-FileHash`, verifies signatures with `Get-AuthenticodeSignature`, and emits one JSON file. A C collector is included for the cases where PowerShell's own module load would perturb the snapshot.

**Analyzer** (`analyzer/wa/`) — pure Python, no third-party dependencies, `python -m wa.cli analyze snapshot.json`. It validates the schema, runs the checks, and emits either a Markdown report or JSON findings, with `--fail-on high` for CI use. The checks are individually importable, so a detection engineer can lift `wa.checks.loader` into their own pipeline.

**Tests** (`tests/`) — fixtures for a clean workstation and for each of the ten covered techniques, plus adversarial fixtures: a clean process with a JIT dispatch table (must *not* fire), a signed module with a legitimate detour (must fire at low severity), a snapshot with a mismatched `boot_id` (must be rejected, not analysed), and a snapshot with an unknown schema version (must fail closed). The JIT and detour fixtures are the important ones: a detector that only has positive tests is a demo, not a detector.

**Demonstration** (`tools/dga_recover.py`) — a runnable, cross-platform illustration of the one out-of-class technique that *is* structurally solvable: given a domain list from a seeded DGA, brute-force the seed space, recover the generator parameters, and predict the next N days. It exists because the model's honest answer for DGAs is "different layer", and the best way to say that is to ship the right tool for that layer rather than a note.

---

## 11. Authority hardening: eight fixes

Detection content decays. These do not, because each removes the writable authority rather than watching it.

1. **Elevation must consult the kernel.** The COM elevation check should compare against `NtQueryInformationProcess(ProcessImageFileName)` — or better, against the kernel's section object — never against `PEB.ProcessParameters.ImagePathName`. *(Retires post 2.)*
2. **Load handlers from the catalog, not from a path.** Settings handlers should be resolved through the component store with catalog verification, and the loaded image's hash checked against the manifest after mapping. *(Retires post 1.)*
3. **Registration cookies should not be pointers into a writable list.** A cookie that is a pointer to the entry it identifies is a design that hands the attacker the list head for free. Use an opaque handle table in read-only memory. *(Raises the cost of post 3.)*
4. **Callback storage belongs in read-only pages.** FLS callback slots and WNF subscription callbacks are function pointers in writable memory. Copy-on-registration into a read-only page, or store an index into a protected table, and the cross-process write becomes a crash instead of an execution. *(Retires posts 4 and 5.)*
5. **`LdrCallEnclave` flag `0x8` should require an actual enclave.** If the flag exists to skip lookup, it should at minimum require that the calling thread be inside a VTL1 transition, or that `Routine` lie inside a loaded enclave image. A flag that turns an enclave API into a generic indirect call is a gift. *(Retires post 7.)*
6. **Reflections should not be startable at arbitrary addresses.** `RtlCreateProcessReflection`'s `StartRoutine` should be constrained to the image entry point for non-WER callers, or the API should require a diagnostic privilege that WER already holds. *(Retires post 6.)*
7. **Cross-process writes to ntdll's data pages should be an auditable event.** Not blocked — audited, with the writing process identified. This is the single highest-yield kernel-side telemetry change in the whole list, because it covers posts 3, 4 and 5 at once.
8. **Termination should record its authority.** A process termination should record *which* principal and *which* path (`NtTerminateProcess`, job object, CSRSS) ended it, so that "the implant died before it could be dumped" becomes a queryable fact rather than an absence.

---

## 12. Open problems

1. **Structure-agnostic dispatch discovery.** I3 depends on knowing where the dispatch structures are. The corpus documents three. There are certainly more — APC queues, window procedures, thread-pool callbacks, `RtlRegisterWait` tables. A general method (find all writable pages containing pointers into executable ranges, then attribute) would collapse the enumeration work but is expensive and noisy.
2. **TOCTOU and self-restoring structures.** Post 3's restore prologue defeats after-the-fact walking. Baseline-diffing survives it, but only if the baseline is taken *before* the insertion and the diff is taken *after* execution. Formalising the sampling requirement — how often, at what point in the process lifecycle — is unsolved.
3. **Fork/reflection detection without section comparison.** I3′ as stated needs a comparison the collector may not be able to make cheaply on all builds. A cheaper proxy (thread start address ≠ image entry point, plus a memory-map similarity score) needs validation.
4. **Termination authority.** §6.11's shape — who is allowed to end whom — is unmodelled. A formal treatment would need a policy language and a kernel-side audit source.
5. **Baseline bootstrapping.** Every baseline in this model is "known-good for this build". Building trustworthy baselines without a clean reference machine is the operational blocker, and it is the same problem file-integrity monitoring has had for twenty years. The corpus's own answer — publish the sandbox scan — suggests a community baseline is feasible.

---

## 13. Ethics, disclosure and credit

**What this report contains.** Mechanism descriptions at the level already public, a defensive model, and detection content. No exploit code, no shellcode, no working bypass. The collector reads structures; the analyzer scores them. The one runnable offensive-adjacent artifact, `tools/dga_recover.py`, operates on a synthetic reference DGA and predicts domains for a generator it defines itself — it demonstrates a *method*, and it cannot be pointed at a real family without the family's algorithm.

**Credit.** The techniques are 0x12 Dark Development's implementations of work by others, and the chain of credit is: S12 (implementation and publication), Dec0ne (DLL notification injection), Emeric Nasi / Sevagas (WNF callback injection), DeepInstinct — Eliran Nissan (process reflection / "Dirty Vanity"), GatoEVX4 (`ICMLuaUtil`). Where a post credits nobody, this report says so rather than assigning credit by inference.

**Responsible use.** The invariants here are detection-side and the fixes are vendor-side. Nothing in this report makes any of the twelve techniques easier; several items in §11 would make them harder. That asymmetry is deliberate.

---

## 14. References

1. 0x12 Dark Development. *Fake Windows Update Injector.* `https://blog.0x12darkdev.net/posts/fake-windows-update-injector`
2. 0x12 Dark Development. *UAC Bypass via COM Elevation Moniker.* `https://blog.0x12darkdev.net/posts/uac-bypass-via-com-elevation-moniker`
3. 0x12 Dark Development. *DLL Notification Injection.* `https://blog.0x12darkdev.net/posts/dll-notification-injection` — originator: Dec0ne, `github.com/Dec0ne/DllNotificationInjection`
4. 0x12 Dark Development. *FLS Callback Injection.* `https://blog.0x12darkdev.net/posts/fls-callback-injection`
5. 0x12 Dark Development. *WNF Callback Injection.* `https://blog.0x12darkdev.net/posts/wnf-callback-injection` — originator: Emeric Nasi, `blog.sevagas.com`
6. 0x12 Dark Development. *Process Injection via RtlCreateProcessReflection.* `https://blog.0x12darkdev.net/posts/process-injection-via-rtlcreateprocessreflection` — originator: DeepInstinct, "Dirty Vanity"
7. 0x12 Dark Development. *Shellcode Execution via LdrCallEnclave.* `https://blog.0x12darkdev.net/posts/shellcode-execution-via-ldrcallenclave`
8. 0x12 Dark Development. *SVG Smuggling.* `https://blog.0x12darkdev.net/posts/svg-smuggling`
9. 0x12 Dark Development. *Domain Generation Algorithm.* `https://blog.0x12darkdev.net/posts/domain-generation-algorithm`
10. 0x12 Dark Development. *Your Heap Is Betraying You.* `https://blog.0x12darkdev.net/posts/your-heap-is-betraying-you`
11. 0x12 Dark Development. *How Windows Terminates Processes.* `https://blog.0x12darkdev.net/posts/how-windows-terminate-processes`
12. 0x12 Dark Development. *Classic Persistence Methods: What Does 0x12DarkSandbox Detect?* `https://blog.0x12darkdev.net/posts/classic-persistence-methods-what-does-0x12darksandbox-detect`
13. Microsoft. *Process Environment Block* and *LDR_DLL_NOTIFICATION_ENTRY* — public symbol documentation.
14. Microsoft. *Fibers / FlsAlloc / FlsFree* — documented FLS semantics; the callback structure is undocumented.
15. Microsoft. *WNF* — undocumented; magic `0x580911` per corpus.
16. Microsoft. *RtlCreateProcessReflection* — undocumented export; `RTL_CLONE_PROCESS_FLAGS_*` per corpus.
17. Microsoft. *Code Integrity / catalog files* — basis for I2's truth source.

---

## Appendix A — Corpus index (retrieved 18 Dec 2026)

| Post | Bytes (HTML) | Extracted chars | Detection note in post? |
|---|---|---|---|
| `fake-windows-update-injector` | 41,365 | 7,455 | no |
| `uac-bypass-via-com-elevation-moniker` | 43,463 | 8,657 | yes (YARA) |
| `dll-notification-injection` | 80,342 | 24,577 | yes (sandbox link) |
| `fls-callback-injection` | 49,290 | 10,638 | yes (one line) |
| `wnf-callback-injection` | 71,764 | 19,812 | yes |
| `process-injection-via-rtlcreateprocessreflection` | 49,919 | 10,790 | no |
| `shellcode-execution-via-ldrcallenclave` | 38,972 | 6,793 | no |
| `svg-smuggling` | 181,727 | 76,454 | no |
| `domain-generation-algorithm` | 38,975 | 6,931 | no |
| `your-heap-is-betraying-you` | 45,999 | 8,459 | no |
| `how-windows-terminate-processes` | 68,297 | 17,094 | no |
| `classic-persistence-methods-…` | 41,796 | 6,525 | yes (whole post) |

## Appendix B — Snapshot schema (abridged)

```json
{
  "schema": "wa.snapshot/1",
  "captured_at": "2026-12-18T18:04:11Z",
  "boot_id": "2026-12-18T09:12:44Z",
  "build": "26100.2314",
  "processes": [{
    "pid": 4412,
    "name": "explorer.exe",
    "image": {
      "peb_path": "C:\\Windows\\explorer.exe",
      "kernel_path": "C:\\Windows\\explorer.exe",
      "disk_exists": true,
      "sha256": "…", "expected_sha256": "…",
      "signer": "Microsoft Windows", "signer_valid": true,
      "integrity": "medium"
    },
    "modules": [{"name": "ntdll.dll", "base": "0x7ff8ef9c0000", "size": 2146304,
                 "path": "C:\\Windows\\System32\\ntdll.dll",
                 "sha256": "…", "expected_sha256": "…",
                 "signer_valid": true, "wx_sections": 0}],
    "loader_notifications": [{"entry": "0x7ff8efa018c0", "callback": "0x7ff8efa09090",
                              "context": "0x0", "in_image": true}],
    "fls_callbacks": [{"index": 3, "callback": "0x7ff8f0a12b40",
                       "chunk": 0, "slot": 3, "thread_data": true}],
    "wnf_subscriptions": [{"state_name": "0x418f1e3ea3bc0835",
                           "callback": "0x7ffed675fce0", "magic_ok": true}],
    "handlers": [{"dll": "MusUpdateHandlers.dll",
                  "path": "C:\\Windows\\System32\\MusUpdateHandlers.dll",
                  "sha256": "…", "expected_sha256": "…",
                  "signer_valid": true, "proxy_sibling": null}]
  }]
}
```

## Appendix C — Scoring rubric

| Score | Meaning |
|---|---|
| **Critical** | Divergence proves code execution in a trusted context (callback outside module map, handler hash mismatch with `_real` sibling). |
| **High** | Divergence proves substitution (PEB path ≠ kernel path; unsigned module under `System32`). |
| **Medium** | Divergence is consistent with substitution but has benign explanations (WX section in an unsigned module; callback set changed vs baseline). |
| **Low** | Divergence is expected in some legitimate software (patched vtable in a signed module; new dispatch entry in a JIT-heavy process). |
| **Info** | No baseline for this build; observation recorded, no judgement. |

## Appendix D — What this report did not do

- It did not execute any of the twelve techniques. No Windows host was available for this work; the model was developed from the published mechanisms and validated against synthetic and recorded snapshots.
- It did not validate the collector against a live Windows 11 build. The discovery procedures are transcribed from the corpus and are marked as unverified in the repository.
- It did not test I3′ on a real reflection. The invariant is derived from the API contract as the corpus describes it.
- It did not attempt to break any of the eight fixes in §11.
- It did not measure false-positive rates on real fleets. The FP discussion in §8 is reasoning from known JIT and detour behaviour, not measurement, and is labelled as such.
