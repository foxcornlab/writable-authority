# Technique atlas — the twelve S12 posts under the writable-authority model

Twelve posts from `blog.0x12darkdev.net`, retrieved 18 December 2026. For each: what the
mechanism is, originator credited in the post, which invariant it violates (if any), and
the "different approach" — what a defender should build instead of a per-technique
signature. Full argument in [`01-writable-authority.md`](01-writable-authority.md).

Summary: **10 of 12** are instances of writable authority (I1/I2/I3 + the I3′ extension).
Two are not, and are labelled out of class.

| # | Post | Invariant | Status |
|---|---|---|---|
| 1 | Fake Windows Update Injector | I2 provenance | covered |
| 2 | UAC Bypass via COM Elevation Moniker | I1 identity | covered |
| 3 | DLL Notification Injection | I3 dispatch | covered |
| 4 | FLS Callback Injection | I3 dispatch | covered |
| 5 | WNF Callback Injection | I3 dispatch | covered |
| 6 | Process Injection via `RtlCreateProcessReflection` | I3′ fork | covered (extended) |
| 7 | Shellcode Execution via `LdrCallEnclave` | — | out of class (authority-free) |
| 8 | SVG Smuggling | — | out of class (content layer) |
| 9 | Domain Generation Algorithm | — | out of class (network layer) |
| 10 | Your Heap Is Betraying You | I2-adjacent | supporting |
| 11 | How Windows Terminates Processes | I1-adjacent | future work |
| 12 | Classic Persistence Methods vs 0x12DarkSandbox | I2-adjacent | optional check |

---

## 1. Fake Windows Update Injector — I2

`System32\MusUpdateHandlers.dll` is replaced by a proxy; the original is kept as a sibling
(`_real`). The proxy forwards `GetSetting`, receives the `UpdateStatus3` COM object, and
patches vtable slots 11 (`get_Description`), 12 (`get_IsUpdating`), 15 (`GetProperty`).
Signed `SystemSettings.exe` renders attacker strings and an `Install Update` button; the
click runs `URLDownloadToFileW` + `CreateProcessW`.

- **Originator:** none credited in the post (S12 implementation).
- **Model:** S = handler DLL bytes and `UpdateStatus3` vtable; W = Administrator; R =
  `SystemSettings.exe`; T = WinSxS catalog copy.
- **Different approach:** do not hunt for strings or the vtable patch. Hunt the *rename*:
  a same-directory `*_real` / `*_orig` sibling is structural, cheap, and specific. Pair it
  with a build-keyed hash set for `System32\*Handlers*.dll` and an unsigned image-load
  alert. The vtable patch needs no separate detection if the module is authentic.
- **Detection artifacts:** YARA `wa_handler_proxy_forward.yar`; Sigma
  `wa_handler_proxy_sibling_file.yml`, `wa_handler_unsigned_system_imageload.yml`; KQL
  queries 1–2; analyzer checks `I2.provenance.handler_*`.

## 2. UAC Bypass via COM Elevation Moniker — I1

The process overwrites `PEB.ProcessParameters.ImagePathName` with a Microsoft binary name
(`GS:[0x30]` → TEB, `+0x60` → PEB). With a trusted image path in place and the
`HKCU\Software\Classes\CLSID\{3E5FC7F9-…}\Elevation\Enabled = 1` key set, `CoGetObject`
with `Elevation:Administrator!new:{3E5FC7F9-…}` returns `ICMLuaUtil` in an elevated
surrogate without a prompt; vtable slot 9 runs the command.

- **Originator:** `GatoEVX4/ICMLuaUtil` (classic ICMLuaUtil UAC bypass).
- **Model:** S = `ImagePathName`; W = the process itself; R = elevation broker; T =
  kernel image path (`NtQueryInformationProcess(ProcessImageFileName)`).
- **Different approach:** one comparison eliminates the entire class: PEB path vs kernel
  path. The attacker changes exactly one string to satisfy the check, and that string has
  an authoritative counterpart one API call away. Do not signature the key or the CLSID
  alone — both have legitimate uses.
- **Detection artifacts:** analyzer `I1.identity.*`; KQL query 4; EQL query 1.
- **Hardening:** elevation must read the kernel image path (paper §11 item 1).

## 3. DLL Notification Injection — I3

`LdrRegisterDllNotification` stores callbacks in ntdll's `LdrpDllNotificationList` (a
doubly-linked list of `LDR_DLL_NOTIFICATION_ENTRY`). The PoC registers a dummy callback,
uses the cookie (which points at its own entry) to read the list head via
`cookie->List.Flink`, assumes the same ntdll offset in the target per boot, writes a forged
entry whose `Callback` points to a trampoline, and links it in. The trampoline first
restores the original `Flink`/`Blink` pointers so the list looks intact, then queues the
shellcode on the thread pool.

- **Originator:** Dec0ne (`DllNotificationInjection`).
- **Model:** S = `LdrpDllNotificationList`; W = `PROCESS_VM_WRITE`; R = the loader; T =
  loaded module ranges + which modules call the registration API.
- **Different approach:** the trampoline restores the list, so walking it *after* execution
  can miss the insertion. Baseline `(entry count, callback set)` per process and diff;
  attribute every callback to a module. The callback target is the invariant, not the list.
- **Detection artifacts:** analyzer `I3.dispatch.loader_notifications_*`; Sigma
  `wa_createremotethread_rtlflsfree.yml` shares the FLS trigger shape; KQL query 3.
- **Hardening:** stop using a pointer as a registration cookie (paper §11 item 3).

## 4. FLS Callback Injection — I3

Resolve the FLS global by scanning `RtlFlsFree`'s prologue for a RIP-relative `lea`
(`48 8D 0D`). Walk the 8 chunks of `FLS_CB_ENTRY` arrays, find a slot with a non-null
callback, ensure at least one thread has data for that index (write a dummy `1`), overwrite
the callback, then trigger `CreateRemoteThread` with `RtlFlsFree` as the start address.
The thread's start address is legitimate ntdll code, not an anonymous allocation.

- **Originator:** none credited in the post.
- **Model:** S = `FLS_CB_ENTRY.callback`; W = cross-process write; R = `RtlFlsFree`'s
  dispatch loop; T = module map.
- **Different approach:** two detections, one invariant plus one call-site. I3: callback
  outside every module. Call-site: remote thread whose start address is `RtlFlsFree` — the
  post's own detection note. Baseline FLS callback counts to catch the dummy thread-data
  write.
- **Detection artifacts:** analyzer `I3.dispatch.fls_callbacks_*`; Sigma
  `wa_createremotethread_rtlflsfree.yml`; EQL query 2.
- **Hardening:** move callback storage to read-only pages (paper §11 item 4).

## 5. WNF Callback Injection — I3

Force WNF initialisation (`RtlSubscribeWnfStateChangeNotification`), find the
`WNF_SUBSCRIPTION_TABLE` pointer in ntdll's writable data by scanning for a pointer whose
target reads back with magic `0x580911`. Walk the tree from `+0x10` (`WNF_NAME_INSTANCE`),
the subscriber list at `+0x48`, and each `WNF_USER_SUBSCRIPTION`'s `Callback` at `+0x28`.
Probe discovered state names with `NtUpdateWnfStateData` until one returns
`STATUS_SUCCESS`; overwrite its callback and fire the state. No thread is created in the
target.

- **Originator:** Emeric Nasi / Sevagas.
- **Model:** S = `WNF_USER_SUBSCRIPTION.callback`; W = cross-process write; R = ntdll's
  WNF delivery; T = module map + magic.
- **Different approach:** this is the most *enumerable* technique in the corpus: known
  root, known magic, known struct offsets. A periodic census of the subscription tree,
  with module attribution and a magic consistency check, is cheap and generalises to any
  other WNF structure abuse. The census is the detector; you do not need the exploit.
- **Detection artifacts:** analyzer `I3.dispatch.wnf_subscriptions_*` and
  `I3.dispatch.wnf_magic_mismatch`; KQL query 3.
- **Hardening:** read-only callback storage + opaque registration handles (paper §11 item 4).

## 6. Process Injection via `RtlCreateProcessReflection` — I3′

Write the payload into the target's address space, then call the undocumented
`RtlCreateProcessReflection` with `StartRoutine` pointing at it. The reflection (fork)
inherits the address space, so the code is already mapped in the child; flags `0x1`
suspended, `0x2` inherit handles, `0x4` no-synchronize. Needs `PROCESS_CREATE_THREAD` on
the handle even though no thread is explicitly created.

- **Originator:** DeepInstinct — Eliran Nissan, "Dirty Vanity".
- **Model:** no forged dispatch structure. Divergence is child vs parent: a new process
  whose mapped image set equals a live process but whose initial thread start is not the
  image entry point.
- **Different approach:** extend the model — I3′ fork consistency. Do not look for a
  callback; compare the child's thread start with the image entry and compare image sets.
  This is the one technique in the corpus that made us change the model, and the paper
  says so.
- **Detection artifacts:** analyzer `I3prime.fork.*`; snapshot field `reflection_of`.
- **Hardening:** constrain `StartRoutine` to the image entry point for non-WER callers
  (paper §11 item 6).

## 7. Shellcode Execution via `LdrCallEnclave` — out of class (authority-free)

`LdrCallEnclave` is an undocumented ntdll export for calling a routine inside a VBS
enclave at VTL1. With `Flags = 0x8` (`skip lookup`), it validates nothing, finds no
enclave, and calls `Routine` directly on the current thread, returning an `NTSTATUS`.

- **Originator:** none credited in the post.
- **Model:** nothing writable is read. S does not exist; the attacker supplies a
  *parameter*, the code path is unmodified ntdll. I1/I2/I3 are silent by construction.
- **Different approach:** detect the *call site*, not the state. A module that resolves
  `LdrCallEnclave` via `GetProcAddress` and never uses the enclave APIs (`CreateEnclave`,
  `LoadEnclaveImage`) is the anomaly. Hunt, don't block — false positives exist
  (virtualisation, research). The broader lesson: state-abuse models need a sibling
  *API-surface* model for legitimate-export gadgets.
- **Detection artifacts:** YARA `wa_ldr_call_enclave_resolver.yar` (low confidence);
  paper §9.1.
- **Hardening:** flag `0x8` should require an actual enclave / VTL1 context (paper §11
  item 5).

## 8. SVG Smuggling — out of class (content layer)

An `.svg` (MIME `image/svg+xml`) carries embedded JavaScript; base64 chunks of irregular
size are joined, decoded, turned into a Blob and downloaded. `AUTO_TRIGGER = false` makes
the payload reconstruct only after a click, so automated sandboxes that render without
clicking see nothing. The post's rationale: SVG passes filters that block HTML attachments.

- **Originator:** none credited in the post; follows the HTML-smuggling family.
- **Model:** nothing in the endpoint is forged. No I1/I2/I3 field. Controls are mail
  gateway policy, CSP, `Content-Disposition` handling, browser download heuristics.
- **Different approach for defenders:** test the *gateway*, not the file. Authorised
  red-team canaries with a harmless marker payload (a Blob that downloads a benign text
  file) tell you which products detonate, strip script, or block `image/svg+xml` from
  mail. Publish the matrix, not the payload.
- **Where it fits:** out of scope for this repo's analyzer; keep in the corpus because
  "which layer does the technique live at" is the model's first question.

## 9. Domain Generation Algorithm — out of class (network layer)

Implant and operator share a seed and date function; each day both compute the same list
of candidate domains; the operator registers one; the implant walks the list until one
resolves. Hardcoded C2 domains are a single takedown; DGAs are not.

- **Originator:** none credited (general technique).
- **Model:** no in-process structure is forged. The rendezvous lives in DNS. Detect with
  DNS analytics (entropy, n-gram score, NXDOMAIN ratio, query burst shape) or — the
  interesting direction — **seed recovery**: brute-force a small seed space against
  observed domains, then *predict future domains*.
- **Different approach:** move from blocklists to *prediction*. `tools/dga_recover.py`
  demonstrates the method end to end on a synthetic reference generator: recover the
  seed from a partial observation, verify against other days, predict unseen days. It is
  deliberately a reference generator; the method generalises, the script is not aimed at
  any real family.
- **Detection artifacts:** `tools/dga_recover.py` + tests.

## 10. Your Heap Is Betraying You — I2-adjacent

An essay on heap-resident forensics: explicitly allocated buffers plus CRT private heaps
hold C2 URLs, keys, mutex names, build paths and error strings that never touch disk and
survive file deletion.

- **Originator:** none credited (original essay).
- **Model:** not a writable-authority instance. It *supports* I2: when I2 flags a module
  or process, heap carving explains it (which C2, which key).
- **Different approach:** pair state integrity (this repo) with heap carving in IR: the
  invariant tells you *what* is wrong, the heap tells you *what it was doing*.
- **Status:** adjacent; no code in this repo.

## 11. How Windows Terminates Processes — I1-adjacent

An enumeration of termination paths from `kernel32` through `kernelbase`, `ntdll`
(`NtTerminateProcess`) and `ntoskrnl`.

- **Originator:** none credited (original survey).
- **Model:** termination is also a trust decision — who is allowed to end whom. The model
  does not yet cover it.
- **Different approach (future work):** an authority record for every termination (which
  principal, which API, which integrity level). "The implant died before it could be
  dumped" becomes a queryable fact instead of an absence.
- **Status:** future work; paper §12 item 4 and §11 item 8.

## 12. Classic Persistence Methods vs 0x12DarkSandbox — I2-adjacent

One harmless sample per persistence method (Run key, scheduled task, service), payload
`calc.exe`, each self-deleting, each run in 0x12DarkSandbox with public scan results. The
post's value is methodology: isolated experiments, one variable each, published evidence.

- **Originator:** none credited (original experiments).
- **Model:** persistence artifacts are authority claims too — a Run key pointing into a
  user-writable directory is the same lie as a PEB claiming System32.
- **Different approach:** copy the methodology as a **persistence fingerprint harness**:
  install each method with a benign marker, record the exact artifact set, publish the
  diffable fingerprint per Windows build. Not folded into I1–I3.
- **Status:** optional fourth check; not implemented in v0.1.
