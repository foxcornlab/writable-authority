# Detection cookbook

How to run the model against a real host, what each check needs, how to baseline, and
where the false positives are.

## 1. Quick run

```bash
# 1. collect on Windows (elevated PowerShell)
powershell -ExecutionPolicy Bypass -File collector\wa_collect.ps1 -OutputPath snapshot.json

# 2. analyze anywhere (the analyzer has no Windows dependency)
python -m wa.cli analyze snapshot.json --format md
python -m wa.cli analyze snapshot.json --format json --fail-on high
```

Exit codes: `0` below threshold, `1` at or above `--fail-on`, `2` input/schema error.
The CLI fails closed on an unknown schema version or a missing `boot_id`.

Try the shipped examples without Windows:

```bash
for f in examples/*.json; do
  printf '%-34s ' "$(basename "$f")"
  python -m wa.cli analyze "$f" --fail-on high --format json | python -c \
    'import sys,json; d=json.load(sys.stdin); print(d["counts"])'
done
```

## 2. What the collector observes vs what you must supply

| Snapshot field | wa_collect.ps1 | Notes |
|---|---|---|
| `image.peb_path`, `image.kernel_path` | yes | PEB read is best-effort; falls back to kernel path. Confirm offsets on your build. |
| `modules[]` hash, signature, `wx_sections` | partial | Hash and signature yes; `wx_sections` stays `0` unless a walker fills it. |
| `handlers[]` + `proxy_sibling` | yes | `System32\*Handlers*.dll` plus `_real`/`_orig`/`_backup`/`.bak` sibling scan. |
| `expected_sha256` | no | Fill from your build baseline (see §4). |
| `loader_notifications[]`, `fls_callbacks[]`, `wnf_subscriptions[]` | no | See "Collecting I3" below. |
| `baseline_counts` | no | `tools/baseline.py`. |
| `reflection_of` | no | Needs thread start + image entry from a kernel-aware collector. |

## 3. Collecting I3 (dispatch structures)

The three enumerations are documented by the corpus itself, because the authors needed
them to build the techniques:

- **`loader_notifications`** — `LdrRegisterDllNotification` cookie points at the entry;
  `cookie->List.Flink` is the list head. Read the head from a target's ntdll copy at the
  per-boot offset. Each entry's `Callback` is the value to attribute.
- **`fls_callbacks`** — locate the FLS global by scanning `RtlFlsFree` for the RIP-relative
  `lea` (`48 8D 0D`), walk 8 chunks, each an array of `FLS_CB_ENTRY {lock, callback, context}`.
- **`wnf_subscriptions`** — force WNF init in a helper process; locate
  `WNF_SUBSCRIPTION_TABLE` in ntdll writable data by the magic `0x580911`; walk the tree
  from `+0x10`, subscriber list at `+0x48`, `Callback` at `+0x28`. Check the subscription
  magic (`0xA00914` per the corpus) and record `magic_ok`.

A walker that emits `{ "processes": { "<pid>": { "loader_notifications": [...], ... } } }`
can be merged with:

```powershell
.\wa_collect.ps1 -ExtraStructures structures.json -OutputPath snapshot.json
```

The walkers themselves are not shipped in v0.1: they read undocumented layouts that cannot
be validated without a Windows lab, and a wrong offset produces confident garbage. If you
build one, please open an issue with the build number you validated it on.

**Offsets are per-boot.** `boot_id` exists so the analyzer can reject snapshots whose
structures were read with offsets from a previous boot. Do not reuse offsets across a
reboot.

## 4. Baselines

Every hash and count is relative to "known good for this build".

```bash
# take a clean snapshot on the same build, e.g. from a fresh VM at the same patch level
python tools/baseline.py clean.json target.json -o target.baselined.json
```

`tools/baseline.py` copies `loader_notifications` / `fls_callbacks` /
`wnf_subscriptions` counts into `baseline_counts` for processes matched by `(name, pid)`.
Processes not in the clean snapshot are reported on stderr and left without a baseline;
the analyzer then reports no growth for them rather than guessing.

For hashes, fill `expected_sha256` from the clean snapshot or the WinSxS catalog. A
missing `expected_sha256` disables only the hash comparison for that module.

## 5. Finding reference

| Check | Invariant | Default severity | Fires when | Typical FP source |
|---|---|---|---|---|
| `I1.identity.peb_kernel_divergence` | I1 | high | PEB path ≠ kernel path | compatibility shims that rewrite their own path |
| `I1.identity.missing_image` | I1 | high | path does not exist on disk | file deleted after launch (updaters), short-lived processes |
| `I1.identity.unsigned_system_claim` | I1 | high | System32 path + invalid signature | catalog verification not available offline |
| `I1.identity.system_basename_masquerade` | I1 | medium | `svchost.exe` etc. outside System32 | renamed user tools |
| `I2.provenance.module_hash_mismatch` | I2 | high | module hash ≠ build baseline | baseline drift after Windows Update |
| `I2.provenance.unsigned_system_module` | I2 | high | System32/SysWOW64 module unsigned | offline catalog |
| `I2.provenance.wx_section` | I2 | low (signed) / medium (not) | writable+executable section | JIT, instrumentation, detours |
| `I2.provenance.handler_proxy_sibling` | I2 | critical | `*Handlers*.dll` has `_real`/`_orig`/`.bak` sibling | backup tooling (rare) |
| `I2.provenance.handler_hash_mismatch` | I2 | critical | handler hash ≠ build baseline | baseline drift |
| `I2.provenance.handler_unsigned` | I2 | high | handler signature invalid | test builds |
| `I2.provenance.handler_outside_system32` | I2 | medium | handler resolves outside System32 | dev/test setups |
| `I3.dispatch.*_outside_modules` | I3 | high | callback outside module map and JIT ranges | JIT ranges not recorded |
| `I3.dispatch.*_in_untrusted_module` | I3 | medium | callback inside a module that fails I2 | baseline drift |
| `I3.dispatch.*_growth` | I3 | medium | structure grew past baseline | processes that legitimately register callbacks later |
| `I3.dispatch.wnf_magic_mismatch` | I3 | high | subscription magic wrong | partial read / version change |
| `I3prime.fork.entrypoint_divergence` | I3′ | high | reflection child thread ≠ image entry | WER-style intentional use |
| `I3prime.fork.incomplete_evidence` | I3′ | info | reflection detected, fields missing | collector limitation |

## 6. Tuning

1. **Record `jit_ranges`.** Any process with a real JIT (.NET, V8, LuaJIT) needs its code
   ranges recorded or I3's outside-modules test will complain about legitimate dispatch
   entries. The analyzer skips callbacks inside a recorded JIT range.
2. **Baseline per build.** Key baselines on `build` and refresh after Patch Tuesday. A
   stale baseline turns "missing expected hash" into noise.
3. **Gate on severity, not everything.** `--fail-on high` is the intended CI/IR
   threshold; `low` and `medium` are for review queues.
4. **Ignore missing data, never treat it as clean.** A snapshot with no `modules[]` for a
   process produces no I2 findings for it — check coverage (processes with modules vs
   without) before trusting a clean report.

## 7. What this does not cover

- **Shellcode dispatch through legitimate exports** (`LdrCallEnclave`; any `GetProcAddress`
  gadget) — no writable structure is involved. Use the YARA hunt rule and call-site
  monitoring (paper §9.1).
- **Content-layer smuggling** (SVG/HTML) — gateway policy, CSP, download heuristics.
- **DGA / network rendezvous** — DNS analytics and seed recovery (`tools/dga_recover.py`).
- **Persistence artifacts** — separate axis; optional fourth check not implemented in v0.1.
- **Process termination authority** — future work.

## 8. Deployment shapes

- **On-demand IR triage:** collect on a suspect host, analyze on the analyst's laptop.
- **Scheduled hygiene:** run the collector hourly, keep snapshots, analyze diffs; treat
  `--fail-on high` as an alert.
- **Lab validation:** run a technique in an isolated VM, collect, confirm the analyzer
  names the matching corpus technique (each finding carries `techniques[]`).
- **CI:** `wa` has no runtime dependencies; pin the analyzer version in your pipeline.

## 9. Validation status (read before trusting a clean result)

- The analyzer, schema validation, examples and tests run and pass on macOS/Linux/Windows
  (Python only).
- The collector has **not** been executed against a live Windows 11 host by the author.
- The PEB offsets in `wa_collect.ps1` (`PEB+0x20`, `ImagePathName` at `+0x60`) are
  x64 build-family dependent; confirm with WinDbg on your build. If PEB reading fails the
  collector falls back to the kernel path, which gives a clean I1 for that process — i.e.
  a false negative, not a false positive.
- I3 structure walkers are not shipped; snapshots from the stock collector contain empty
  dispatch arrays, so I3 checks only run on snapshots that include them.
