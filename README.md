# writable-authority

**One primitive behind twelve Windows techniques — and the three invariants that catch them.**

**Author:** Vineeth Kumar ([Foxcorn Lab](https://github.com/foxcornlab) · XEEA) · December 2026

---

## The idea in one paragraph

Read the twelve-part Windows offensive-development series from 0x12 Dark Development (S12) — fake Windows Update entry, COM elevation-moniker UAC bypass, DLL-notification injection, FLS callback injection, WNF callback injection, process reflection, `LdrCallEnclave` shellcode, SVG smuggling, DGA, heap forensics, process termination, persistence — and they look like twelve unrelated techniques. They are not. Ten of them are **one primitive**: a trusted component reads a data structure that the attacker's integrity level can write and treats it as ground truth about *identity*, *code provenance*, or *control-flow dispatch*. This repo names that primitive **writable authority**, formalises it as three invariants, and ships a dependency-free analyzer that checks those invariants on a recorded snapshot of a Windows host.

> **The different approach.** Instead of writing twelve signatures, define three truth comparisons. The technique does not matter — the divergence does.

## Coverage, stated honestly

| # | Technique (S12 post) | Invariant | Covered |
|---|---|---|---|
| 1 | Fake Windows Update Injector (SHS) | **I2** provenance — handler hash + `_real` sibling | ✅ |
| 2 | UAC bypass via COM elevation moniker | **I1** identity — PEB path vs kernel path | ✅ |
| 3 | DLL notification injection | **I3** dispatch — callback outside module map; baseline diff | ✅ |
| 4 | FLS callback injection | **I3** dispatch — callback target; count growth | ✅ |
| 5 | WNF callback injection | **I3** dispatch — census + magic + module attribution | ✅ |
| 6 | `RtlCreateProcessReflection` | **I3′** fork — child entry point ≠ image entry point | ✅ extended |
| 7 | `LdrCallEnclave` shellcode | — | ❌ authority-free gadget |
| 8 | SVG smuggling | — | ❌ content layer |
| 9 | Domain Generation Algorithm | — | ❌ network layer |
| 10 | Heap forensics | I2-adjacent | ◐ supporting |
| 11 | Process termination | I1-adjacent | ◐ future work |
| 12 | Classic persistence vs sandbox | I2-adjacent | ◐ optional |

**10 / 12.** The two misses are the interesting ones: `LdrCallEnclave` needs *no writable structure at all* (it is an indirect-call gadget inside unmodified ntdll), and a DGA never touches the endpoint. A model claiming 12/12 would be lying. The DGA gap gets a runnable demo of the right tool for that layer anyway (`tools/dga_recover.py`).

## Quickstart (no Windows required)

```bash
pip install pytest          # tests only; the analyzer itself is stdlib-only
python3 -m pytest           # 52 tests
python3 -m wa.cli analyze examples/clean.json                  # no findings, exit 0
python3 -m wa.cli analyze examples/substituted-dll.json        # 2 critical + 1 high, exit 1
python3 -m wa.cli analyze examples/wnf-injection.json --format json --fail-on none
python3 tools/dga_recover.py demo                              # seed recovery demo
```

`examples/` contains a clean snapshot and one snapshot per covered technique, plus two
adversarial negatives: `clean-jit.json` (a dispatch pointer inside a recorded JIT range —
must stay silent) and `legit-detour.json` (a signed instrumentation DLL with a WX section —
low severity only). On a real host:

```powershell
# elevated PowerShell
.\collector\wa_collect.ps1 -OutputPath snapshot.json
python -m wa.cli analyze snapshot.json --fail-on high
```

## What's in here

| Path | What it is |
|---|---|
| `docs/01-writable-authority.md` (+ `.pdf`) | The paper: corpus method, the primitive as a four-tuple *(structure, writer, reader, truth)*, invariants I1/I2/I3/I3′, why I3′ had to be added, honest coverage, cost and false positives, 8 hardening fixes, open problems, ethics, references. |
| `docs/02-technique-atlas.md` | All twelve posts as cards: mechanism, originator credit, model reading, detection, the "different approach". |
| `docs/03-detection-cookbook.md` | Runbook, what the collector observes vs what you supply, collecting I3, baselines, full finding reference, tuning, deployment shapes, validation status. |
| `wa/` | The analyzer. Pure Python, no dependencies, no Windows imports. `wa.cli`, `wa.engine`, `wa.checks.{identity,provenance,dispatch,fork}`, `wa.report`. |
| `schema/snapshot.schema.json` | `wa.snapshot/1` JSON Schema. |
| `collector/wa_collect.ps1` | Read-only PowerShell collector (PEB vs kernel path, modules, `System32\*Handlers*.dll` sibling scan) → snapshot JSON. |
| `hunt/` | Detection content: Sigma (3), YARA (2), KQL for Defender XDR/Sentinel (5), Elastic EQL (3). |
| `tools/dga_recover.py` | Cross-platform seed-recovery demo for the one out-of-class technique that is structurally solvable. |
| `tools/baseline.py` | Copy dispatch counts from a clean snapshot onto a target snapshot. |
| `tools/make_examples.py` | Regenerates `examples/`. |
| `tests/` | 52 tests: schema validation, every check, JIT/third-party/detour false-positive guards, CLI exit codes, DGA recovery. |

## The three invariants

```
I1  identity    PEB image path  ==  kernel image path  ==  existing, validly signed file
I2  provenance  loaded module hash == build baseline; System32 modules verify;
                no *Handlers*.dll with a _real/_orig/.bak sibling
I3  dispatch    every callback in LdrpDllNotificationList, FLS callback chunks and
                WNF subscriptions lands inside a loaded, provenance-clean module;
                WNF magic valid; entry counts do not grow past baseline
I3' fork        a reflection child's first thread starts at the image entry point
```

Each finding carries the corpus technique it matches, the evidence that triggered it, and
a remediation or next step. The same engine therefore doubles as a teaching tool: run it on
a snapshot from an infected lab VM and it tells you which post you are looking at.

## What is *not* here

- **No exploit code, no shellcode, no weaponised PoCs.** The corpus techniques are described
  at the level their originators already published. The collector reads; the analyzer
  scores. `tools/dga_recover.py` uses a synthetic reference generator defined in the script
  and cannot be pointed at a real family.
- **No claim of live validation for I3 collection.** Structure walkers for
  `LdrpDllNotificationList`, FLS chunks and WNF subscriptions are documented in the corpus
  and in the cookbook, but they are not shipped as runnable code because they read
  undocumented layouts that cannot be verified without a Windows lab. The schema, analyzer
  and tests fully support snapshots produced by any walker.
- **No measured false-positive rates on real fleets.** The FP analysis in the paper and
  cookbook is reasoning from JIT and detour behaviour, labelled as such.

## Validation status

| Component | Status |
|---|---|
| `wa` analyzer, schema, CLI | ✅ runs, 52 tests pass on macOS (Python 3.12) |
| `examples/*`, `tools/*` | ✅ generated/executed by tests |
| `collector/wa_collect.ps1` | ⚠️ **not executed against a live Windows host** — verify PEB offsets with a debugger on your build first |
| I3 structure walkers | ❌ not shipped (see above) |
| Hunt content (`hunt/`) | ⚠️ written against current Sigma/Sysmon/Defender/Elastic field names; not deployed in a tenant |

## Credit where it is due

The techniques in the atlas are 0x12 Dark Development's implementations of work by others:
**Dec0ne** (DLL notification injection), **Emeric Nasi / Sevagas** (WNF callback injection),
**DeepInstinct — Eliran Nissan** (process reflection, "Dirty Vanity"), **GatoEVX4**
(`ICMLuaUtil`). The model, analyzer, tests and detection content are original to this repo.
Links to every post and source are in `docs/01-writable-authority.md` §14 and
`docs/02-technique-atlas.md`.

## References

- 0x12 Dark Development — <https://blog.0x12darkdev.net/>
- S12 tooling — <https://github.com/S12cybersecurity>
- Paper PDF — `docs/01-writable-authority.pdf`

## License

MIT — see `LICENSE`.
