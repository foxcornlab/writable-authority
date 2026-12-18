# collector

`wa_collect.ps1` produces a `wa.snapshot/1` JSON file for the analyzer.

```powershell
# elevated PowerShell
.\wa_collect.ps1 -OutputPath .\snapshot.json
# then, from the repo root:
python -m wa.cli analyze snapshot.json --fail-on high
```

What it observes:

| Field | Source | Invariant |
|---|---|---|
| `image.peb_path` | `PEB.ProcessParameters.ImagePathName` read via `NtQueryInformationProcess` + `ReadProcessMemory` | I1 |
| `image.kernel_path` | `Get-Process.Path` / `QueryFullProcessImageName` | I1 |
| `image.*` | `Get-FileHash`, `Get-AuthenticodeSignature` | I1 |
| `modules[]` | `Process.Modules` + hash + signature | I2, I3 |
| `handlers[]` | `%WINDIR%\System32\*Handlers*.dll` + `_real`/`_orig`/`.bak` sibling scan | I2 |
| `baseline_counts` | left empty; use `tools/baseline.py` against a clean snapshot | I3 |

What it deliberately does **not** do:

- No structure walking for `loader_notifications` / `fls_callbacks` / `wnf_subscriptions`.
  Those require reading the target's memory through undocumented ntdll layouts. The
  discovery procedures are documented in the corpus and in `docs/03-detection-cookbook.md`.
  Pass observations from any walker with `-ExtraStructures file.json`.
- No expected hashes. Baselines are build-specific and belong to your environment;
  supply them by filling `expected_sha256` or by diffing against a clean snapshot.
- No judgement. Every field is an observation.

**Validation status:** not executed against a live Windows host by the author; the
offset comments (`PEB+0x20`, `ImagePathName at +0x60` on x64) are build-family
dependent and should be confirmed with a debugger on the target build before relying
on the PEB-path field. If PEB reading fails the collector falls back to the kernel
path, which yields a clean I1 result rather than a false positive.
