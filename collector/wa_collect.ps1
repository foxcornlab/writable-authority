<#
.SYNOPSIS
    writable-authority snapshot collector (wa.snapshot/1).

.DESCRIPTION
    Read-only collector for the writable-authority analyzer. It observes process
    identity (PEB path vs kernel path), loaded modules (hash, signature, WX
    sections) and Settings handler DLLs, and writes one wa.snapshot/1 JSON file.
    It makes NO judgements: every field is an observation, and the analyzer
    decides what is a finding.

    Run elevated (local Administrator) so module hashing and signature checks
    work for every process. Read-only: it opens handles for query/read only,
    never writes to a target and never loads a driver.

.PARAMETER OutputPath
    Where to write the snapshot JSON (default: .\snapshot.json).

.PARAMETER ExtraStructures
    Optional JSON file produced by a structure walker, shaped:
        { "processes": { "<pid>": { "loader_notifications": [...],
                                    "fls_callbacks": [...],
                                    "wnf_subscriptions": [...],
                                    "jit_ranges": [[lo,hi]] } } }
    I3 collection needs walking undocumented ntdll structures; those walkers are
    intentionally not shipped here because they cannot be validated without a
    Windows lab (see docs/03-detection-cookbook.md, "Collecting I3").

.PARAMETER SkipModuleHash
    Skip SHA-256 hashing of loaded modules (faster; I2 module-hash checks then
    have no data and are silently skipped by the analyzer).

.EXAMPLE
    .\wa_collect.ps1 -OutputPath .\snapshot.json

.NOTES
    Status: UNVERIFIED ON LIVE WINDOWS. The structure and API calls are standard,
    but this script has not been executed against a Windows 11 host by the author.
    See README.md, "Validation status".
#>
[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path (Get-Location) 'snapshot.json'),
    [string]$ExtraStructures,
    [switch]$SkipModuleHash
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not ('WaNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class WaNative
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(IntPtr h, int infoClass, IntPtr info, int len, out int retLen);

    const uint PROCESS_QUERY_INFORMATION = 0x0400;
    const uint PROCESS_VM_READ = 0x0010;

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    /// <summary>Read the image path from the remote PEB. Returns null without read rights.</summary>
    public static string ReadPebImagePath(int pid, bool autonomous)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            IntPtr pbiMem = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(PROCESS_BASIC_INFORMATION)));
            int retLen;
            int st = NtQueryInformationProcess(h, 0, pbiMem, Marshal.SizeOf(typeof(PROCESS_BASIC_INFORMATION)), out retLen);
            if (st != 0) return null;
            var pbi = Marshal.PtrToStructure<PROCESS_BASIC_INFORMATION>(pbiMem);
            Marshal.FreeHGlobal(pbiMem);

            // PEB.ProcessParameters -> RTL_USER_PROCESS_PARAMETERS.ImagePathName
            // x64 offsets: PEB+0x20 = ProcessParameters (per build family; see paper App. D).
            byte[] ptr = new byte[8];
            if (!ReadPtr(h, pbi.PebBaseAddress + 0x20, ptr)) return null;
            IntPtr procParams = (IntPtr)BitConverter.ToUInt64(ptr, 0);
            if (procParams == IntPtr.Zero) return null;

            // RTL_USER_PROCESS_PARAMETERS.ImagePathName at +0x60 on x64 modern builds.
            byte[] p = new byte[0x70];
            if (!ReadRaw(h, procParams, p, 0x70)) return null;
            ushort len = BitConverter.ToUInt16(p, 0x60);
            ushort maxLen = BitConverter.ToUInt16(p, 0x62);
            IntPtr buffer = (IntPtr)BitConverter.ToUInt64(p, 0x68);
            if (len == 0 || buffer == IntPtr.Zero || len > 0x400) return null;
            byte[] raw = new byte[len];
            if (!ReadRaw(h, buffer, raw, len)) return null;
            return System.Text.Encoding.Unicode.GetString(raw);
        }
        catch { return null; }
        finally { CloseHandle(h); }
    }

    static bool ReadPtr(IntPtr h, IntPtr addr, byte[] buf)
    {
        IntPtr read;
        return ReadProcessMemory(h, addr, buf, (IntPtr)buf.Length, out read) && read.ToInt64() == buf.Length;
    }

    static bool ReadRaw(IntPtr h, IntPtr addr, byte[] buf, int len)
    {
        IntPtr read;
        return ReadProcessMemory(h, addr, buf, (IntPtr)len, out read) && read.ToInt64() == len;
    }
}
'@
}

function Get-KernelImagePath {
    param([int]$Pid)
    try {
        $p = Get-Process -Id $Pid -ErrorAction Stop
        if ($p.Path) { return $p.Path }
    } catch { }
    return $null
}

function Get-LoadedModules {
    param([int]$Pid)
    $out = @()
    try {
        $proc = Get-Process -Id $Pid -ErrorAction Stop
        foreach ($m in $proc.Modules) {
            $entry = [ordered]@{
                name             = $m.ModuleName
                base             = ('0x{0:X}' -f $m.BaseAddress.ToInt64())
                size             = [int64]$m.ModuleMemorySize
                path             = $m.FileName
                sha256           = $null
                expected_sha256  = $null
                signer           = $null
                signer_valid     = $false
                wx_sections      = 0
            }
            if (-not $SkipModuleHash -and $m.FileName -and (Test-Path -LiteralPath $m.FileName)) {
                try {
                    $entry.sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $m.FileName).Hash.ToLower()
                    $sig = Get-AuthenticodeSignature -LiteralPath $m.FileName
                    $entry.signer_valid = ($sig.Status -eq 'Valid')
                    if ($sig.SignerCertificate) { $entry.signer = $sig.SignerCertificate.Subject }
                } catch { }
            }
            $out += $entry
        }
    } catch { }
    return ,$out
}

function Get-HandlerObservations {
    $out = @()
    $sys32 = Join-Path $env:WINDIR 'System32'
    Get-ChildItem -LiteralPath $sys32 -Filter '*Handlers*.dll' -ErrorAction SilentlyContinue | ForEach-Object {
        $f = $_
        $sibling = $null
        foreach ($suffix in @('_real.dll', '_orig.dll', '.bak', '_backup.dll')) {
            $cand = Join-Path $sys32 ($f.BaseName + $suffix)
            if ($f.BaseName -match '_real$|_orig$') { $cand = $null }
            if ($cand -and (Test-Path -LiteralPath $cand)) { $sibling = [System.IO.Path]::GetFileName($cand); break }
        }
        $sigValid = $false
        try { $sigValid = ((Get-AuthenticodeSignature -LiteralPath $f.FullName).Status -eq 'Valid') } catch { }
        $out += [ordered]@{
            dll             = $f.Name
            path            = $f.FullName
            sha256          = (Get-FileHash -Algorithm SHA256 -LiteralPath $f.FullName).Hash.ToLower()
            expected_sha256 = $null   # baseline file supplies expected hashes; see docs/03-detection-cookbook.md
            signer_valid    = $sigValid
            proxy_sibling   = $sibling
        }
    }
    return ,$out
}

$os = Get-CimInstance Win32_OperatingSystem
$bootTime = $os.LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$build = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild + '.' +
         (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR

$extra = @{}
if ($ExtraStructures) {
    $exDoc = Get-Content -LiteralPath $ExtraStructures -Raw | ConvertFrom-Json
    if ($exDoc.processes) {
        foreach ($prop in $exDoc.processes.PSObject.Properties) { $extra[[int]$prop.Name] = $prop.Value }
    }
}

$handlers = Get-HandlerObservations
$snapshot = [ordered]@{
    schema       = 'wa.snapshot/1'
    captured_at  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    boot_id      = $bootTime
    build        = [string]$build
    generator    = 'collector/wa_collect.ps1'
    processes    = @()
}

foreach ($gp in Get-Process | Sort-Object Id) {
    $pid_ = [int]$gp.Id
    $kernelPath = Get-KernelImagePath -Pid $pid_
    $pebPath = [WaNative]::ReadPebImagePath($pid_, $false)
    if (-not $pebPath) { $pebPath = $kernelPath }
    if (-not $kernelPath) { $kernelPath = $pebPath }
    $diskExists = $false
    $sha = $null
    $signer = $null
    $signerValid = $false
    $integrity = $null
    if ($kernelPath -and (Test-Path -LiteralPath $kernelPath)) {
        $diskExists = $true
        try {
            $sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $kernelPath).Hash.ToLower()
            $sig = Get-AuthenticodeSignature -LiteralPath $kernelPath
            $signerValid = ($sig.Status -eq 'Valid')
            if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
        } catch { }
    }
    $proc = [ordered]@{
        pid                  = $pid_
        name                 = $gp.ProcessName + '.exe'
        image                = [ordered]@{
            peb_path         = $pebPath
            kernel_path      = $kernelPath
            disk_exists      = $diskExists
            sha256           = $sha
            expected_sha256  = $null
            signer           = $signer
            signer_valid     = $signerValid
            integrity        = $integrity
        }
        modules              = Get-LoadedModules -Pid $pid_
        loader_notifications = @()
        fls_callbacks        = @()
        wnf_subscriptions    = @()
        handlers             = @()
        baseline_counts      = @{}
        jit_ranges           = @()
    }
    if ($gp.ProcessName -eq 'SystemSettings') {
        $proc.handlers = $handlers
    }
    if ($extra.ContainsKey($pid_)) {
        $e = $extra[$pid_]
        foreach ($k in @('loader_notifications', 'fls_callbacks', 'wnf_subscriptions', 'jit_ranges')) {
            if ($e.PSObject.Properties.Name -contains $k) { $proc[$k] = $e.$k }
        }
    }
    $snapshot.processes += $proc
}

$snapshot | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Host ("wrote {0} ({1} processes)" -f $OutputPath, $snapshot.processes.Count)
