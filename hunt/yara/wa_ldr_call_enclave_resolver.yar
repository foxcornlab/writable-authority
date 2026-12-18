// writable-authority hunting rule: runtime resolution of the undocumented
// LdrCallEnclave export. LdrCallEnclave is never imported, so a binary that
// carries its name and resolves exports dynamically is the anomaly to review.
// Low-confidence hunt rule - investigate, do not auto-block.
rule wa_ldr_call_enclave_resolver
{
    meta:
        author      = "Vineeth Kumar (Foxcorn Lab)"
        date        = "2026-12-18"
        reference   = "https://blog.0x12darkdev.net/posts/shellcode-execution-via-ldrcallenclave"
        description = "PE carrying the string LdrCallEnclave and dynamic export resolution"
        confidence  = "low"
        scope       = "file"
    strings:
        $pe       = { 4D 5A }
        $enclave  = "LdrCallEnclave" ascii wide
        $getproc  = "GetProcAddress" ascii
        $ntdll    = "ntdll" ascii nocase wide
    condition:
        $pe at 0 and $enclave and $getproc and $ntdll
}
