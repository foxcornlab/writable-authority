// writable-authority hunting rule: Settings handler proxy artifact.
// Looks for the UpdateStatus3 interface name alongside the sibling-forwarding
// naming convention typical of a proxy DLL. Use on-disk (System32) and in-memory.
rule wa_handler_proxy_forward
{
    meta:
        author      = "Vineeth Kumar (Foxcorn Lab)"
        date        = "2026-12-18"
        reference   = "https://blog.0x12darkdev.net/posts/fake-windows-update-injector"
        description = "UpdateStatus3 handler proxy naming/forwarding indicators"
        confidence  = "medium"
        scope       = "file"
    strings:
        $pe       = { 4D 5A }
        $iface    = "UpdateStatus3" ascii wide
        $sib_a    = "_real.dll" ascii wide nocase
        $sib_b    = "_orig.dll" ascii wide nocase
        $getsetting = "GetSetting" ascii wide
    condition:
        $pe at 0 and $iface and $getsetting and any of ($sib_*)
}
