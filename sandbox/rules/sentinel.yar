rule Sentinel_Canary_Suspicious
{
    meta:
        description = "Harmless Aegis Security test canary. Not malware."
        severity = "informational"
    strings:
        $canary = "SENTINEL_CANARY_SUSPICIOUS"
    condition:
        $canary
}
