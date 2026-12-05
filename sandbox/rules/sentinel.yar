rule Sentinel_Canary_Suspicious
{
    meta:
        description = "Harmless SENTINEL test canary. Not malware."
        severity = "informational"
    strings:
        $canary = "SENTINEL_CANARY_SUSPICIOUS"
    condition:
        $canary
}
