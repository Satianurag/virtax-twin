rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-3001-4a977809"
        seed = "3001"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_5a0f82122552a32e71b1e6f6b2f0edc3" ascii
        $env = "TWIN_SENTINEL_ENV_48713311f948b4a63e29250ecd318d18" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_ed8ee188e9388e2fad3a28bd5bb719d8" ascii
        $file = "TWIN_SENTINEL_FILE_f30685b3488f274a79d0a7a855128c25" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-3001-4a977809"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_9a54909dcf0dafe9e906e115627e5af4" ascii
    condition:
        any of them
}
