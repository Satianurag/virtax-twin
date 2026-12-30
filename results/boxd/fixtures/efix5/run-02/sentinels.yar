rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1002-855cdff8"
        seed = "1002"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_388fdce3e638bca46bd70d89987fc91e" ascii
        $env = "TWIN_SENTINEL_ENV_7be4a8074706aca7215dc56224d015b2" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_9f01d73d95563c55a0475dd320835e0a" ascii
        $file = "TWIN_SENTINEL_FILE_6f761b03feefa67fb51024e217d967b8" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1002-855cdff8"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_39b95d933df5bb140c5026ae82974e23" ascii
    condition:
        any of them
}
