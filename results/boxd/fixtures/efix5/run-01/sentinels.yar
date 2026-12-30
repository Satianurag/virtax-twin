rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1001-cbf15150"
        seed = "1001"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_c29f12fbc2b9546e0f0220f3edb7f1d5" ascii
        $env = "TWIN_SENTINEL_ENV_175dbc22f1d5effedcda26fb32b27cad" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_c9307bec60973af4e709be9c8e3b7512" ascii
        $file = "TWIN_SENTINEL_FILE_5fdd707eb8d3af23681c2889290464c5" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1001-cbf15150"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_66a2ffa0c60f8fe0a62695279070962c" ascii
    condition:
        any of them
}
