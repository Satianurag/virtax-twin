rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1003-7f51c46e"
        seed = "1003"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_b8d90a1b38b1f9a35c2855ba8f0f9d8c" ascii
        $env = "TWIN_SENTINEL_ENV_740f60c98a0cb201725c53387690be1e" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_55bc10a5b0652c5806a310a86774d88e" ascii
        $file = "TWIN_SENTINEL_FILE_7389f0e8808332e379bd40db10e8c67f" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1003-7f51c46e"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_4b8b7548e586f6e1167ff12e80a94841" ascii
    condition:
        any of them
}
