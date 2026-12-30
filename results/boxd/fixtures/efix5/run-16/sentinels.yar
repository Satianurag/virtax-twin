rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1016-5d65b94b"
        seed = "1016"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_594437e38bb0203c63f4822ebac3a326" ascii
        $env = "TWIN_SENTINEL_ENV_a4aa10f42bc27e528f6dfd28bbf31fc4" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_593a695d105c864ba75fa96aa8d0ad82" ascii
        $file = "TWIN_SENTINEL_FILE_77f3160c08f43bdf7e2b5b16e25acf77" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1016-5d65b94b"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_7a320165c301696ae878eea286a5bda8" ascii
    condition:
        any of them
}
