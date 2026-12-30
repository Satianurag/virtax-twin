rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-3003-8e4e20af"
        seed = "3003"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_abb964bb3f813363ba94a6ff77636c92" ascii
        $env = "TWIN_SENTINEL_ENV_e3f9956e0f43e78091c8cfb6447ca4a2" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_0deda098bbf222eae828b234c094bef1" ascii
        $file = "TWIN_SENTINEL_FILE_0e3f36b05af97b4deec21809597e849c" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-3003-8e4e20af"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_88485efbaf251d743f4fd3d50d82bc47" ascii
    condition:
        any of them
}
