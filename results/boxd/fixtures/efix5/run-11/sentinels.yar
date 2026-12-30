rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1011-5dee8521"
        seed = "1011"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_2d6f314d6a08e48807e06ce640ecc38b" ascii
        $env = "TWIN_SENTINEL_ENV_c8ab80d2660a0ce7712f1765a8f06508" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_815c4f1ff3a3f529715314e0aeb3b1f3" ascii
        $file = "TWIN_SENTINEL_FILE_771cd3181e64829d2dac4420420cf8f6" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1011-5dee8521"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_cbd22080d129b5524beeabc8a9ff9818" ascii
    condition:
        any of them
}
