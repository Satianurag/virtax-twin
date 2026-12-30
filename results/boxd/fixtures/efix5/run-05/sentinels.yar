rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1005-7bad1f68"
        seed = "1005"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_8996cb6e662e0001e6f57713ca1ebac9" ascii
        $env = "TWIN_SENTINEL_ENV_92ba69d4f1657729e04a52fd6919ffeb" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_5b819e5d4ce92b19fe991d62a341f7d1" ascii
        $file = "TWIN_SENTINEL_FILE_7d00644f2dca9d6ea967229b8cb367e3" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1005-7bad1f68"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_52ea0f80e4a66e6e92989e7d1f60d492" ascii
    condition:
        any of them
}
