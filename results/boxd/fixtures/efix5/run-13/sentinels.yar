rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1013-e7d0a5d1"
        seed = "1013"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_b02f8573414e0d53c3fd25cd7deb2939" ascii
        $env = "TWIN_SENTINEL_ENV_d55be851c2419663b9c3f00dd1e37da8" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_91698e932f0044d6b297f10ddd6d70d9" ascii
        $file = "TWIN_SENTINEL_FILE_dd8fd5636269dc3d06f396189068caab" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1013-e7d0a5d1"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_3ef5459c627a2dc40e3b9e5ae84de682" ascii
    condition:
        any of them
}
