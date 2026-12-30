rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1009-2e21172d"
        seed = "1009"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_13dd0cb9fecef7077cc3c602030c06ab" ascii
        $env = "TWIN_SENTINEL_ENV_eb6dbeda7a7c7ca485c6eecdbd37c64d" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_80c29d6e2add81c2e051fbafdcfbbb5e" ascii
        $file = "TWIN_SENTINEL_FILE_ce50324fc41a0d5ad0e721c6c4ef664b" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1009-2e21172d"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_168afbbf4661fdbb36cc93f53cf7a04a" ascii
    condition:
        any of them
}
