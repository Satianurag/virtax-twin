rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1007-db1ed801"
        seed = "1007"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_98061e2bd6bc0d35ccec83e4083fb0ef" ascii
        $env = "TWIN_SENTINEL_ENV_bdd6c1874fb0d79be3130b3f2c8da5bb" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_3988103c2d65a8a1cf4ce48eb7c79e52" ascii
        $file = "TWIN_SENTINEL_FILE_a24786540e8f7121f9e70e47854cc214" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1007-db1ed801"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_72442ac80dae98f58edaf5dd3241d386" ascii
    condition:
        any of them
}
