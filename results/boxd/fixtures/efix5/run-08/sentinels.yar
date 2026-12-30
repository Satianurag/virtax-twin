rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1008-85132c85"
        seed = "1008"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_571d9d6a71f2223ff559a0f9f65923cd" ascii
        $env = "TWIN_SENTINEL_ENV_ecdb2606c447a6fbb54b9c5214b67b93" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_a94cc30ef34de6440ce235401a3a8d85" ascii
        $file = "TWIN_SENTINEL_FILE_df9d70f12444fb01d3bdc021b6214042" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1008-85132c85"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_1cd672c9fc66ce02975f8fb3ac9dd15c" ascii
    condition:
        any of them
}
