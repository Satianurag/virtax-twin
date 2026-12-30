rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-3002-324970d1"
        seed = "3002"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_6607c7f7d778e67da22b78b1be1c7929" ascii
        $env = "TWIN_SENTINEL_ENV_62d25736bffcd9240ff3283700e5bdfe" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_b85526e3744a7b3b949aa4a0bcaf2438" ascii
        $file = "TWIN_SENTINEL_FILE_296ef66e00c7bf01c35324ff0cacd314" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-3002-324970d1"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_cfe84ec1981eac9c02c3ef69533ee33b" ascii
    condition:
        any of them
}
