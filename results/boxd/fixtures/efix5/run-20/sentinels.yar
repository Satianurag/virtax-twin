rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1020-1cd9e1d9"
        seed = "1020"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_67ca5da3c607ff1c764f79b0064eb6e9" ascii
        $env = "TWIN_SENTINEL_ENV_c7c730b64bb3a2d52dfdb56b9515820e" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_5d55fb3d44f9705b99edbede2de7b891" ascii
        $file = "TWIN_SENTINEL_FILE_4697c0cb862de125856334066a368af8" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1020-1cd9e1d9"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_68d4cff9ff9ae0bc4e99727be78e0e74" ascii
    condition:
        any of them
}
