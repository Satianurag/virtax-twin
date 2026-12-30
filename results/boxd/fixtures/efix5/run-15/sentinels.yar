rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1015-1a90074b"
        seed = "1015"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_ef33fc0de08e34284d0acb96c32d2a67" ascii
        $env = "TWIN_SENTINEL_ENV_b7f73cd6860473357c923e8bf724e295" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_66c70371acc0cd20c29563a4ce21629f" ascii
        $file = "TWIN_SENTINEL_FILE_a9ae060996d593d46fb9eec747852fd7" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1015-1a90074b"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_bbfa5f877a65d69f4e794b8fd3415364" ascii
    condition:
        any of them
}
