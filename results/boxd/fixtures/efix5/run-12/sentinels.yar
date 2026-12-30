rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1012-56a65d64"
        seed = "1012"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_354eb31267474bfe2512affe289098e4" ascii
        $env = "TWIN_SENTINEL_ENV_41a2d6db5828cef3079fb2009b06c5b6" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_887f37866e80a310d9b9851fa699e71c" ascii
        $file = "TWIN_SENTINEL_FILE_27229396a51c383332c9fc24972fa9f7" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1012-56a65d64"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_6644dc1c01b5bca76a5b23a370b4c97b" ascii
    condition:
        any of them
}
