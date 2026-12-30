rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1017-7b37823b"
        seed = "1017"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_30d6ca326d4cd6b5a29c7d38e8880652" ascii
        $env = "TWIN_SENTINEL_ENV_4ffa25f65a698691181654adcd0d55ee" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_c3a0604145a13ff74ad242931a109c8e" ascii
        $file = "TWIN_SENTINEL_FILE_0271eeafcfd71295f9cbf758ca53a6c4" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1017-7b37823b"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_7a4b5dc2d8db886d48fbd37faa1eef39" ascii
    condition:
        any of them
}
