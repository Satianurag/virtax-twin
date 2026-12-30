rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1006-58bc15e5"
        seed = "1006"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_032c273f71985eb13a8839190e4bd005" ascii
        $env = "TWIN_SENTINEL_ENV_529050a693dfb4b3ee4aae023485b84b" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_35b00495c42192ad002d93dca8cb25ba" ascii
        $file = "TWIN_SENTINEL_FILE_c34850e4e4d3f28a84990a81e625bc45" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1006-58bc15e5"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_26b0892fa27b18474f18c672fa42fe7c" ascii
    condition:
        any of them
}
