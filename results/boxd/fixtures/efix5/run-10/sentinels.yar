rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1010-abc703cc"
        seed = "1010"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_3f3a2987d29b8652db47179a9a9e7f65" ascii
        $env = "TWIN_SENTINEL_ENV_6f2ae9cc69248f67154b041e88c96e05" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_6fceea00247c6beb2a12166c6984b1c3" ascii
        $file = "TWIN_SENTINEL_FILE_344e5ab1e0ef7b00ba95402ddfcefd2e" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1010-abc703cc"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_82883d80bb022869d57e59721b5c3f00" ascii
    condition:
        any of them
}
