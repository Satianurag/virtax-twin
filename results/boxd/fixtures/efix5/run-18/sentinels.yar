rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1018-64db6bb9"
        seed = "1018"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_b58538176505b761c562df2ea45b89fe" ascii
        $env = "TWIN_SENTINEL_ENV_c95031743879cd9fad3b27ef19af76d6" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_bc9de13c3863204b5120d1eb9708b370" ascii
        $file = "TWIN_SENTINEL_FILE_86d4e718e6ca37d12fd56a43ce4084a9" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1018-64db6bb9"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_37697b9d693d11d0bea74020b8f14984" ascii
    condition:
        any of them
}
