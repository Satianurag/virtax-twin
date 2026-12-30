rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1019-08c56871"
        seed = "1019"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_c705bfe819ea6dc136d4983a55035523" ascii
        $env = "TWIN_SENTINEL_ENV_fc66fcfb9c23cd527251a6e13d81bc8b" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_3a699eefad639a68fe08a5268a17bc21" ascii
        $file = "TWIN_SENTINEL_FILE_4b74a951dabe0b4ecaad65bcda337558" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1019-08c56871"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_49672b78630ead1360597947cc5e205d" ascii
    condition:
        any of them
}
