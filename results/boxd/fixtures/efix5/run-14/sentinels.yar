rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1014-83fa7ba6"
        seed = "1014"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_08ee8dfe4107a0603d40960a0175a816" ascii
        $env = "TWIN_SENTINEL_ENV_f93aadd8ad0cba546df17d5e6c17d114" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_777e23b42c64d34d9f389f989e267f72" ascii
        $file = "TWIN_SENTINEL_FILE_4030aa777d62a666834d4cdff1ac45e8" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1014-83fa7ba6"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_965666a66ac0148bb358d371cf123e51" ascii
    condition:
        any of them
}
