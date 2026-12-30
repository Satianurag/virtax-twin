rule Twin_Sentinel_Nonces
{
    meta:
        description = "Benign sentinel nonces for the Virtax Twin held-out oracle fixture; NOT a malware rule"
        fixture_id = "sentinel-1004-6bced784"
        seed = "1004"
    strings:
        $cmdline = "TWIN_SENTINEL_CMDLINE_9cffeb71b8004092f9e22b921b38eefa" ascii
        $env = "TWIN_SENTINEL_ENV_8244d5acab4d6d46b16b38cb8a296267" ascii
        $tmpfs = "TWIN_SENTINEL_TMPFS_d482dde9c5cc618b30146b25a3327f4a" ascii
        $file = "TWIN_SENTINEL_FILE_35aa31d8c662866ad84cf328e92d124d" ascii
    condition:
        any of them
}

rule Twin_Sentinel_Decoy_Negative_Control
{
    meta:
        description = "Negative control: decoy nonce is never written to the target; a hit is a false positive/contradiction"
        fixture_id = "sentinel-1004-6bced784"
    strings:
        $decoy = "TWIN_SENTINEL_DECOY_b348eecb0f8e2042a6884813576f4ecf" ascii
    condition:
        any of them
}
