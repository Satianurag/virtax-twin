rule Twin_Benign_Beacon_Strings
{
    meta:
        description = "Controlled-scenario benign beacon marker (Virtax Twin demo); NOT a malware detection rule"
        author = "Virtax Twin scaffold"
        reference = "docs/scenario.md"
        beacon_sha256 = "aefdf83c77c34a1ea43f5f24cd23802e1f39059119268278716d8979a4252f03"

    strings:
        $marker = "TWIN_BENIGN_BEACON_MARKER_7f3a9c" ascii
        $proto  = "TWIN-BENIGN-BEACON v1" ascii

    condition:
        any of them
}
