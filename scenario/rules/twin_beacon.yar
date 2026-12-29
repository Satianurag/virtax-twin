rule Twin_Benign_Beacon_Strings
{
    meta:
        description = "Controlled-scenario benign beacon marker (Virtax Twin demo); NOT a malware detection rule"
        author = "Virtax Twin scaffold"
        reference = "docs/scenario.md"
        beacon_sha256 = "TODO(evidence): fill with the built beacon sha256 recorded in the ledger"

    strings:
        $marker = "TWIN_BENIGN_BEACON_MARKER_7f3a9c" ascii
        $proto  = "TWIN-BENIGN-BEACON v1" ascii

    condition:
        any of them
}
