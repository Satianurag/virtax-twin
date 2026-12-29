rule twin_efi_markers
{
    meta:
        author = "Virtax Twin T-F5"
        description = "Benign ground-truth markers planted in the T-F5 EFI guest (webshell file, bash keepalive, provenance env markers)"
    strings:
        $webshell = "TWIN_EFI_WEBSHELL_MARKER_2026" ascii
        $bash = "TWIN_EFI_BASH_MARKER_2026" ascii
        $orig_prov = "TWIN_EFI_ORIG_MARKER_7f3a9c" ascii
        $fork_prov = "TWIN_EFI_FORK_MARKER_4c1d88" ascii
    condition:
        any of them
}
