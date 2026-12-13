rule Ransomware_Recovery_Inhibition
{
    meta:
        description = "Commands that delete backups / disable recovery (MITRE ATT&CK T1490)"
        score = 40
        verdict = "suspicious"
    strings:
        $a1 = "vssadmin delete shadows" nocase
        $a2 = "vssadmin.exe delete shadows" nocase
        $a3 = "wmic shadowcopy delete" nocase
        $a4 = "wbadmin delete catalog" nocase
        $a5 = "recoveryenabled no" nocase
        $n1 = "your files have been encrypted" nocase
        $n2 = "decrypt your files" nocase
        $n3 = ".onion" nocase
    condition:
        2 of them
}
