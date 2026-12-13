rule Office_Macro_AutoExec_With_Execution
{
    meta:
        description = "Auto-running Office macro that also launches commands or downloads (T1204.002)"
        score = 35
        verdict = "suspicious"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $auto4 = "Auto_Open" nocase
        $exec1 = "WScript.Shell" nocase
        $exec2 = "CreateObject" nocase
        $exec3 = "URLDownloadToFile" nocase
        $exec4 = "powershell" nocase
        $exec5 = "Shell(" nocase
    condition:
        any of ($auto*) and any of ($exec*)
}
