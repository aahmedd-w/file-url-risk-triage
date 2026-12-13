rule PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell that downloads and runs code (T1059.001 / T1105)"
        score = 40
        verdict = "suspicious"
    strings:
        $d1 = "DownloadString" nocase
        $d2 = "DownloadFile" nocase
        $d3 = "Invoke-WebRequest" nocase
        $d4 = "Net.WebClient" nocase
        $x1 = "IEX" nocase fullword
        $x2 = "Invoke-Expression" nocase
        $x3 = "Start-Process" nocase
    condition:
        any of ($d*) and any of ($x*)
}

rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell launched with a Base64-encoded command"
        score = 25
    strings:
        $p = "powershell" nocase
        $e1 = /\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{20,}/ nocase
    condition:
        $p and $e1
}
