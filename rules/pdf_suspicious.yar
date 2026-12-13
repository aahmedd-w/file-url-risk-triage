rule PDF_AutoRun_JavaScript
{
    meta:
        description = "PDF that runs JavaScript automatically when opened"
        score = 30
    strings:
        $js1 = "/JavaScript"
        $js2 = "/JS"
        $act1 = "/OpenAction"
        $act2 = "/AA"
    condition:
        uint32(0) == 0x46445025 and any of ($js*) and any of ($act*)
}

rule PDF_Launch_Action
{
    meta:
        description = "PDF with a /Launch action that can start external programs"
        score = 35
        verdict = "suspicious"
    strings:
        $l = "/Launch"
    condition:
        uint32(0) == 0x46445025 and $l
}
