rule PE_Process_Injection_APIs
{
    meta:
        description = "Executable imports several process-injection APIs (T1055)"
        score = 30
    strings:
        $a1 = "VirtualAllocEx"
        $a2 = "WriteProcessMemory"
        $a3 = "CreateRemoteThread"
        $a4 = "NtUnmapViewOfSection"
        $a5 = "QueueUserAPC"
    condition:
        uint16(0) == 0x5A4D and 3 of them
}

rule PE_UPX_Packed
{
    meta:
        description = "Executable packed with UPX"
        score = 10
    strings:
        $u0 = "UPX0"
        $u1 = "UPX1"
    condition:
        uint16(0) == 0x5A4D and all of them
}
