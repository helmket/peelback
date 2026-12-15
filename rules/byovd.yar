rule BYOVD_Gigabyte_GDrv {
    meta:
        description = "Detects GIGABYTE gdrv.sys (CVE-2018-19320)"
    strings:
        $d1 = "\\Device\\GIO" ascii wide nocase
        $d2 = "\\DosDevices\\GIO" ascii wide nocase
        $f1 = "gdrv.sys" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule BYOVD_Intel_IQVW64E {
    meta:
        description = "Detects Intel Network Adapter Diagnostic Driver iqvw64e.sys (CVE-2015-2291)"
    strings:
        $d1 = "\\Device\\Nal" ascii wide nocase
        $d2 = "\\DosDevices\\Nal" ascii wide nocase
        $f1 = "iQVW64.SYS" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule BYOVD_Jungo_WinDriver {
    meta:
        description = "Detects Jungo WinDriver kernel driver (CVE-2024-26314)"
    strings:
        $s1 = "Jungo Connectivity" ascii wide nocase
        $s2 = "windrvr" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and all of them
}

rule BYOVD_Nvidia_NVOClock {
    meta:
        description = "Detects NVIDIA nTune nvoclock.sys physical memory driver"
    strings:
        $d1 = "NVR0Internal" ascii wide nocase
        $p1 = "NVR0INT64.pdb" ascii nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule BYOVD_MSI_RTCore64 {
    meta:
        description = "Detects Micro-Star RTCore64.sys (CVE-2019-16098)"
    strings:
        $d1 = "\\Device\\RTCore64" ascii wide nocase
        $f1 = "RTCore64.sys" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}
