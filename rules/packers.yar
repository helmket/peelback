rule Packer_VMProtect_Indicators {
    meta:
        description = "Detects VMProtect section names or SDK marker strings"
    strings:
        $s1 = ".vmp0" ascii
        $s2 = ".vmp1" ascii
        $s3 = "VMProtectBegin" ascii
        $s4 = "VMProtectEnd" ascii
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Packer_Themida_WinLicense {
    meta:
        description = "Detects Themida / WinLicense section markers"
    strings:
        $s1 = ".themida" ascii
        $s2 = ".winlice" ascii
        $s3 = "Oreans Technologies" ascii wide
    condition:
        uint16(0) == 0x5A4D and any of them
}

rule Packer_UPX_Sections {
    meta:
        description = "Detects UPX section names"
    strings:
        $u0 = "UPX0" ascii
        $u1 = "UPX1" ascii
        $u2 = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Bundler_PyInstaller_MEI {
    meta:
        description = "Detects PyInstaller MEI archive magic"
    strings:
        $mei = { 4D 45 49 0C 0B 0A 0B 0E }
    condition:
        $mei
}

rule Bundler_Costura_Fody {
    meta:
        description = "Detects .NET Costura.Fody embedded compressed assemblies"
    strings:
        $c1 = "costura." ascii
        $c2 = ".dll.compressed" ascii
    condition:
        all of them
}
