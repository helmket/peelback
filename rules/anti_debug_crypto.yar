rule Crypto_AES_SBox {
    meta:
        description = "Detects standard AES forward S-box table"
    strings:
        $sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
    condition:
        $sbox
}

rule Crypto_ChaCha20_Salsa20 {
    meta:
        description = "Detects ChaCha20 / Salsa20 sigma constant"
    strings:
        $s1 = "expand 32-byte k" ascii
        $s2 = "expand 16-byte k" ascii
    condition:
        any of them
}

rule Technique_Direct_Syscall_Stub_x64 {
    meta:
        description = "Detects inline x64 direct syscall stub (mov r10, rcx; mov eax, imm32; syscall; ret)"
    strings:
        $stub = { 4C 8B D1 B8 ?? ?? 00 00 0F 05 C3 }
    condition:
        $stub
}
