$ErrorActionPreference = 'Stop'

$backends = @(
    @{
        Path = 'mergen/lifter.exe'
        Url = 'https://github.com/NaC-L/Mergen/releases/download/v0.7/lifter-windows-iced.exe'
        Sha256 = '6dc014b100d0ce2f8d5c6156c2a3786783a8014f8bf4cc20faafad5ce9d366b6'
    },
    @{
        Path = 'novmp/NoVmp.exe'
        Url = 'https://github.com/can1357/NoVmp/releases/download/v1.0.6/NoVmp.exe'
        Sha256 = '545788e150e9fab8f16fc157669ee42fe7c636b2a7cb0b8b8e0622af3455401c'
    }
)

foreach ($backend in $backends) {
    $target = Join-Path $PSScriptRoot $backend.Path
    if (Test-Path -LiteralPath $target) {
        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $backend.Sha256) {
            throw "Existing backend at $target differs from the pinned release. Move it or pass its path to the CLI."
        }
        Write-Output "Verified $($backend.Path)"
        continue
    }

    New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force | Out-Null
    $temporary = "$target.$([guid]::NewGuid().ToString('N')).download"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $backend.Url -OutFile $temporary
        if ((Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash -ne $backend.Sha256) {
            throw "SHA-256 mismatch for $($backend.Url)"
        }
        Move-Item -LiteralPath $temporary -Destination $target
        Write-Output "Installed $($backend.Path)"
    } finally {
        if (Test-Path -LiteralPath $temporary) {
            Remove-Item -LiteralPath $temporary
        }
    }
}
