<#
.SYNOPSIS
    OPTIONAL helper script to download and verify WinDivert 2.2.2 x64 binaries.

.DESCRIPTION
    SecureProxy runs out of the box in Zero-Driver Secure Mode without WinDivert.
    Only run this script if you explicitly want optional WinDivert Kernel Transparent Mode
    and have permitted WinDivert 2.2.2 in Windows Defender / endpoint security.
#>
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $repoRoot 'libs\windivert'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$url = 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip'
$tempZip = Join-Path $env:TEMP "WinDivert-2.2.2-A-$([Guid]::NewGuid().ToString('N')).zip"
$tempExtract = Join-Path $env:TEMP "WinDivert-extract-$([Guid]::NewGuid().ToString('N'))"

try {
    Write-Host "Downloading WinDivert 2.2.2 from $url..."
    Invoke-WebRequest -Uri $url -OutFile $tempZip -UseBasicParsing

    Expand-Archive -Path $tempZip -DestinationPath $tempExtract -Force

    $dllSrc = Join-Path $tempExtract 'WinDivert-2.2.2-A\x64\WinDivert.dll'
    $sysSrc = Join-Path $tempExtract 'WinDivert-2.2.2-A\x64\WinDivert64.sys'

    if (-not (Test-Path $dllSrc) -or -not (Test-Path $sysSrc)) {
        throw "Expected WinDivert x64 files were not found in extracted archive."
    }

    $dllDst = Join-Path $outDir 'WinDivert.dll'
    $sysDst = Join-Path $outDir 'WinDivert64.sys'

    Copy-Item -Path $dllSrc -Destination $dllDst -Force
    Copy-Item -Path $sysSrc -Destination $sysDst -Force

    $sig = Get-AuthenticodeSignature -FilePath $sysDst
    if ($sig.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
        Remove-Item -Path $dllDst, $sysDst -Force -ErrorAction SilentlyContinue
        throw "Authenticode signature verification failed for WinDivert64.sys: $($sig.Status) - $($sig.StatusMessage)"
    }

    $dllHash = (Get-FileHash -Path $dllDst -Algorithm SHA256).Hash
    $sysHash = (Get-FileHash -Path $sysDst -Algorithm SHA256).Hash

    Write-Host "Authenticode Status: $($sig.Status)"
    Write-Host "Signer: $($sig.SignerCertificate.Subject)"
    Write-Host "WinDivert.dll SHA256:   $dllHash"
    Write-Host "WinDivert64.sys SHA256: $sysHash"
}
finally {
    Remove-Item -Path $tempZip -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $tempExtract -Recurse -Force -ErrorAction SilentlyContinue
}
