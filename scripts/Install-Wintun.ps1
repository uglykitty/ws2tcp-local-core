# Stage the official DLL and its license next to a Windows executable.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('amd64','arm64')][string]$Architecture,
    [Parameter(Mandatory)][string]$Destination,
    [string]$Archive
)
$ErrorActionPreference = 'Stop'
$sha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $temp | Out-Null
try {
    $zip = Join-Path $temp 'wintun.zip'
    if ($Archive) {
        Copy-Item -LiteralPath $Archive -Destination $zip
    } else {
        curl.exe --fail --location --retry 3 --output $zip https://www.wintun.net/builds/wintun-0.14.1.zip
        if ($LASTEXITCODE -ne 0) { throw 'Failed to download Wintun' }
    }
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $sha256) {
        throw 'Wintun 0.14.1 archive SHA-256 mismatch'
    }
    Expand-Archive -LiteralPath $zip -DestinationPath $temp
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    Copy-Item -LiteralPath "$temp/wintun/bin/$Architecture/wintun.dll" -Destination $Destination -Force
    Copy-Item -LiteralPath "$temp/wintun/LICENSE.txt" -Destination "$Destination/Wintun-LICENSE.txt" -Force
} finally {
    Remove-Item -LiteralPath $temp -Recurse -Force
}
