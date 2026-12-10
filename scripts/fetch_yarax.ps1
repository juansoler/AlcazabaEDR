param(
    [ValidateSet("amd64", "arm64")]
    [string]$Arch = "amd64",
    [string]$Version = "v1.25.0",
    [switch]$CopyToDeploy
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$Assets = @{
    "amd64" = @{
        File   = "yara-x-capi-$Version-x86_64-pc-windows-msvc.zip"
        SHA256 = "62a4072ffea85875f3df15a7c7dca1a115b4bc4db0fd54896e11bd8efa6881c1"
    }
    "arm64" = @{
        File   = "yara-x-capi-$Version-aarch64-pc-windows-msvc.zip"
        SHA256 = "39ccf6e429a391b348fbe491fb416ecf9b5793589b41442b9b483ffa802a4806"
    }
}

$asset = $Assets[$Arch]
$url = "https://github.com/VirusTotal/yara-x/releases/download/$Version/$($asset.File)"
$destDir = Join-Path $RepoRoot "third_party\yarax\windows-$Arch"
New-Item -ItemType Directory -Force -Path $destDir | Out-Null

$tmpZip = Join-Path ([System.IO.Path]::GetTempPath()) $asset.File
Write-Host "Downloading $url ..."
Invoke-WebRequest -Uri $url -OutFile $tmpZip

$actualHash = (Get-FileHash -Path $tmpZip -Algorithm SHA256).Hash.ToLower()
if ($Version -eq "v1.25.0" -and $actualHash -ne $asset.SHA256) {
    Remove-Item -Force $tmpZip -ErrorAction SilentlyContinue
    throw "SHA-256 mismatch for $($asset.File): got $actualHash, expected $($asset.SHA256)"
}

Expand-Archive -Force -Path $tmpZip -DestinationPath $destDir
Remove-Item -Force $tmpZip -ErrorAction SilentlyContinue
Write-Host "Extracted YARA-X C-API ($Version/$Arch) to $destDir"

if ($CopyToDeploy) {
    $deployDir = Join-Path $RepoRoot "deploy"
    New-Item -ItemType Directory -Force -Path $deployDir | Out-Null
    Copy-Item -Force (Join-Path $destDir "yara_x_capi.dll") (Join-Path $deployDir "yara_x_capi.dll")
    Write-Host "Copied yara_x_capi.dll to $deployDir"
}
