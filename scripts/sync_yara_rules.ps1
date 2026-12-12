param(
    [switch]$IncludeReversingLabs
)

$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$ForgeDir = Join-Path $RepoRoot "rules\yara\yaraforge"
New-Item -ItemType Directory -Force -Path $ForgeDir | Out-Null

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sentinel_yara_sync_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ForgeZip = Join-Path $TmpDir "yara-forge-rules-core.zip"
    $ForgeURL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
    Write-Host "Downloading YARA Forge Core from $ForgeURL ..."
    Invoke-WebRequest -Uri $ForgeURL -OutFile $ForgeZip

    $ForgeExtract = Join-Path $TmpDir "forge"
    Expand-Archive -Force -Path $ForgeZip -DestinationPath $ForgeExtract
    $SrcFile = Join-Path $ForgeExtract "packages\core\yara-rules-core.yar"
    if (-not (Test-Path $SrcFile)) {
        throw "Expected $SrcFile inside yara-forge-rules-core.zip"
    }

    $DestFile = Join-Path $ForgeDir "yara-rules-core.yar"
    Copy-Item -Force $SrcFile $DestFile
    $SizeMB = [Math]::Round((Get-Item $DestFile).Length / 1MB, 2)
    $RuleCount = (Select-String -Path $DestFile -Pattern '^\s*(?:(?:private|global)\s+)*rule\s+\w+').Count
    Write-Host "Updated $DestFile ($RuleCount rules, $SizeMB MiB)"

    if ($IncludeReversingLabs) {
        $RLZip = Join-Path $TmpDir "reversinglabs.zip"
        $RLURL = "https://github.com/reversinglabs/reversinglabs-yara-rules/archive/refs/heads/develop.zip"
        Write-Host "Downloading ReversingLabs YARA rules from $RLURL ..."
        Invoke-WebRequest -Uri $RLURL -OutFile $RLZip

        $RLExtract = Join-Path $TmpDir "rl"
        Expand-Archive -Force -Path $RLZip -DestinationPath $RLExtract

        $RLDest = Join-Path $RepoRoot "rules\windows\reversinglabs"
        if (Test-Path $RLDest) { Remove-Item -Recurse -Force $RLDest }
        New-Item -ItemType Directory -Force -Path $RLDest | Out-Null

        $RLFiles = Get-ChildItem -Path $RLExtract -Recurse -Include *.yar, *.yara
        foreach ($f in $RLFiles) {
            Copy-Item -Force $f.FullName (Join-Path $RLDest $f.Name)
        }
        Write-Host "Copied $($RLFiles.Count) ReversingLabs rule files to $RLDest"
    }
}
finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
