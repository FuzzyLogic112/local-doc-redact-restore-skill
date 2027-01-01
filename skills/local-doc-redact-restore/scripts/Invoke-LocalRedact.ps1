<#
.SYNOPSIS
    Windows PowerShell 5.1+ UTF-8 wrapper for local-doc-redact-restore.

.DESCRIPTION
    Safely invokes redact_restore.py locally (100% offline) with UTF-8 encoding
    and proper handling of Chinese characters and spaces in file/folder paths.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-LocalRedact.ps1 `
        -Action redact -Inputs @(".\合同.docx", ".\薪资表.csv") `
        -OutDir ".\out-redacted" -Vault ".\.local-vault\session.vault.json" -Report ".\audit.md"
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("redact", "restore", "audit")]
    [string]$Action,

    [Parameter(Mandatory = $true)]
    [string[]]$Inputs,

    [string]$OutDir = "",
    [string]$Vault = "",
    [string]$ReuseVault = "",
    [ValidateSet("pii", "secrets_only")]
    [string]$Mode = "pii",
    [string]$Rules = "",
    [string[]]$Terms = @(),
    [string]$Report = "",
    [string]$JsonOut = "",
    [switch]$Strict,
    [switch]$FixMangled,
    [switch]$SanitizePaths,
    [string]$PythonExe = "python"
)

$ErrorActionPreference = "Stop"

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = $utf8NoBom
$OutputEncoding = $utf8NoBom
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$pyScript = Join-Path $scriptDir "redact_restore.py"

if (-not (Test-Path -LiteralPath $pyScript)) {
    throw "Redaction engine not found: $pyScript"
}

$pyCmd = Get-Command $PythonExe -ErrorAction SilentlyContinue
if (-not $pyCmd) {
    $pyLauncher = Get-Command "py" -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $PythonExe = "py"
        $argsList = @("-3", $pyScript, $Action)
    } else {
        throw "Python 3.9+ was not found in PATH."
    }
} else {
    $argsList = @($pyScript, $Action)
}

foreach ($item in $Inputs) {
    $argsList += $item
}

if ($OutDir)     { $argsList += @("--out-dir", $OutDir) }
if ($Vault)      { $argsList += @("--vault", $Vault) }
if ($ReuseVault) { $argsList += @("--reuse-vault", $ReuseVault) }
if ($Action -in @("redact", "audit")) {
    $argsList += @("--mode", $Mode)
    if ($Strict) { $argsList += "--strict" }
}
if ($Action -eq "redact") {
    if ($Rules) { $argsList += @("--rules", $Rules) }
    foreach ($t in $Terms) {
        if ($t) { $argsList += @("--term", $t) }
    }
}
if ($Action -eq "restore" -and $FixMangled) {
    $argsList += "--fix-mangled"
}
if ($Report)        { $argsList += @("--report", $Report) }
if ($JsonOut)       { $argsList += @("--json-out", $JsonOut) }
if ($SanitizePaths) { $argsList += "--sanitize-paths" }

$prevErrPref = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    & $PythonExe @argsList
    $exitCode = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $prevErrPref
}

exit $exitCode
