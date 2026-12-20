<#
Host-only check suite, Windows-native (Windows PowerShell 5.1). Does NOT
depend on the Windows Store bash.exe. NON-MUTATING: it validates the committed
contract/fixtures in place (drift and orphans are caught, not
overwritten). Regenerate deliberately with `py -3 tools/build_contract.py`.

Fails closed. A check counts as FAILED on ANY of: the executable not being
resolvable, an invocation exception, `$?` being false after the call, or a
nonzero native exit code. Required executables are resolved before the suite
runs.

  tools\run_checks.ps1              # fast host checks (contract)
  tools\run_checks.ps1 -SelfTest    # prove a missing command makes the runner fail

Run from anywhere; paths resolve relative to the repo root.
#>
param([switch]$SelfTest)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$fail = 0

function Test-Executable($name) {
    return [bool](Get-Command $name -ErrorAction SilentlyContinue)
}

function Invoke-Check($cmd, [string[]]$cmdArgs) {
    # $true only on genuine success; $false on every failure mode.
    if (-not (Test-Executable $cmd)) {
        Write-Host "  required command not found: $cmd"
        return $false
    }
    $global:LASTEXITCODE = 0
    try {
        & $cmd @cmdArgs
    } catch {
        Write-Host "  invocation error: $($_.Exception.Message)"
        return $false
    }
    if (-not $?) { Write-Host "  command reported failure (`$? = false)"; return $false }
    if ($LASTEXITCODE -ne 0) { Write-Host "  nonzero exit code: $LASTEXITCODE"; return $false }
    return $true
}

function Run($label, $cmd, [string[]]$cmdArgs) {
    Write-Host "== $label =="
    if (-not (Invoke-Check $cmd $cmdArgs)) { Write-Host "FAILED: $label"; $script:fail = 1 }
    Write-Host ""
}

if ($SelfTest) {
    # Prove the runner treats a deliberately missing command as a failure. The
    # self-test passes iff Invoke-Check reports failure for a command that cannot
    # exist. Non-mutating: it runs nothing real.
    Write-Host "== runner self-test: a missing required command must fail =="
    $missing = "opi-nonexistent-command-" + [guid]::NewGuid().ToString("N")
    if (-not (Invoke-Check $missing @())) {
        Write-Host "SELF-TEST PASS: a missing required command is treated as failure."
        exit 0
    }
    Write-Host "SELF-TEST FAIL: a missing command was not detected as a failure."
    exit 1
}

# Resolve required executables up front so a missing tool is a clear, early
# failure rather than a confusing mid-suite error.
$required = @("py")
foreach ($exe in $required) {
    if (-not (Test-Executable $exe)) {
        Write-Host "MISSING REQUIRED EXECUTABLE: $exe"
        $fail = 1
    }
}
if ($fail -ne 0) { Write-Host "SUITE FAILED (missing prerequisites)"; exit 1 }

Run "contract"      "py" @("-3", "tools/validate_contract.py")

if ($fail -ne 0) { Write-Host "SUITE FAILED"; exit 1 }
Write-Host "SUITE PASSED"
