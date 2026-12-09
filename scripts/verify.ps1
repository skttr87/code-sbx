# Build and test gate for code-sbx (AGENTS.md sections 3 and 5).
# Usage: powershell -NoProfile -File .\scripts\verify.ps1 [-Lib] [-Test <name>] [-Full] [-Ci]
# -Ci (GitHub Actions): uses the cargo/rustup toolchain on PATH (the workflow sets RUSTUP_TOOLCHAIN) and the
# runner's TEMP instead of `.toolchain\` and `.tmp\`, and skips the lib test that needs the project `.venv`.
param([switch]$Lib, [string]$Test, [switch]$Full, [switch]$Ci)
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ($Ci) {
    $cargo = 'cargo'
    New-Item -ItemType Directory -Force (Join-Path $root '.tmp') | Out-Null
    $skipArgs = @('--', '--skip', 'real_venv_relocates_from_short_to_long_path_with_spaces')
} else {
    $env:RUSTUP_HOME = Join-Path $root '.toolchain\rustup'
    $env:CARGO_HOME = Join-Path $root '.toolchain\cargo'
    $env:TEMP = Join-Path $root '.tmp'
    $env:TMP = $env:TEMP
    $cargo = '.\.toolchain\rust\bin\cargo.exe'
    $skipArgs = @()
}
$env:CARGO_TERM_COLOR = 'never'
Set-Location $root
if ($Test) { $label = "test $Test"; $testArgs = @('--test', $Test) }
elseif ($Full) { $label = 'full'; $testArgs = @() + $skipArgs }
else { $label = 'lib'; $testArgs = @('--lib') + $skipArgs }
$stages = @(
    @{ Name = 'check'; Args = @('check', '-q') },
    @{ Name = $label; Args = (@('test', '-q') + $testArgs) }
)
# -Full also runs clippy (audit L10) when the project toolchain has it: its deny-level lints (errors) fail the
# gate; style warnings are printed by clippy but do not fail it. cargo finds cargo-clippy.exe through PATH.
if ($Full -and $Ci) {
    $stages += @{ Name = 'clippy'; Args = @('clippy', '-q', '--all-targets') }
} elseif ($Full -and (Test-Path (Join-Path $root '.toolchain\rust\bin\cargo-clippy.exe'))) {
    $env:PATH = (Join-Path $root '.toolchain\rust\bin') + ';' + $env:PATH
    $stages += @{ Name = 'clippy'; Args = @('clippy', '-q', '--all-targets') }
}
$passed = 0
foreach ($s in $stages) {
    $out = @(& $cargo @($s.Args) 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) {
        Write-Output "VERIFY FAIL ($($s.Name))"
        $out | Select-Object -First 50 | ForEach-Object { Write-Output $_ }
        exit 1
    }
    foreach ($l in $out) { if ($l -match 'test result:.*?(\d+) passed') { $passed += [int]$Matches[1] } }
}
Write-Output "VERIFY PASS ($label): $passed passed"
exit 0
