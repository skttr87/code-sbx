# Build and test gate for code-sbx (AGENTS.md sections 3 and 5).
# Usage: powershell -NoProfile -File .\scripts\verify.ps1 [-Lib] [-Test <name>] [-Full]
param([switch]$Lib, [string]$Test, [switch]$Full)
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$env:RUSTUP_HOME = Join-Path $root '.toolchain\rustup'
$env:CARGO_HOME = Join-Path $root '.toolchain\cargo'
$env:TEMP = Join-Path $root '.tmp'
$env:TMP = $env:TEMP
$env:CARGO_TERM_COLOR = 'never'
Set-Location $root
if ($Test) { $label = "test $Test"; $testArgs = @('--test', $Test) }
elseif ($Full) { $label = 'full'; $testArgs = @() }
else { $label = 'lib'; $testArgs = @('--lib') }
$stages = @(
    @{ Name = 'check'; Args = @('check', '-q') },
    @{ Name = $label; Args = (@('test', '-q') + $testArgs) }
)
# -Full also runs clippy (audit L10) when the project toolchain has it: its deny-level lints (errors) fail the
# gate; style warnings are printed by clippy but do not fail it. cargo finds cargo-clippy.exe through PATH.
if ($Full -and (Test-Path (Join-Path $root '.toolchain\rust\bin\cargo-clippy.exe'))) {
    $env:PATH = (Join-Path $root '.toolchain\rust\bin') + ';' + $env:PATH
    $stages += @{ Name = 'clippy'; Args = @('clippy', '-q', '--all-targets') }
}
$passed = 0
foreach ($s in $stages) {
    $out = @(& '.\.toolchain\rust\bin\cargo.exe' @($s.Args) 2>&1 | ForEach-Object { "$_" })
    if ($LASTEXITCODE -ne 0) {
        Write-Output "VERIFY FAIL ($($s.Name))"
        $out | Select-Object -First 50 | ForEach-Object { Write-Output $_ }
        exit 1
    }
    foreach ($l in $out) { if ($l -match 'test result:.*?(\d+) passed') { $passed += [int]$Matches[1] } }
}
Write-Output "VERIFY PASS ($label): $passed passed"
exit 0
