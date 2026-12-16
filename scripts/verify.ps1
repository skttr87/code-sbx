# Build and test gate for code-sbx (AGENTS.md sections 3 and 5).
# Usage: powershell -NoProfile -File .\scripts\verify.ps1 [-Lib] [-Test <name>] [-Full] [-Clippy] [-Ci]
# -Clippy runs only the CI clippy gate (cargo clippy -q --locked --all-targets -- -D warnings).
# -Ci (GitHub Actions): uses the cargo/rustup toolchain on PATH (the workflow sets RUSTUP_TOOLCHAIN) and the
# runner's TEMP instead of `.toolchain\` and `.tmp\`.
param([switch]$Lib, [string]$Test, [switch]$Full, [switch]$Clippy, [switch]$Ci)
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ($Ci) {
    $cargo = 'cargo'
    New-Item -ItemType Directory -Force (Join-Path $root '.tmp') | Out-Null
    $skipArgs = @()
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
# The exact clippy gate of .github\workflows\ci.yml: any warning fails. cargo finds cargo-clippy.exe through PATH.
$clippyStage = @{ Name = 'clippy'; Args = @('clippy', '-q', '--locked', '--all-targets', '--', '-D', 'warnings') }
if (-not $Ci) { $env:PATH = (Join-Path $root '.toolchain\rust\bin') + ';' + $env:PATH }
if ($Clippy) {
    $label = 'clippy'
    $stages = @($clippyStage)
} else {
    $stages = @(
        @{ Name = 'check'; Args = @('check', '-q', '--locked') },
        @{ Name = $label; Args = (@('test', '-q', '--locked') + $testArgs) }
    )
    # -Full also runs the CI clippy gate.
    if ($Full) { $stages += $clippyStage }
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
