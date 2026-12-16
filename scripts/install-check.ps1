<#
.SYNOPSIS
  Automated install checks for a code-sbx release zip on this PC (M011 Step 6a).

.DESCRIPTION
  Unzips the release into .tmp\install-check\ and runs:
    1 hard path (spaces, non-ASCII, > 120 chars): setup + self-test --isolation
    2 root ACLs after the first start
    3 DLL plant in the install root (module paths sampled by PID)
    4 interrupted download (fresh short-path install, setup without --cache-dir, child PID ended), then a rerun
    5 UNC refusal through \\localhost\<drive>$ (SKIP when the admin share is not reachable)
    6 headless flow: log, cleanup-host --dry-run, cleanup-host (never --profile)
    7 OneDrive warning (OneDrive set in the child's environment only)
  Prints one PASS/FAIL/SKIP line per check, writes .tmp\install-check\results.txt and exits 1 on any FAIL.
  Processes are only ever ended by the exact PID this script started. Never runs cleanup-host --profile.

.PARAMETER Zip
  Release zip. Default: newest dist\code-sbx-v*-win64.zip (built with scripts\package.py when missing).

.PARAMETER CacheDir
  Folder with the pinned archives under their exact names (setup --cache-dir). Default: the first existing
  of .tmp\m009-accept\.cache and .tmp\m005-cache.

.PARAMETER Checks
  Subset of checks to run (default 1..7). 2, 3, 5, 6 and 7 need the hard-path install of check 1.

.PARAMETER KeepInstalls
  Keep the unzipped installs even when every check passed.

.PARAMETER TimeoutSec
  Timeout per child process (default 1800 s). On a timeout the exact child PID is ended.
#>
[CmdletBinding()]
param(
    [string]$Zip,
    [string]$CacheDir,
    [string[]]$Checks = @('1', '2', '3', '4', '5', '6', '7'),
    [switch]$KeepInstalls,
    [int]$TimeoutSec = 1800
)

$ErrorActionPreference = 'Stop'
# `-File script.ps1 -Checks 1,2,3` passes one string: accept comma/space lists
$Checks = @(($Checks -join ',') -split '[,\s]+' | Where-Object { $_ } | ForEach-Object { [int]$_ })
$Project = Split-Path -Parent $PSScriptRoot
$Work = Join-Path $Project '.tmp\install-check'
$LogDir = Join-Path $Work 'logs'
$ResultsFile = Join-Path $Work 'results.txt'
$started = Get-Date

# build env (AGENTS.md section 3): temp files stay inside the project
$env:TEMP = Join-Path $Project '.tmp'
$env:TMP = $env:TEMP
$env:RUSTUP_HOME = Join-Path $Project '.toolchain\rustup'
$env:CARGO_HOME = Join-Path $Project '.toolchain\cargo'
$env:PIP_CACHE_DIR = Join-Path $Project '.tmp\pip-cache'

# ---------------------------------------------------------------- helpers (native)
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class CsbxCheck {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint info, byte[] sd, uint len, out uint need);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(byte[] sd, uint rev, uint info, out IntPtr s, IntPtr len);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint rev, uint info, out IntPtr s, IntPtr len);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s, uint rev, out IntPtr sd, IntPtr len);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr p);
    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertSidToStringSidW(IntPtr sid, out IntPtr s);
    [DllImport("advapi32.dll")]
    static extern IntPtr FreeSid(IntPtr sid);

    public const uint DACL = 4, LABEL = 0x10;

    /// Stored security descriptor (DACL and/or label) of the object itself, as SDDL (links not followed).
    public static string StoredSddl(string path, uint info) {
        using (SafeFileHandle h = CreateFileW(path, 0x20000, 7, IntPtr.Zero, 3, 0x02000000 | 0x00200000, IntPtr.Zero)) {
            if (h.IsInvalid) throw new IOException("CreateFileW failed " + Marshal.GetLastWin32Error() + ": " + path);
            uint need;
            GetKernelObjectSecurity(h, info, null, 0, out need);
            byte[] buf = new byte[need];
            if (!GetKernelObjectSecurity(h, info, buf, need, out need))
                throw new IOException("GetKernelObjectSecurity failed " + Marshal.GetLastWin32Error() + ": " + path);
            IntPtr s;
            if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(buf, 1, info, out s, IntPtr.Zero))
                throw new IOException("ConvertSecurityDescriptorToString failed " + Marshal.GetLastWin32Error());
            string r = Marshal.PtrToStringUni(s);
            LocalFree(s);
            return r;
        }
    }

    /// An expected SDDL in the form Windows renders it (round trip, like normalize_sddl in acl.rs tests).
    public static string Normalize(string sddl, uint info) {
        IntPtr sd;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, IntPtr.Zero))
            throw new ArgumentException("bad SDDL " + sddl);
        IntPtr s;
        ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, info, out s, IntPtr.Zero);
        string r = Marshal.PtrToStringUni(s);
        LocalFree(s);
        LocalFree(sd);
        return r;
    }

    public static string AppContainerSid(string name) {
        IntPtr sid;
        int hr = DeriveAppContainerSidFromAppContainerName(name, out sid);
        if (hr != 0) throw new Exception("DeriveAppContainerSidFromAppContainerName hr=" + hr);
        IntPtr s;
        ConvertSidToStringSidW(sid, out s);
        string r = Marshal.PtrToStringUni(s);
        LocalFree(s);
        FreeSid(sid);
        return r;
    }

    static uint U32(byte[] b, long o) { return BitConverter.ToUInt32(b, (int)o); }
    static ushort U16(byte[] b, long o) { return BitConverter.ToUInt16(b, (int)o); }

    /// DLL names in the import and delay-import tables of a PE file.
    public static string[] Imports(string path) {
        byte[] b = File.ReadAllBytes(path);
        long pe = U32(b, 0x3C);
        if (U32(b, pe) != 0x4550) throw new Exception("not a PE file");
        int nsec = U16(b, pe + 6);
        int optSize = U16(b, pe + 20);
        long opt = pe + 24;
        bool plus = U16(b, opt) == 0x20B;
        long dirs = opt + (plus ? 112 : 96);
        long secs = opt + optSize;
        Func<uint, long> rva2off = (uint rva) => {
            for (int i = 0; i < nsec; i++) {
                long s = secs + 40 * i;
                uint va = U32(b, s + 12), vsz = U32(b, s + 8), raw = U32(b, s + 20), rsz = U32(b, s + 16);
                uint size = Math.Max(vsz, rsz);
                if (rva >= va && rva < va + size) return rva - va + raw;
            }
            return -1;
        };
        Func<long, string> cstr = (long o) => {
            int e = (int)o;
            while (b[e] != 0) e++;
            return System.Text.Encoding.ASCII.GetString(b, (int)o, e - (int)o);
        };
        List<string> names = new List<string>();
        uint imp = U32(b, dirs + 8 * 1);
        if (imp != 0) {
            for (long d = rva2off(imp); ; d += 20) {
                uint nameRva = U32(b, d + 12);
                if (nameRva == 0) break;
                names.Add(cstr(rva2off(nameRva)));
            }
        }
        uint dimp = U32(b, dirs + 8 * 13);
        if (dimp != 0) {
            for (long d = rva2off(dimp); ; d += 32) {
                uint nameRva = U32(b, d + 4);
                if (nameRva == 0) break;
                names.Add(cstr(rva2off(nameRva)));
            }
        }
        return names.ToArray();
    }
}
'@

$script:Results = New-Object System.Collections.Generic.List[string]
$script:AnyFail = $false

function Write-Result {
    param([string]$Check, [ValidateSet('PASS', 'FAIL', 'SKIP')][string]$Verdict, [string]$Reason, [string[]]$Evidence = @())
    $line = '{0} | {1} | {2}' -f $Verdict, $Check, $Reason
    if ($Verdict -eq 'FAIL') { $script:AnyFail = $true }
    Write-Host $line
    $script:Results.Add($line)
    foreach ($e in $Evidence) { $script:Results.Add("    $e") }
}

function Add-Note([string]$Text) {
    Write-Host "  $Text"
    $script:Results.Add("  note: $Text")
}

# Start an exe as a child, keep its exact PID, wait (optionally calling $WhileRunning about every 200 ms).
# On a timeout only that PID is ended.
function Invoke-Child {
    param([string]$Exe, [string]$ArgLine, [string]$Tag, [scriptblock]$WhileRunning, [hashtable]$ChildEnv = @{})
    $out = Join-Path $LogDir "$Tag.out.txt"
    $err = Join-Path $LogDir "$Tag.err.txt"
    $saved = @{}
    foreach ($k in $ChildEnv.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $ChildEnv[$k]) }
    try {
        $p = Start-Process -FilePath $Exe -ArgumentList $ArgLine -NoNewWindow -PassThru -WorkingDirectory $Work `
            -RedirectStandardOutput $out -RedirectStandardError $err
    } finally {
        foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k]) }
    }
    $null = $p.Handle  # keeps the exit code readable
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $timedOut = $false
    $stoppedByCaller = $false
    while (-not $p.HasExited) {
        if ($WhileRunning) {
            if ((& $WhileRunning $p) -eq 'stopped') { $stoppedByCaller = $true }
        }
        if ($sw.Elapsed.TotalSeconds -gt $TimeoutSec) {
            $timedOut = $true
            try { Stop-Process -Id $p.Id -Force -ErrorAction Stop } catch {}
            break
        }
        Start-Sleep -Milliseconds 200
    }
    $p.WaitForExit()
    $o = if (Test-Path -LiteralPath $out) { Get-Content -LiteralPath $out -Encoding UTF8 -Raw } else { '' }
    $e = if (Test-Path -LiteralPath $err) { Get-Content -LiteralPath $err -Encoding UTF8 -Raw } else { '' }
    if ($null -eq $o) { $o = '' }
    if ($null -eq $e) { $e = '' }
    [pscustomobject]@{
        Pid = $p.Id; ExitCode = $p.ExitCode; Out = $o; Err = $e; All = "$o`n$e"; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        TimedOut = $timedOut; Stopped = $stoppedByCaller
    }
}

function Get-Lines([string]$Text, [string]$Pattern) {
    @($Text -split "`r?`n" | Where-Object { $_ -match $Pattern } | ForEach-Object { $_.Trim() })
}

function Invoke-Cleanup([string]$Root, [string]$Tag) {
    $r = Invoke-Child -Exe (Join-Path $Root 'code-sbx.exe') -ArgLine 'cleanup-host' -Tag $Tag
    Add-Note "cleanup-host after a timeout ($Root): exit $($r.ExitCode)"
}

function Remove-Tree([string]$Path) {
    for ($i = 0; $i -lt 3 -and (Test-Path -LiteralPath $Path); $i++) {
        try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Seconds 2 }
    }
    -not (Test-Path -LiteralPath $Path)
}

# ---------------------------------------------------------------- inputs
if (-not $Zip) {
    $z = Get-ChildItem -Path (Join-Path $Project 'dist') -Filter 'code-sbx-v*-win64.zip' -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $z) {
        Write-Host 'no release zip in dist\: building it with scripts\package.py'
        & (Join-Path $Project '.venv\Scripts\python.exe') (Join-Path $Project 'scripts\package.py')
        if ($LASTEXITCODE -ne 0) { throw "package.py failed ($LASTEXITCODE)" }
        $z = Get-ChildItem -Path (Join-Path $Project 'dist') -Filter 'code-sbx-v*-win64.zip' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    }
    $Zip = $z.FullName
}
$Zip = (Resolve-Path -LiteralPath $Zip).Path
if (-not $CacheDir) {
    foreach ($c in @('.tmp\m009-accept\.cache', '.tmp\m005-cache')) {
        $p = Join-Path $Project $c
        if ((Test-Path -LiteralPath $p) -and (Get-ChildItem -LiteralPath $p -File).Count -gt 0) { $CacheDir = $p; break }
    }
    if (-not $CacheDir) { throw 'no cache dir found; pass -CacheDir' }
}
$CacheDir = (Resolve-Path -LiteralPath $CacheDir).Path

# ---------------------------------------------------------------- layout
if (Test-Path -LiteralPath $Work) {
    if (-not (Remove-Tree $Work)) { throw "cannot clean $Work" }
}
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$nonAscii = "T$([char]0xE9)st $([char]0xFC)n$([char]0xEF) folder"
$hardParent = Join-Path $Work $nonAscii
$base = Join-Path $hardParent 'x'
$padLen = [Math]::Max(10, 125 - ($base.Length + '\code-sbx'.Length) + 1)
$pad = ('long path padding ' * 10).Substring(0, $padLen).TrimEnd()
if ($pad.EndsWith('.')) { $pad += 'x' }
$hardUnzip = Join-Path $hardParent $pad
$hardRoot = Join-Path $hardUnzip 'code-sbx'
$hardExe = Join-Path $hardRoot 'code-sbx.exe'
$shortUnzip = Join-Path $Work 's'
$shortRoot = Join-Path $shortUnzip 'code-sbx'
$shortExe = Join-Path $shortRoot 'code-sbx.exe'

$script:Results.Add("code-sbx install checks $(Get-Date -Format s)")
$script:Results.Add("zip: $Zip")
$script:Results.Add("cache dir: $CacheDir")
$script:Results.Add("hard-path root ($($hardRoot.Length) chars): $hardRoot")
$script:Results.Add("short-path root: $shortRoot")
Write-Host "zip: $Zip"
Write-Host "cache dir: $CacheDir"
Write-Host "hard-path root ($($hardRoot.Length) chars): $hardRoot"

Add-Type -AssemblyName System.IO.Compression.FileSystem
$needHard = @($Checks | Where-Object { $_ -ne 4 }).Count -gt 0
$hardReady = $false
if ($needHard) {
    New-Item -ItemType Directory -Force -Path $hardUnzip | Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $hardUnzip)
}

# ---------------------------------------------------------------- 1 hard path
if ($Checks -contains 1) {
    $r = Invoke-Child -Exe $hardExe -ArgLine "setup --accept-host-changes --cache-dir `"$CacheDir`"" -Tag '1-setup'
    if ($r.TimedOut) { Invoke-Cleanup $hardRoot '1-cleanup' }
    $warn = Get-Lines $r.All 'longer than 120 characters'
    $fin = Get-Lines $r.All 'Setup finished'
    $dl = Get-Lines $r.All '^Downloading '
    $ev = @("setup exit $($r.ExitCode) in $($r.Seconds) s", "warning line: $($warn -join ' / ')", "finish line: $($fin -join ' / ')")
    if ($dl.Count) { $ev += "downloads (cache incomplete): $($dl -join ' / ')" }
    if ($r.ExitCode -ne 0 -or -not $warn -or -not $fin) {
        $ev += "stderr: $(($r.Err.Trim() -split "`r?`n" | Select-Object -Last 5) -join ' / ')"
        Write-Result '1 hard path' 'FAIL' 'setup did not finish with the long-path warning' $ev
    } else {
        $hardReady = $true
        $s = Invoke-Child -Exe $hardExe -ArgLine 'self-test --isolation --accept-host-changes' -Tag '1-selftest'
        if ($s.TimedOut) { Invoke-Cleanup $hardRoot '1-selftest-cleanup' }
        $ev += "self-test --isolation exit $($s.ExitCode) in $($s.Seconds) s"
        $ev += (Get-Lines $s.All 'FAIL|overall|passed|result' | Select-Object -First 6 | ForEach-Object { "self-test: $_" })
        if ($s.ExitCode -eq 0) {
            Write-Result '1 hard path' 'PASS' 'setup exit 0 with long-path warning + Setup finished; self-test --isolation exit 0' $ev
        } else {
            Write-Result '1 hard path' 'FAIL' "self-test --isolation exit $($s.ExitCode)" $ev
        }
    }
} elseif ($needHard) {
    $hardReady = Test-Path -LiteralPath (Join-Path $hardRoot 'tools')
}

# ---------------------------------------------------------------- 2 root ACLs
if ($Checks -contains 2) {
    if (-not $hardReady) {
        Write-Result '2 root ACLs' 'SKIP' 'hard-path install not set up (check 1)'
    } else {
        $u = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $ac = [CsbxCheck]::AppContainerSid('CodeSbx.Cmd')
        $D = [CsbxCheck]::DACL
        $wantDir = [CsbxCheck]::Normalize("D:P(A;OICI;FA;;;$u)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", $D)
        $wantFile = [CsbxCheck]::Normalize("D:P(A;;FA;;;$u)(A;;FA;;;SY)(A;;FA;;;BA)", $D)
        $wantWs = [CsbxCheck]::Normalize("D:P(A;OICI;FA;;;$u)(A;OICI;0x1301bf;;;$ac)S:(ML;OICI;NW;;;LW)", $D -bor [CsbxCheck]::LABEL)
        $rootItems = @('code-sbx.exe', 'setup.bat', 'diagnose.bat', 'updater.bat', 'code-sbx.old.exe', 'sandbox.toml', 'sandbox.local.toml', 'branding', '.cache',
            'readme.md', 'security.md', 'contributing.md', 'license', 'notice', 'third_party_notices.txt')
        $bad = @()
        $ev = @()
        $checked = 0
        $targets = @(Get-Item -LiteralPath $hardRoot -Force)
        foreach ($it in Get-ChildItem -LiteralPath $hardRoot -Force) {
            if ($rootItems -contains $it.Name.ToLowerInvariant()) {
                $targets += $it
                if ($it.PSIsContainer -and -not ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    $targets += @(Get-ChildItem -LiteralPath $it.FullName -Recurse -Force)
                }
            }
        }
        foreach ($t in $targets) {
            $sddl = [CsbxCheck]::StoredSddl($t.FullName, $D)
            $want = if ($t.PSIsContainer) { $wantDir } else { $wantFile }
            $rel = $t.FullName.Substring($hardRoot.Length).TrimStart('\'); if (-not $rel) { $rel = '<root>' }
            $checked++
            if ($sddl -ne $want) { $bad += "$rel = $sddl" }
            if ($rel -eq '<root>' -or $rel -eq 'code-sbx.exe') { $ev += "$rel = $sddl" }
        }
        # no broad group on any top-level item (incl. policy folders and unknown items)
        $broad = @()
        foreach ($t in @(Get-Item -LiteralPath $hardRoot -Force) + @(Get-ChildItem -LiteralPath $hardRoot -Force)) {
            $sddl = [CsbxCheck]::StoredSddl($t.FullName, $D)
            if ($sddl -match ';(AU|BU|WD)\)') { $broad += "$($t.Name) = $sddl" }
        }
        $wsRaw = [CsbxCheck]::StoredSddl((Join-Path $hardRoot 'workspace'), $D -bor [CsbxCheck]::LABEL)
        # SetSecurityInfo (apply_dir_policy) also sets the auto-inherited control flag (`AI`); it changes no entry
        $ws = $wsRaw -replace '([DS]:P?)AI\(', '$1('
        $ev += "workspace stored = $wsRaw"
        $ev += "want dir  = $wantDir"
        $ev += "want file = $wantFile"
        $ev += "workspace = $ws"
        $ev += "want ws   = $wantWs"
        $ev += "items checked: $checked"
        if ($bad.Count) { $ev += $bad | ForEach-Object { "MISMATCH $_" } }
        if ($broad.Count) { $ev += $broad | ForEach-Object { "BROAD ACE $_" } }
        if ($bad.Count -eq 0 -and $broad.Count -eq 0 -and $ws -eq $wantWs) {
            Write-Result '2 root ACLs' 'PASS' "root + $($checked - 1) root items host-only protected; workspace ACL as expected; no AU/BU/WD" $ev
        } else {
            Write-Result '2 root ACLs' 'FAIL' "$($bad.Count) mismatch(es), $($broad.Count) broad ACE(s), workspace match: $($ws -eq $wantWs)" $ev
        }
    }
}

# ---------------------------------------------------------------- 3 DLL plant
if ($Checks -contains 3) {
    if (-not $hardReady) {
        Write-Result '3 DLL plant' 'SKIP' 'hard-path install not set up (check 1)'
    } elseif (-not [Environment]::Is64BitProcess) {
        Write-Result '3 DLL plant' 'SKIP' 'this PowerShell is 32-bit; cannot list the modules of a 64-bit process'
    } else {
        $sys32 = [Environment]::SystemDirectory
        $kd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs'
        $known = @($kd.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' -and $_.Value -is [string] } |
            ForEach-Object { $_.Value.ToLowerInvariant() })
        $imports = @([CsbxCheck]::Imports($hardExe) | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
        $plantable = @($imports | Where-Object {
                $_ -notlike 'api-ms-*' -and $_ -notlike 'ext-ms-*' -and ($known -notcontains $_) -and (Test-Path -LiteralPath (Join-Path $sys32 $_))
            })
        $planted = @()
        foreach ($n in $plantable) {
            Copy-Item -LiteralPath (Join-Path $sys32 $n) -Destination (Join-Path $hardRoot $n)
            $planted += $n
        }
        $state = @{ Mods = @{}; Samples = 0 }
        $sampler = {
            param($proc)
            try {
                $mods = (Get-Process -Id $proc.Id -ErrorAction Stop).Modules
                foreach ($m in $mods) { if ($m.FileName) { $state.Mods[$m.FileName.ToLowerInvariant()] = $true } }
                $state.Samples++
            } catch {}
        }
        $s = Invoke-Child -Exe $hardExe -ArgLine 'self-test --isolation --accept-host-changes' -Tag '3-selftest-planted' -WhileRunning $sampler
        if ($s.TimedOut) { Invoke-Cleanup $hardRoot '3-cleanup' }
        $rootLc = $hardRoot.ToLowerInvariant()
        $fromRoot = @($state.Mods.Keys | Where-Object { (Split-Path -Parent $_) -eq $rootLc -and $_ -ne $hardExe.ToLowerInvariant() })
        $ev = @("imports: $($imports -join ', ')", "planted (non-KnownDLL, from $sys32): $($planted -join ', ')",
            "self-test --isolation exit $($s.ExitCode) in $($s.Seconds) s, module samples: $($state.Samples), distinct modules: $($state.Mods.Count)")
        foreach ($n in $planted) {
            $hit = @($state.Mods.Keys | Where-Object { (Split-Path -Leaf $_) -eq $n })
            $ev += "$n loaded from: $(if ($hit) { $hit -join '; ' } else { '(not seen loaded)' })"
        }
        foreach ($n in $planted) { Remove-Item -LiteralPath (Join-Path $hardRoot $n) -Force }
        $left = @($planted | Where-Object { Test-Path -LiteralPath (Join-Path $hardRoot $_) })
        $ev += "planted copies removed: $(if ($left.Count) { 'NO: ' + ($left -join ', ') } else { 'yes' })"
        if ($planted.Count -eq 0) {
            Write-Result '3 DLL plant' 'SKIP' 'no non-KnownDLL import found to plant' $ev
        } elseif ($state.Samples -eq 0) {
            Write-Result '3 DLL plant' 'FAIL' 'no module sample taken' $ev
        } elseif ($fromRoot.Count) {
            Write-Result '3 DLL plant' 'FAIL' "module(s) loaded from the install root: $($fromRoot -join ', ')" $ev
        } elseif ($s.ExitCode -ne 0) {
            Write-Result '3 DLL plant' 'FAIL' "no module from the root, but self-test --isolation exit $($s.ExitCode)" $ev
        } else {
            Write-Result '3 DLL plant' 'PASS' "$($planted.Count) DLL(s) planted, none loaded from the root; self-test exit 0" $ev
        }
    }
}

# ---------------------------------------------------------------- 5 UNC refusal
if ($Checks -contains 5) {
    if (-not $hardReady) {
        Write-Result '5 UNC refusal' 'SKIP' 'hard-path install not set up (check 1)'
    } else {
        $drive = $hardRoot.Substring(0, 1)
        $uncRoot = '\\localhost\' + $drive + '$' + $hardRoot.Substring(2)
        $uncExe = Join-Path $uncRoot 'code-sbx.exe'
        $reach = $false
        $why = ''
        try { $reach = Test-Path -LiteralPath $uncExe -ErrorAction Stop } catch { $why = $_.Exception.Message }
        if (-not $reach) {
            if (-not $why) { $why = 'Test-Path returned false' }
            Write-Result '5 UNC refusal' 'SKIP' "admin share \\localhost\$drive`$ not reachable for this token ($why)"
        } else {
            $r = Invoke-Child -Exe $uncExe -ArgLine "setup --accept-host-changes --cache-dir `"$CacheDir`"" -Tag '5-unc-setup'
            $ref = Get-Lines $r.All 'must run from a local drive'
            $ev = @("exe: $uncExe", "exit $($r.ExitCode)", "refusal: $($ref -join ' / ')")
            if ($r.ExitCode -ne 0 -and $ref) {
                Write-Result '5 UNC refusal' 'PASS' 'refused with the local-drive message, non-zero exit' $ev
            } else {
                $ev += "output: $(($r.All.Trim() -split "`r?`n" | Select-Object -Last 5) -join ' / ')"
                Write-Result '5 UNC refusal' 'FAIL' 'no local-drive refusal' $ev
            }
        }
    }
}

# ---------------------------------------------------------------- 7 OneDrive warning
if ($Checks -contains 7) {
    if (-not $hardReady) {
        Write-Result '7 OneDrive warning' 'SKIP' 'hard-path install not set up (check 1)'
    } else {
        $r = Invoke-Child -Exe $hardExe -ArgLine "setup --accept-host-changes --cache-dir `"$CacheDir`"" -Tag '7-onedrive-setup' -ChildEnv @{ OneDrive = $hardParent }
        if ($r.TimedOut) { Invoke-Cleanup $hardRoot '7-cleanup' }
        $w = Get-Lines $r.All 'OneDrive-synced'
        $fin = Get-Lines $r.All 'Setup finished'
        $ev = @("OneDrive (child only) = $hardParent", "exit $($r.ExitCode) in $($r.Seconds) s", "warning: $($w -join ' / ')", "finish: $($fin -join ' / ')")
        if ($r.ExitCode -eq 0 -and $w -and $fin) {
            Write-Result '7 OneDrive warning' 'PASS' 'warning printed, setup finished (exit 0)' $ev
        } else {
            Write-Result '7 OneDrive warning' 'FAIL' 'warning missing or setup did not finish' $ev
        }
    }
}

# ---------------------------------------------------------------- 6 headless flow
if ($Checks -contains 6) {
    if (-not $hardReady) {
        Write-Result '6 headless flow' 'SKIP' 'hard-path install not set up (check 1)'
    } else {
        $l = Invoke-Child -Exe $hardExe -ArgLine 'log' -Tag '6-log'
        $d = Invoke-Child -Exe $hardExe -ArgLine 'cleanup-host --dry-run' -Tag '6-cleanup-dry'
        $c = Invoke-Child -Exe $hardExe -ArgLine 'cleanup-host' -Tag '6-cleanup'
        $sec = Get-Lines $l.All 'security\.log'
        $ev = @("log exit $($l.ExitCode); security.log lines: $($sec.Count) (first: $($sec | Select-Object -First 1))",
            "cleanup-host --dry-run exit $($d.ExitCode): $(($d.All.Trim() -split "`r?`n" | Select-Object -Last 3) -join ' / ')",
            "cleanup-host exit $($c.ExitCode): $(($c.All.Trim() -split "`r?`n" | Select-Object -Last 3) -join ' / ')")
        if ($l.ExitCode -eq 0 -and $sec.Count -gt 0 -and $d.ExitCode -eq 0 -and $c.ExitCode -eq 0) {
            Write-Result '6 headless flow' 'PASS' 'log, cleanup-host --dry-run, cleanup-host all exit 0' $ev
        } else {
            Write-Result '6 headless flow' 'FAIL' 'a command failed' $ev
        }
    }
}

# ---------------------------------------------------------------- 4 interrupted download
if ($Checks -contains 4) {
    New-Item -ItemType Directory -Force -Path $shortUnzip | Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory($Zip, $shortUnzip)
    $cache = Join-Path $shortRoot '.cache'
    $kill = @{ Done = $false; Part = ''; Size = 0; Started = Get-Date }
    $watch = {
        param($proc)
        if ($kill.Done) { return }
        if (Test-Path -LiteralPath $cache) {
            foreach ($f in [IO.Directory]::GetFiles($cache, '*.part')) {
                $len = (New-Object IO.FileInfo $f).Length
                if ($len -gt 1MB) {
                    $kill.Part = $f; $kill.Size = $len
                    Stop-Process -Id $proc.Id -Force
                    $kill.Done = $true
                    return 'stopped'
                }
            }
        }
        if (((Get-Date) - $kill.Started).TotalSeconds -gt 600) {
            Stop-Process -Id $proc.Id -Force
            $kill.Done = $true
            $kill.Part = '(none past 1 MB within 600 s)'
            return 'stopped'
        }
    }
    $r1 = Invoke-Child -Exe $shortExe -ArgLine 'setup --accept-host-changes' -Tag '4-setup-interrupted' -WhileRunning $watch
    $partsAfterKill = @(if (Test-Path -LiteralPath $cache) { Get-ChildItem -LiteralPath $cache -Filter '*.part' | ForEach-Object { "$($_.Name) $($_.Length) B" } })
    $ev = @("interrupted run: pid $($r1.Pid) ended by PID at $($kill.Part) ($($kill.Size) B), exit $($r1.ExitCode)",
        ".part after the kill: $($partsAfterKill -join ', ')")
    $r2 = Invoke-Child -Exe $shortExe -ArgLine 'setup --accept-host-changes' -Tag '4-setup-rerun'
    if ($r2.TimedOut) { Invoke-Cleanup $shortRoot '4-cleanup' }
    $dl = Get-Lines $r2.All '^Downloading '
    $ok = Get-Lines $r2.All 'SHA-256 ok'
    $mm = Get-Lines $r2.All 'mismatch'
    $fin = Get-Lines $r2.All 'Setup finished'
    $left = @(Get-ChildItem -LiteralPath $cache -Recurse -Filter '*.part' -ErrorAction SilentlyContinue)
    # the downloaded archives must equal the pinned copies in the cache dir (same names)
    $same = 0; $diff = @()
    foreach ($f in Get-ChildItem -LiteralPath $cache -File) {
        $ref = Join-Path $CacheDir $f.Name
        if (Test-Path -LiteralPath $ref) {
            if ((Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $ref -Algorithm SHA256).Hash) { $same++ } else { $diff += $f.Name }
        }
    }
    $ev += "rerun exit $($r2.ExitCode) in $($r2.Seconds) s; downloads $($dl.Count), 'SHA-256 ok' $($ok.Count), mismatch lines $($mm.Count)"
    $ev += "finish: $($fin -join ' / ')"
    $ev += ".part left: $($left.Count); archives equal to the cache dir copies: $same, different: $($diff -join ', ')"
    if (-not $kill.Done -or $kill.Size -le 1MB) {
        Write-Result '4 interrupted download' 'FAIL' 'the download was not interrupted as planned' $ev
    } elseif ($r2.ExitCode -eq 0 -and $fin -and $left.Count -eq 0 -and $dl.Count -gt 0 -and $ok.Count -eq $dl.Count -and $mm.Count -eq 0 -and $diff.Count -eq 0) {
        Write-Result '4 interrupted download' 'PASS' "interrupted past 1 MB, rerun exit 0, $($ok.Count)/$($dl.Count) SHA-256 ok, no .part" $ev
    } else {
        $ev += "stderr: $(($r2.Err.Trim() -split "`r?`n" | Select-Object -Last 5) -join ' / ')"
        Write-Result '4 interrupted download' 'FAIL' 'rerun did not finish cleanly' $ev
    }
}

# ---------------------------------------------------------------- end
$mins = [math]::Round(((Get-Date) - $started).TotalMinutes, 1)
$script:Results.Add("run time: $mins min")
if (-not $script:AnyFail -and -not $KeepInstalls) {
    $removed = @()
    foreach ($d in @($hardParent, $shortUnzip)) {
        if (Test-Path -LiteralPath $d) { $removed += "$d removed: $(Remove-Tree $d)" }
    }
    foreach ($x in $removed) { $script:Results.Add("  $x") }
} else {
    $script:Results.Add('installs kept for inspection')
}
$script:Results | Out-File -LiteralPath $ResultsFile -Encoding utf8
Write-Host "run time: $mins min; results: $ResultsFile"
if ($script:AnyFail) { exit 1 }
exit 0
