<#
  Oracle24Shell (CVE-2026-127507) exposure check for Windows database servers  (READ-ONLY)
  Tanium sensor (Windows script). No database login is used; runs as SYSTEM. PowerShell 2.0 and later.

  Output (MODE summary): one '|' delimited row per database instance (or one NoOracle row), 15 columns, the same
  as the Unix script:
    OracleHome|SID|Running|Version|PatchStatus|XDBService|Dispatchers|XDBHttpPorts|ListenerEndpoints|
    Verdict|State|XDBUse|Action|Notes|Rev
  Tanium adds the computer name, so there is no host column. Values stay the same between runs unless something
  changed on the server, so rows aggregate across the fleet and a rerun shows only real changes.
  Output (MODE detail, for a second sensor): counts and times from the listener log:
    SID|XDBServices|ConnectsBeforeDisclosure|ConnectsSince|DistinctSources|LastConnect|
    HostHttpHandoffsBefore|HostHttpHandoffsSince|LastHandoff|LogOldest|LogNewest|Rev

  Oracle programs (oraversion, sqlplus, orabasehome, lsnrctl) are run from the home that the Windows service
  points at, and only when the program and its folder can't be written by Everyone, Users or Authenticated Users.

  Full reference: docs/COLUMNS.md in https://github.com/funwithscience-org/oracle24shell-checks
  Thresholds come from public reporting of Oracle's December 2026 CSPU (15 Dec 2026); verify against Oracle's advisory.
#>
# ---------------- settings (same meaning as in the Unix script) ----------------
$Rev = 'o24-3'
$Mode = 'summary'                 # 'detail' for the second (listener-log detail) sensor
$FixPatches = @()                 # e.g. @('12345678'): counts when <home>\inventory\oneoffs\<patch> exists
$FixBugs = @()                    # e.g. @('39999999'): counts when any oneoffs\*\etc\config\inventory.xml lists it
$RequirePatchEvidence = 0         # 1 = a version at or above the threshold is not enough on its own
$Disclosure = [datetime]'2026-12-15'
$LogMaxBytes = 52428800
$StaleDays = 2
$MinWindowDays = 30
$Testing = 0                      # tests/run-tests.sh sets this to 1 in its own copy; never set it here

$ErrorActionPreference = 'SilentlyContinue'
$Today = (Get-Date).Date
if ($Testing -eq 1) {
  if ($env:O24_TEST_TODAY) { $Today = [datetime]$env:O24_TEST_TODAY }
  if ($env:O24_FIX_PATCHES) { $FixPatches = @($env:O24_FIX_PATCHES -split ' ' | Where-Object { $_ }) }
  if ($env:O24_FIX_BUGS) { $FixBugs = @($env:O24_FIX_BUGS -split ' ' | Where-Object { $_ }) }
  if ($env:O24_REQUIRE) { $RequirePatchEvidence = [int]$env:O24_REQUIRE }
  if ($env:O24_MODE) { $Mode = $env:O24_MODE }
}

function Format-Field([string]$s) { if ($null -eq $s) { return '' }; return (($s -replace '[\|\r\n]', ' ') -replace '\s+', ' ').Trim() }
function Emit($vals) { Write-Output ((@($vals) | ForEach-Object { Format-Field ([string]$_) }) -join '|') }

# Refuse to run a program that non-administrators could have replaced: the program, its folder or the home must not
# give Everyone, Users or Authenticated Users any write, delete or permission-change right (checked by SID, so it
# works on any language of Windows). Returns the reason, or '' when it is safe to run.
$LowSids = @('S-1-1-0', 'S-1-5-32-545', 'S-1-5-11')
$WriteMask = 0x500D0006   # WriteData, AppendData, Delete, WriteDAC, WriteOwner, GenericWrite, GenericAll
function Test-Unsafe([string]$path) {
  if (-not (Test-Path $path)) { return 'missing' }
  $dir = Split-Path $path -Parent
  foreach ($p in @($path, $dir, (Split-Path $dir -Parent))) {
    try {
      $rules = (Get-Acl $p).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
      foreach ($r in $rules) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        if ([string]$r.PropagationFlags -match 'InheritOnly') { continue }
        if ($LowSids -notcontains $r.IdentityReference.Value) { continue }
        if (([int64]$r.FileSystemRights) -band $WriteMask) { return "writable:$(Split-Path $p -Leaf)" }
      }
    } catch {}
  }
  return ''
}

# Run an Oracle program with ORACLE_HOME set and a 30 s limit; output, or '' when refused or failed
$CanAsync = ($null -ne [System.IO.StreamReader].GetMethod('ReadToEndAsync', [Type[]]@()))
function Invoke-Ora([string]$exe, [string[]]$argList, [string]$oracleHome, [string]$tnsAdmin) {
  $why = Test-Unsafe $exe
  if ($why) { $script:LastRefusal = $why; return '' }
  $argLine = (@($argList | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')
  if (-not $CanAsync) {
    # .NET 2.0 (PowerShell 2.0): plain call, no time limit
    $saveH = $env:ORACLE_HOME; $saveT = $env:TNS_ADMIN
    try { $env:ORACLE_HOME = $oracleHome; if ($tnsAdmin) { $env:TNS_ADMIN = $tnsAdmin }; return ((& $exe $argList 2>$null) -join "`n") }
    catch { return '' } finally { $env:ORACLE_HOME = $saveH; $env:TNS_ADMIN = $saveT }
  }
  try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe; $psi.Arguments = $argLine
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables['ORACLE_HOME'] = $oracleHome
    if ($tnsAdmin) { $psi.EnvironmentVariables['TNS_ADMIN'] = $tnsAdmin }
    $p = [System.Diagnostics.Process]::Start($psi)
    $o = $p.StandardOutput.ReadToEndAsync(); $e = $p.StandardError.ReadToEndAsync()   # read both, so neither pipe fills
    if (-not $p.WaitForExit(30000)) { try { $p.Kill() } catch {}; return '' }
    return [string]$o.Result
  } catch { return '' }
}

function Get-ExePath([string]$pathName) {
  if ($pathName -match '^\s*"([^"]+)"') { return $Matches[1] }
  if ($pathName -match '^\s*(\S+\.exe)') { return $Matches[1] }
  return ($pathName -split ' ')[0]
}

# TNS_ADMIN set for a home in the registry (64-bit view first, so a 32-bit agent sees it)
function Get-TnsAdmin([string]$oracleHome) {
  $views = @()
  try { $views += [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64) } catch {}
  try { $views += [Microsoft.Win32.Registry]::LocalMachine } catch {}
  foreach ($base in $views) {
    try {
      $ora = $base.OpenSubKey('SOFTWARE\ORACLE'); if (-not $ora) { continue }
      foreach ($k in $ora.GetSubKeyNames()) {
        $sk = $ora.OpenSubKey($k)
        if ($sk -and ([string]$sk.GetValue('ORACLE_HOME')).TrimEnd('\') -eq $oracleHome.TrimEnd('\')) { $ta = [string]$sk.GetValue('TNS_ADMIN'); if ($ta) { return $ta } }
      }
    } catch {}
  }
  return ''
}

# Day of a listener-log line: 'DD-MON-YYYY hh:mm:ss' or ISO 'YYYY-MM-DDThh:mm:ss'; $null if neither
$Months = @{ JAN = 1; FEB = 2; MAR = 3; APR = 4; MAY = 5; JUN = 6; JUL = 7; AUG = 8; SEP = 9; OCT = 10; NOV = 11; DEC = 12 }
function Get-LineStamp([string]$line) {
  if ($line -match '^(\d{2})-([A-Za-z]{3})-(\d{4}) [\d:]+') {
    $m = $Months[$Matches[2].ToUpper()]; if (-not $m) { return $null }
    return @{ Day = (New-Object DateTime ([int]$Matches[3]), $m, ([int]$Matches[1])); Text = $Matches[0] }
  }
  if ($line -match '^(\d{4})-(\d{2})-(\d{2})[T ][\d:]+') {
    return @{ Day = (New-Object DateTime ([int]$Matches[1]), ([int]$Matches[2]), ([int]$Matches[3])); Text = $Matches[0] }
  }
  return $null
}

$services = @(Get-WmiObject Win32_Service | Where-Object { $_.Name -like 'Oracle*' })

# ---------------- instances ----------------
$inst = @()
foreach ($s in $services) {
  if ($s.Name -notlike 'OracleService*') { continue }
  $sid = $s.Name.Substring(13)
  if (-not $sid -or $sid -like '+*' -or $sid -like '-*') { continue }
  $exe = Get-ExePath $s.PathName
  $oh = Split-Path (Split-Path $exe -Parent) -Parent
  $inst += New-Object PSObject -Property @{ SID = $sid; Home = $oh; Running = $(if ($s.State -eq 'Running') { 'Y' } else { 'N' }) }
}

# ---------------- listeners ----------------
$xdbSvc = @{}; $seen = @{}; $dispSvc = @{}; $http = @(); $ftp = @(); $eps = @(); $logs = @()
$lsnTried = $false; $lsnBad = $false
foreach ($s in $services) {
  if ($s.Name -notmatch 'TNSListener' -or $s.State -ne 'Running') { continue }
  $lsnTried = $true
  $exe = Get-ExePath $s.PathName
  $lh = Split-Path (Split-Path $exe -Parent) -Parent
  $name = ($s.Name -split 'TNSListener', 2)[1]; if (-not $name) { $name = 'LISTENER' }
  $ta = Get-TnsAdmin $lh
  $lsnrctl = Join-Path (Join-Path $lh 'bin') 'lsnrctl.exe'
  $out = Invoke-Ora $lsnrctl @('services', $name) $lh $ta
  if ($out -notmatch 'Service "') { $lsnBad = $true; continue }
  $svc = ''; $cur = ''
  foreach ($line in ($out -split "`n")) {
    if ($line -match '^Service "([^"]+)"') { $svc = $Matches[1]; $cur = ''; continue }
    if ($line -match 'Instance "([^"]+)"') {
      $cur = $Matches[1].ToUpper(); $seen[$cur] = $true
      if ($svc -match '(?i)XDB(\.|$)') {
        if (-not $xdbSvc.ContainsKey($cur)) { $xdbSvc[$cur] = @() }
        if ($xdbSvc[$cur] -notcontains $svc) { $xdbSvc[$cur] += $svc }
      }
      continue
    }
    if ($line -match 'DISPATCHER' -and $cur -and $svc -notmatch '(?i)XDB(\.|$)') {
      if (-not $dispSvc.ContainsKey($cur)) { $dispSvc[$cur] = @() }
      if ($dispSvc[$cur] -notcontains $svc) { $dispSvc[$cur] += $svc }
    }
  }
  $st = Invoke-Ora $lsnrctl @('status', $name) $lh $ta
  foreach ($line in ($st -split "`n")) {
    if ($line -match 'Presentation=HTTP' -and $line -match '(?i)PORT=(\d+)') { $http += $Matches[1]; continue }
    if ($line -match 'Presentation=FTP' -and $line -match '(?i)PORT=(\d+)') { $ftp += $Matches[1]; continue }
    if ($line -match 'Presentation=') { continue }
    if ($line -match '(?i)\(PROTOCOL=tcp' -and $line -match '(?i)HOST=([^)]+)\).*PORT=(\d+)') { $eps += "$($Matches[1]):$($Matches[2])" }
  }
  $logf = ''
  foreach ($line in ($st -split "`n")) { if ($line -match '^Listener Log File\s+(.+?)\s*$') { $logf = $Matches[1]; break } }
  if ($logf -match '[\\/]alert[\\/]log\.xml$') {
    $t = Join-Path (Join-Path (Split-Path (Split-Path $logf -Parent) -Parent) 'trace') ($name.ToLower() + '.log')
    if (Test-Path $t) { $logf = $t }
  }
  if ($logf -and (Test-Path $logf) -and ($logs -notcontains $logf)) { $logs += $logf }
}
function Join-Sorted($a) { return (@($a | Sort-Object -Unique) -join ' ') }
$httpTxt = if ($http.Count) { Join-Sorted $http } else { 'none' }
$ftpTxt = if ($ftp.Count) { Join-Sorted $ftp } else { '' }
$epsTxt = if ($eps.Count) { Join-Sorted $eps } elseif ($lsnTried) { 'unknown' } else { 'no-listener-running' }

# ---------------- listener log: one streaming pass over the last LogMaxBytes of each log ----------------
$names = @()
foreach ($k in @($xdbSvc.Keys)) { foreach ($sv in $xdbSvc[$k]) { $u = $sv.ToUpper(); $names += $u; $names += ($u -split '\.')[0] } }
$names = @($names | Sort-Object -Unique)
$cb = @{}; $ca = @{}; $srcs = @{}; $last = @{}; $lastDay = @{}; $hb = 0; $ha = 0; $handLast = ''
$lo = $null; $hi = $null; $loText = ''; $hiText = ''; $logOk = $false
foreach ($lf in $logs) {
  $fs = $null; $sr = $null
  try {
    $fs = New-Object System.IO.FileStream($lf, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    [void]$fs.Seek([Math]::Max([long]0, $fs.Length - $LogMaxBytes), [System.IO.SeekOrigin]::Begin)
    $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::ASCII)
    $logOk = $true
    while ($null -ne ($line = $sr.ReadLine())) {
      if ($line -match '^\s*<txt>') { $line = $line -replace '^\s*<txt>', '' }   # log.xml keeps each entry on a <txt> line
      $stamp = $null
      if ($line.Length -ge 10 -and [char]::IsDigit($line[0])) { $stamp = Get-LineStamp $line }
      if ($stamp) {
        if ($null -eq $lo -or $stamp.Day -lt $lo) { $lo = $stamp.Day; $loText = $stamp.Text }
        if ($null -eq $hi -or $stamp.Day -ge $hi) { $hi = $stamp.Day; $hiText = $stamp.Text }
      }
      $before = ($stamp -and $stamp.Day -lt $Disclosure)
      $u = $line.ToUpper()
      if ($u.IndexOf('HANDOFF * HTTP') -ge 0) { if ($before) { $hb++ } else { $ha++ }; if ($stamp) { $handLast = $stamp.Text }; continue }
      if ($u.IndexOf('XDB') -lt 0) { continue }
      foreach ($n in $names) {
        if ($u.IndexOf('SERVICE_NAME=' + $n + ')') -lt 0) { continue }
        if ($before) { $cb[$n] = 1 + [int]$cb[$n] } else { $ca[$n] = 1 + [int]$ca[$n] }
        if ($stamp -and ($null -eq $lastDay[$n] -or $stamp.Day -ge $lastDay[$n])) { $lastDay[$n] = $stamp.Day; $last[$n] = $stamp.Text }
        if ($u -match '\(ADDRESS=\(PROTOCOL=TCPS?\)\(HOST=([^)]*)\)') { $srcs["$n|$($Matches[1])"] = $true }
      }
    }
  } catch {} finally { if ($sr) { $sr.Close() } elseif ($fs) { $fs.Close() } }
}

# ---------------- no Oracle ----------------
if (-not $inst.Count) {
  if ($Mode -eq 'detail') { Emit @('-', '-', '-', '-', '-', '-', '-', '-', '-', '-', '-', $Rev) }
  else { Emit @('-', '-', '-', '-', '-', '-', '-', '-', '-', 'NoOracle', 'NO-ORACLE', '-', '-', '', $Rev) }
  return
}

# ---------------- per instance ----------------
$verCache = @{}
foreach ($i in ($inst | Sort-Object SID)) {
  $sid = $i.SID; $oh = $i.Home; $notes = @()
  $bin = Join-Path $oh 'bin'

  $ver = $verCache[$oh]
  if (-not $ver) {
    $script:LastRefusal = ''
    $ov = Join-Path $bin 'oraversion.exe'; $sp = Join-Path $bin 'sqlplus.exe'
    if (Test-Path $ov) {
      $o = Invoke-Ora $ov @('-compositeVersion') $oh ''
      foreach ($line in ($o -split "`n")) { if ($line.Trim() -match '^\d+(\.\d+)+$') { $ver = $line.Trim(); break } }
    }
    if (-not $ver -and (Test-Path $sp)) {
      $o = Invoke-Ora $sp @('-V') $oh ''
      if ($o -match '(?m)^Version (\d[\d.]*)') { $ver = $Matches[1] }
      elseif ($o -match 'Release (\d[\d.]*)') { $ver = $Matches[1]; $notes += 'base-release-only' }
    }
    if (-not $ver -and $script:LastRefusal) { $notes += "not-run($($script:LastRefusal))" }
    if ($ver) { $verCache[$oh] = $ver }
  }
  if (-not $ver) { $ver = 'unknown' }

  $p = $ver -split '\.'; $maj = 0; $mn = 0; $pt = 0
  [void][int]::TryParse($p[0], [ref]$maj); if ($p.Count -gt 1) { [void][int]::TryParse($p[1], [ref]$mn) }; if ($p.Count -gt 2) { [void][int]::TryParse($p[2], [ref]$pt) }
  if ($maj -eq 19) { $patch = if ($mn -lt 3) { 'UNKNOWN' } elseif ($mn -ge 33) { 'patched(version)' } else { 'UNPATCHED' } }
  elseif ($maj -eq 21) { $patch = 'CHECK-CSPU' }
  elseif ($maj -eq 23) { $patch = if ($mn -gt 26 -or ($mn -eq 26 -and $pt -ge 4)) { 'patched(version)' } else { 'UNPATCHED' } }
  elseif (@(9, 10, 11, 12, 18) -contains $maj) { $patch = 'NO-FIX' }
  else { $patch = 'UNKNOWN' }
  $fixed = ''
  $oneoffs = Join-Path (Join-Path $oh 'inventory') 'oneoffs'
  foreach ($fp in $FixPatches) { if (Test-Path (Join-Path $oneoffs $fp)) { $fixed = "patch $fp"; break } }
  if (-not $fixed -and $FixBugs.Count -and (Test-Path $oneoffs)) {
    foreach ($fb in $FixBugs) {
      foreach ($d in @(Get-ChildItem $oneoffs)) {
        $x = Join-Path (Join-Path (Join-Path $d.FullName 'etc') 'config') 'inventory.xml'
        if ((Test-Path $x) -and (Select-String -Path $x -SimpleMatch "bug number=`"$fb`"" -Quiet)) { $fixed = "bug $fb"; break }
      }
      if ($fixed) { break }
    }
  }
  if ($fixed) { $patch = "patched($fixed)" }
  elseif ($patch -eq 'patched(version)' -and $RequirePatchEvidence -eq 1) { $patch = 'UNCONFIRMED(version-only)' }

  # DISPATCHERS: <SID>.dispatchers wins over *.dispatchers; max_dispatchers is ignored
  $dirs = @(Join-Path $oh 'database')
  $obh = ''; $obx = Join-Path $bin 'orabasehome.exe'
  if (Test-Path $obx) { $obh = ([string](Invoke-Ora $obx @() $oh '')).Trim() }
  if ($obh -and $obh -ne $oh -and (Test-Path $obh)) { $dirs = @((Join-Path $obh 'database')) + $dirs }
  $disp = 'unknown'
  foreach ($dd in $dirs) {
    $done = $false
    foreach ($f in @((Join-Path $dd "SPFILE$sid.ORA"), (Join-Path $dd "INIT$sid.ORA"))) {
      if (-not (Test-Path $f)) { continue }
      $txt = ''; try { $txt = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($f)) } catch { continue }
      $mine = ''; $star = ''
      foreach ($run in ($txt -split '[^\x20-\x7E]+')) {
        $pos = $run.ToLower().IndexOf('.dispatchers=')
        if ($pos -lt 0) { continue }
        $k = $run.Substring(0, $pos) -replace '.*[^A-Za-z0-9_$#*]', ''
        $v = $run.Substring($pos + 13)
        if ($k.ToUpper() -eq $sid.ToUpper()) { $mine = $v } elseif ($k -eq '*') { $star = $v }
      }
      if ($mine) { $disp = $mine } elseif ($star) { $disp = $star }
      elseif ($txt -match '(?i)spfile\s*=') { $disp = 'spfile-elsewhere(ASM?)'; continue }
      else { $disp = 'none' }
      $done = $true; break
    }
    if ($done) { break }
  }

  # XDB path
  $key = $sid.ToUpper()
  $xdb = ''; if ($xdbSvc.ContainsKey($key)) { $xdb = Join-Sorted $xdbSvc[$key] }
  if ($dispSvc.ContainsKey($key)) { $notes += ('dispatcher-on:' + (Join-Sorted $dispSvc[$key])) }
  $dxdb = ($disp -match '(?i)XDB')
  if ($xdb) { $path = 'open'; if ($disp -eq 'none') { $notes += 'spfile-fixed-restart-pending' } }
  elseif ($i.Running -eq 'Y' -and $seen.ContainsKey($key) -and -not $lsnBad) {
    $path = 'closed'; $xdb = 'none'; if ($dxdb) { $notes += 'reverts-on-restart' }
  } else {
    if ($dxdb) { $xdb = 'configured(not-confirmed)'; $path = 'open' }
    elseif ($disp -eq 'none') { $xdb = 'not-configured'; $path = 'closed' }
    else { $xdb = 'unknown'; $path = 'unknown' }
    if ($i.Running -eq 'N') { $notes += 'instance-down' }
    if ($lsnBad) { $notes += 'lsnrctl-unreadable' }
    if ($i.Running -eq 'Y' -and -not $seen.ContainsKey($key) -and $lsnTried) { $notes += 'not-in-listener' }
  }
  if ($path -eq 'closed' -and ($httpTxt -ne 'none' -or $ftpTxt)) { $path = 'open-http' }

  if ($patch -like 'patched*') { $verdict = 'patched' }
  elseif ($patch -eq 'UNPATCHED' -or $patch -eq 'NO-FIX' -or $patch -eq 'CHECK-CSPU' -or $patch -like 'UNCONFIRMED*') {
    $e = @{ 'UNPATCHED' = 'EXPOSED'; 'NO-FIX' = 'EXPOSED-NO-FIX'; 'CHECK-CSPU' = 'EXPOSED?-CHECK-CSPU' }[$patch]; if (-not $e) { $e = 'EXPOSED?-UNCONFIRMED' }
    if ($path -eq 'open') { $verdict = $e }
    elseif ($path -eq 'open-http') { $verdict = "$e(http-port)" }
    elseif ($path -eq 'closed') { $verdict = "XDB-path-closed($patch)" }
    else { $verdict = "REVIEW($patch; XDB path unknown)" }
  } else { $verdict = 'REVIEW(version unknown)' }
  if ($httpTxt -ne 'none' -and $verdict -ne 'patched') { $notes += 'xdb-http-port-open' }
  if ($ftpTxt -and $verdict -ne 'patched') { $notes += "xdb-ftp-port-open($ftpTxt)" }
  if ($fixed) { $notes += ('fix-' + ($fixed -replace ' ', '-')) }

  # XDB use, from the listener log
  $svcNames = @()
  if ($xdb -match '(?i)XDB') { $svcNames = @($xdb -split ' ') }
  elseif ($dxdb -and $disp -match '(?i)SERVICE=([^)]*)') { $svcNames = @($Matches[1]) }
  $c1 = 0; $c2 = 0; $nsrc = 0; $xl = ''; $xld = $null
  foreach ($sv in $svcNames) {
    $full = $sv.ToUpper(); $short = ($full -split '\.')[0]
    foreach ($n in @(@($full, $short) | Sort-Object -Unique)) {
      $c1 += [int]$cb[$n]; $c2 += [int]$ca[$n]
      if ($last[$n] -and ($null -eq $xld -or $lastDay[$n] -ge $xld)) { $xl = $last[$n]; $xld = $lastDay[$n] }
      foreach ($k in @($srcs.Keys)) { if ($k -like "$n|*") { $nsrc++ } }
    }
  }
  if (-not $logOk) { $use = 'UNKNOWN(log-unreadable)' }
  elseif ($null -eq $hi -or ($Today - $hi).TotalDays -gt $StaleDays) { $use = 'UNKNOWN(log-stale)' }
  elseif ($c1 -gt 0 -or $hb -gt 0) { $use = 'IN-USE' }
  elseif ($c2 -gt 0 -or $ha -gt 0) { $use = 'NEW-SINCE-DISCLOSURE' }
  elseif (($hi - $lo).TotalDays -lt $MinWindowDays) { $use = 'NO-USE-SHORT-LOG' }
  elseif ($httpTxt -ne 'none') { $use = 'PORT-SET-NO-RECENT-USE' }
  else { $use = 'DEFAULT-ONLY' }

  if ($verdict -eq 'patched') { $state = 'PATCHED'; $action = '-' }
  elseif ($verdict -like 'XDB-path-closed*') {
    if ($notes -contains 'reverts-on-restart') { $state = 'MITIGATED-UNTIL-RESTART'; $action = 'FIX-SPFILE' } else { $state = 'MITIGATED'; $action = 'PATCH' }
  } elseif ($verdict -like 'EXPOSED*') {
    $state = 'EXPOSED'
    $action = @{ 'DEFAULT-ONLY' = 'BLOCK-NOW'; 'NO-USE-SHORT-LOG' = 'CONFIRM-OWNER'; 'PORT-SET-NO-RECENT-USE' = 'CONFIRM-OWNER'; 'IN-USE' = 'COORDINATE'; 'NEW-SINCE-DISCLOSURE' = 'INVESTIGATE' }[$use]
    if (-not $action) { $action = 'REVIEW' }
  } else { $state = 'REVIEW'; $action = 'REVIEW' }

  if ($Mode -eq 'detail') {
    Emit @($sid, $xdb, $c1, $c2, $nsrc, $xl, $hb, $ha, $handLast, $loText, $hiText, $Rev)
  } else {
    Emit @($oh, $sid, $i.Running, $ver, $patch, $xdb, $disp, $httpTxt, $epsTxt, $verdict, $state, $use, $action, (($notes | ForEach-Object { "$_;" }) -join ' '), $Rev)
  }
}
