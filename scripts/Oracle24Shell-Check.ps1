<#
  Oracle24Shell (CVE-2026-127507) exposure check for Windows database servers  (READ-ONLY)
  Tanium sensor (Windows script). No database login is used; runs as SYSTEM. PowerShell 2.0 and later.

  Output: one '|' delimited row per database instance (or one NoOracle row), 14 columns - the same as the Unix script:
    Host|OracleHome|SID|Running|Version|PatchStatus|XDBService|Dispatchers|XDBHttpPorts|ListenerEndpoints|
    Verdict|XDBUse|Action|Notes

  How it decides:
    Instances    OracleService<SID> Windows services; the home comes from the service's ORACLE.EXE path
    Version      <home>\bin\oraversion.exe -compositeVersion (18c+), else 'sqlplus -V' (base release only)
    PatchStatus  19c >= 19.33 and 23ai/26ai >= 23.26.4 = patched; 19.3-19.32 and 23.4-23.26.3 = UNPATCHED;
                 21c = CHECK-CSPU (fixed by the December 2026 CSPU, MOS CPU465, which the version can't show);
                 11g / 12c / 18c = NO-FIX (out of support; assume vulnerable)
                 Any release counts as patched when a patch number listed in $FixPatches (below) is applied.
                 11g / 12c have no oraversion, so 'sqlplus -V' gives the base release; that's enough to say NO-FIX.
    XDBService   the listener's '<DBNAME>XDB' service for this instance (lsnrctl services on each running
                 Oracle*TNSListener* service); if no listener can be read, the DISPATCHERS setting in the
                 instance's spfile/pfile is used instead
    Verdict      EXPOSED / EXPOSED-NO-FIX / EXPOSED?-CHECK-CSPU   unpatched and the XDB path is open
                 XDB-path-closed(...)                              unpatched, but no XDB service: still patch
                 REVIEW(...)                                       could not tell; patched; NoOracle
    XDBHttpPorts and ListenerEndpoints are per listener, so they repeat on every instance row of the host.
    XDBUse       whether anything has used XDB lately, from the listener log (last 50 MB of each listener's log):
                   IN-USE(...)                connections to this instance's XDB service, or HTTP handoffs on the host
                   PORT-SET-NO-RECENT-USE(..) an XDB HTTP/HTTPS port is set (often EM Express) but no use is logged
                   DEFAULT-ONLY               no XDB ports and no XDB use logged: the default registration, unused
                   UNKNOWN(...)               log not found or unreadable
                 Absence covers only the log's window (monthly jobs can be missed). An attack attempt also logs as
                 use, so XDB connections on a server that shouldn't have any are worth a look.
    Action       BLOCK-NOW (unpatched, path open, nothing seen using it: remove the XDB dispatcher entry)
                 CONFIRM-OWNER (a port is set but no use seen) / COORDINATE (in use: restrict the listener and patch;
                 don't just remove it) / PATCH (path closed, still unpatched) / - (patched)
    A registered service doesn't prove an attacker can reach the listener: check ListenerEndpoints and firewalls.

  Changes nothing. Thresholds come from public reporting of Oracle's December 2026 CSPU (15 Dec 2026);
  verify against Oracle's advisory.
#>
$ErrorActionPreference = 'SilentlyContinue'
$hostName = $env:COMPUTERNAME

# Patch numbers that fix CVE-2026-127507 without changing the version number: the 21c CSPU, or a fix Oracle
# supplies for 11g / 12c / 18c under extended or market-driven support. From Oracle's advisory or your support
# contract, e.g. @('12345678', '23456789'). A home counts as patched when <home>\inventory\oneoffs\<number> exists
# (where OPatch records each applied patch).
$FixPatches = @()
if ($env:O24_FIX_PATCHES) { $FixPatches = @($env:O24_FIX_PATCHES -split ' ' | Where-Object { $_ }) }

function Format-Field([string]$s) { if ($null -eq $s) { return '' }; return (($s -replace '[\|\r\n]', ' ') -replace '\s+', ' ').Trim() }
function Emit($vals) { Write-Output ((@($hostName) + @($vals) | ForEach-Object { Format-Field ([string]$_) }) -join '|') }

# Run an Oracle executable with ORACLE_HOME set, a 30 s limit, and return its output (empty on failure)
$CanAsync = ($null -ne [System.IO.StreamReader].GetMethod('ReadToEndAsync', [Type[]]@()))
function Invoke-Ora([string]$exe, [string]$argLine, [string]$oracleHome, [string]$tnsAdmin) {
  if (-not (Test-Path $exe)) { return '' }
  if (-not $CanAsync) {
    # .NET 2.0 (PowerShell 2.0): plain call, no time limit
    try { $env:ORACLE_HOME = $oracleHome; if ($tnsAdmin) { $env:TNS_ADMIN = $tnsAdmin }; return ((& $exe ($argLine -split ' ') 2>$null) -join "`n") } catch { return '' }
  }
  try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe; $psi.Arguments = $argLine
    $psi.UseShellExecute = $false; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true; $psi.CreateNoWindow = $true
    $psi.EnvironmentVariables['ORACLE_HOME'] = $oracleHome
    if ($tnsAdmin) { $psi.EnvironmentVariables['TNS_ADMIN'] = $tnsAdmin }
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    if (-not $p.WaitForExit(30000)) { try { $p.Kill() } catch {}; return '' }
    return [string]$out.Result
  } catch { return '' }
}

# Last $bytes of a file that may be open for writing (the listener log), as text; $null if unreadable
function Read-Tail([string]$path, [long]$bytes) {
  $fs = $null
  try {
    $fs = New-Object System.IO.FileStream($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    $start = [Math]::Max([long]0, $fs.Length - $bytes)
    [void]$fs.Seek($start, [System.IO.SeekOrigin]::Begin)
    $buf = New-Object byte[] ([int]($fs.Length - $start))
    $read = $fs.Read($buf, 0, $buf.Length)
    return [System.Text.Encoding]::ASCII.GetString($buf, 0, $read)
  } catch { return $null } finally { if ($fs) { $fs.Close() } }
}

# Executable path from a service PathName (quoted or not), e.g. c:\app\...\bin\ORACLE.EXE ORCL
function Get-ExePath([string]$pathName) {
  if ($pathName -match '^\s*"([^"]+)"') { return $Matches[1] }
  if ($pathName -match '^\s*(\S+\.exe)') { return $Matches[1] }
  return ($pathName -split ' ')[0]
}

# TNS_ADMIN set for a home in the registry (64-bit view first, so a 32-bit agent sees it)
function Get-TnsAdmin([string]$oracleHome) {
  $views = @()
  try { $views += [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64) } catch {}
  $views += [Microsoft.Win32.Registry]::LocalMachine
  foreach ($base in $views) {
    try {
      $ora = $base.OpenSubKey('SOFTWARE\ORACLE')
      if (-not $ora) { continue }
      foreach ($k in $ora.GetSubKeyNames()) {
        $sk = $ora.OpenSubKey($k)
        if ($sk -and ([string]$sk.GetValue('ORACLE_HOME')).TrimEnd('\') -eq $oracleHome.TrimEnd('\')) {
          $ta = [string]$sk.GetValue('TNS_ADMIN'); if ($ta) { return $ta }
        }
      }
    } catch {}
  }
  return ''
}

$services = @(Get-WmiObject Win32_Service | Where-Object { $_.Name -like 'Oracle*' })

# ---------- instances ----------
$inst = @()
foreach ($s in $services) {
  if ($s.Name -notlike 'OracleService*') { continue }
  $sid = $s.Name.Substring(13)
  if (-not $sid -or $sid -like '+*' -or $sid -like '-*') { continue }
  $exe = Get-ExePath $s.PathName
  $oh = Split-Path (Split-Path $exe -Parent) -Parent
  $inst += New-Object PSObject -Property @{ SID = $sid; Home = $oh; Running = $(if ($s.State -eq 'Running') { 'Y' } else { 'N' }) }
}
if (-not $inst.Count) { Emit @('-', '-', '-', '-', '-', '-', '-', '-', '-', 'NoOracle', '-', '-', ''); return }

# ---------- listeners ----------
$xdbSvc = @{}; $http = @(); $ftp = @(); $eps = @(); $lsnTried = $false; $lsnOk = $false
$xdbCnt = @{}; $xdbLast = @{}; $hand = 0; $handLast = ''; $logOk = $false
foreach ($s in $services) {
  if ($s.Name -notmatch 'TNSListener' -or $s.State -ne 'Running') { continue }
  $exe = Get-ExePath $s.PathName
  $lh = Split-Path (Split-Path $exe -Parent) -Parent
  $name = ($s.Name -split 'TNSListener', 2)[1]; if (-not $name) { $name = 'LISTENER' }
  $ta = Get-TnsAdmin $lh
  $lsnrctl = Join-Path (Join-Path $lh 'bin') 'lsnrctl.exe'
  $lsnTried = $true
  $out = Invoke-Ora $lsnrctl "services $name" $lh $ta
  if ($out -match 'Service "') {
    $lsnOk = $true; $svc = ''; $lsnXdb = @()
    foreach ($line in ($out -split "`n")) {
      if ($line -match '^Service "([^"]+)"') { $svc = $Matches[1]; if ($svc -match 'XDB$' -and $lsnXdb -notcontains $svc) { $lsnXdb += $svc }; continue }
      if ($svc -match 'XDB$' -and $line -match 'Instance "([^"]+)"') {
        $i = $Matches[1].ToUpper()
        if (-not $xdbSvc.ContainsKey($i)) { $xdbSvc[$i] = @() }
        if ($xdbSvc[$i] -notcontains $svc) { $xdbSvc[$i] += $svc }
      }
    }
  }
  $st = Invoke-Ora $lsnrctl "status $name" $lh $ta
  foreach ($line in ($st -split "`n")) {
    if ($line -match 'Presentation=HTTP' -and $line -match '(?i)PORT=(\d+)') { $http += $Matches[1]; continue }
    if ($line -match 'Presentation=FTP' -and $line -match '(?i)PORT=(\d+)') { $ftp += $Matches[1]; continue }
    if ($line -match 'Presentation=') { continue }
    if ($line -match '(?i)\(PROTOCOL=tcp' -and $line -match '(?i)HOST=([^)]+)\).*PORT=(\d+)') { $eps += "$($Matches[1]):$($Matches[2])" }
  }
  # listener log: XDB service connections and HTTP handoffs (last 50 MB)
  $logf = ''
  foreach ($line in ($st -split "`n")) { if ($line -match '^Listener Log File\s+(.+?)\s*$') { $logf = $Matches[1]; break } }
  if ($logf -match '[\\/]alert[\\/]log\.xml$') {
    $t = Join-Path (Join-Path (Split-Path (Split-Path $logf -Parent) -Parent) 'trace') ($name.ToLower() + '.log')
    if (Test-Path $t) { $logf = $t }
  }
  if ($logf -and (Test-Path $logf)) {
    $txt = Read-Tail $logf 52428800
    if ($null -ne $txt) {
      $logOk = $true
      foreach ($line in ($txt -split "`n")) {
        $stamp = if ($line -match '^(\d{2}-[A-Z]{3}-\d{4} \d{2}:\d{2}:\d{2})') { $Matches[1] } else { '' }
        if ($line -match '(?i)handoff \* http') { $hand++; if ($stamp) { $handLast = $stamp }; continue }
        foreach ($sv in @($lsnXdb)) {
          if ($line -match ('(?i)SERVICE_NAME=' + [regex]::Escape($sv) + '\)')) {
            $xdbCnt[$sv] = 1 + [int]$xdbCnt[$sv]; if ($stamp) { $xdbLast[$sv] = $stamp }
          }
        }
      }
    }
  }
}
$httpTxt = if ($http.Count) { (@($http | Sort-Object -Unique) -join ' ') } else { 'none' }
$epsTxt = if ($eps.Count) { (@($eps | Sort-Object -Unique) -join ' ') } elseif ($lsnTried) { 'unknown' } else { 'no-listener-running' }

# ---------- per instance ----------
foreach ($i in ($inst | Sort-Object SID)) {
  $sid = $i.SID; $oh = $i.Home; $notes = @()
  $bin = Join-Path $oh 'bin'

  $ver = ''
  $o = Invoke-Ora (Join-Path $bin 'oraversion.exe') '-compositeVersion' $oh ''
  foreach ($line in ($o -split "`n")) { if ($line.Trim() -match '^\d+(\.\d+)+$') { $ver = $line.Trim(); break } }
  if (-not $ver) {
    $o = Invoke-Ora (Join-Path $bin 'sqlplus.exe') '-V' $oh ''
    if ($o -match 'Release (\d[\d.]*)') { $ver = $Matches[1]; $notes += 'base-release-only' }
  }
  if (-not $ver) { $ver = 'unknown' }

  $p = $ver -split '\.'; $maj = 0; $mn = 0; $pt = 0
  [void][int]::TryParse($p[0], [ref]$maj); if ($p.Count -gt 1) { [void][int]::TryParse($p[1], [ref]$mn) }; if ($p.Count -gt 2) { [void][int]::TryParse($p[2], [ref]$pt) }
  if ($maj -eq 19 -and $mn -ge 3) { $patch = if ($mn -ge 33) { 'patched' } else { 'UNPATCHED' } }
  elseif ($maj -eq 21) { $patch = 'CHECK-CSPU' }
  elseif ($maj -eq 23) { $patch = if ($mn -gt 26 -or ($mn -eq 26 -and $pt -ge 4)) { 'patched' } else { 'UNPATCHED' } }
  elseif (@(9, 10, 11, 12, 18) -contains $maj) { $patch = 'NO-FIX' }
  else { $patch = 'UNKNOWN' }
  if ($patch -ne 'patched') {
    foreach ($fp in $FixPatches) {
      if (Test-Path (Join-Path (Join-Path (Join-Path $oh 'inventory') 'oneoffs') $fp)) { $patch = 'patched'; $notes += "fix-patch-$fp"; break }
    }
  }

  # DISPATCHERS from the spfile (binary, but the parameter is stored as text) or pfile
  $disp = 'unknown'
  foreach ($f in @((Join-Path (Join-Path $oh 'database') "SPFILE$sid.ORA"), (Join-Path (Join-Path $oh 'database') "INIT$sid.ORA"))) {
    if (-not (Test-Path $f)) { continue }
    $txt = ''
    try { $txt = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($f)) } catch { continue }
    if ($txt -match "(?i)dispatchers\s*=\s*('[^']*'|`"[^`"]*`"|[^\r\n]+)") { $disp = $Matches[1]; break }
    if ($txt -match '(?i)spfile\s*=') { $disp = 'spfile-elsewhere(ASM?)'; continue }
    $disp = 'none'; break
  }
  $disp = ($disp -replace '[^\x20-\x7E]', '')

  # XDB path: listener first, then DISPATCHERS
  $xdb = ''
  if ($xdbSvc.ContainsKey($sid.ToUpper())) { $xdb = ($xdbSvc[$sid.ToUpper()] -join ' '); $path = 'open' }
  elseif ($lsnOk -and $i.Running -eq 'Y') { $xdb = 'none'; $path = 'closed' }
  else {
    if ($disp -match '(?i)XDB') { $xdb = 'configured(not-confirmed)'; $path = 'open' }
    elseif ($disp -eq 'none') { $xdb = 'not-configured'; $path = 'closed' }
    else { $xdb = 'unknown'; $path = 'unknown' }
    if ($i.Running -eq 'N') { $notes += 'instance-down' }
    if ($lsnTried -and -not $lsnOk) { $notes += 'lsnrctl-unreadable' }
  }

  if ($patch -eq 'patched') { $verdict = 'patched' }
  elseif (@('UNPATCHED', 'NO-FIX', 'CHECK-CSPU') -contains $patch) {
    if ($path -eq 'open') { $verdict = @{ 'UNPATCHED' = 'EXPOSED'; 'NO-FIX' = 'EXPOSED-NO-FIX'; 'CHECK-CSPU' = 'EXPOSED?-CHECK-CSPU' }[$patch] }
    elseif ($path -eq 'closed') { $verdict = "XDB-path-closed($patch)" }
    else { $verdict = "REVIEW($patch; XDB path unknown)" }
  } else { $verdict = 'REVIEW(version unknown)' }
  if ($httpTxt -ne 'none' -and $verdict -ne 'patched') { $notes += 'xdb-http-port-open' }
  if ($ftp.Count -and $verdict -ne 'patched') { $notes += ('xdb-ftp-port-open(' + (@($ftp | Sort-Object -Unique) -join ' ') + ')') }

  # is XDB actually used? (listener log)
  $svcs = @($xdb -split ' ' | Where-Object { $_ -match '(?i)XDB$' })
  if (-not $svcs.Count -and $disp -match '(?i)SERVICE=([A-Za-z0-9_$#.]+)') { $svcs = @($Matches[1]) }
  $xc = 0; $xl = ''
  foreach ($sv in $svcs) {
    foreach ($k in @($xdbCnt.Keys)) { if ($k -eq $sv) { $xc += [int]$xdbCnt[$k]; if ($xdbLast[$k]) { $xl = $xdbLast[$k] } } }
  }
  if (-not $logOk) { $use = 'UNKNOWN(listener log not readable)' }
  elseif ($xc -gt 0 -or $hand -gt 0) {
    $use = "IN-USE(xdb-connects:$xc" + $(if ($xl) { " last $xl" } else { '' }) + "; host-http-handoffs:$hand" + $(if ($handLast) { " last $handLast" } else { '' }) + ')'
  }
  elseif ($httpTxt -ne 'none') { $use = "PORT-SET-NO-RECENT-USE($httpTxt)" }
  else { $use = 'DEFAULT-ONLY' }

  if ($verdict -eq 'patched') { $action = '-' }
  elseif ($verdict -like 'XDB-path-closed*') { $action = 'PATCH' }
  elseif ($verdict -like 'EXPOSED*') {
    if ($use -like 'DEFAULT-ONLY*') { $action = 'BLOCK-NOW' }
    elseif ($use -like 'PORT-SET*') { $action = 'CONFIRM-OWNER' }
    elseif ($use -like 'IN-USE*') { $action = 'COORDINATE' }
    else { $action = 'REVIEW' }
  } else { $action = 'REVIEW' }

  Emit @($oh, $sid, $i.Running, $ver, $patch, $xdb, $disp, $httpTxt, $epsTxt, $verdict, $use, $action, (($notes | ForEach-Object { "$_;" }) -join ' '))
}
