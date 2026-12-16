#!/bin/sh
# Mock-server tests for both sensor scripts. Builds fake Oracle homes, a fake listener and a fake listener log
# in a temporary folder, runs the scripts against them, and checks the verdicts.
# Needs: sh. The Windows script is also tested when PowerShell 7 (pwsh) is installed. Linux or macOS only.
# Usage: sh tests/run-tests.sh
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SH="$ROOT/scripts/Oracle24Shell-Check.sh"
PS1="$ROOT/scripts/Oracle24Shell-Check.ps1"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
FAIL=0
check() { if [ "$2" = "$3" ]; then echo "  ok    $1"; else echo "  FAIL  $1 (got '$2', want '$3')"; FAIL=$((FAIL + 1)); fi; }
# shellcheck disable=SC2254  # the pattern is meant as a glob
like()  { case "$2" in $3) echo "  ok    $1" ;; *) echo "  FAIL  $1 (got '$2', want $3)"; FAIL=$((FAIL + 1)) ;; esac; }

# ---------- fake Oracle homes ----------
mkhome() { # name version tool(oraversion|sqlplus)
  mkdir -p "$T/$1/bin" "$T/$1/dbs" "$T/$1/database"
  if [ "$3" = oraversion ]; then printf '#!/bin/sh\necho %s\n' "$2" > "$T/$1/bin/oraversion"; fi
  # Unix sqlplus answers only when LD_LIBRARY_PATH points at the home's lib (as older homes need)
  printf '#!/bin/sh\necho ""\necho "SQL*Plus: Release %s Production"\n' "$2" > "$T/$1/bin/sqlplus.exe"
  printf '#!/bin/sh\ncase "$LD_LIBRARY_PATH" in *%s/lib*) ;; *) echo "error while loading shared libraries" >&2; exit 127 ;; esac\necho ""\necho "SQL*Plus: Release %s Production"\n' "$1" "$2" > "$T/$1/bin/sqlplus"
  touch "$T/$1/bin/oracle"
  for f in "$T/$1/bin/"*; do chmod +x "$f"; case "$f" in *.exe) ;; *) [ -e "$f.exe" ] || cp "$f" "$f.exe" ;; esac; done
}
mkhome db19a 19.21.0.0.0 oraversion     # ORCL   unpatched 19c, XDB registered
mkhome db19b 19.33.0.0.0 oraversion     # PAYDB  patched 19c
mkhome db12 12.1.0.2.0 sqlplus          # OLD    12c, no XDB service
mkhome db23 23.26.3.0.0 oraversion      # CDB23  unpatched 23ai, stopped, XDB in spfile
mkhome db21 21.18.0.0.0 oraversion      # DB21   21c, XDB registered and used
mkhome grid 19.21.0.0.0 oraversion      # listener home
for p in "ORCL db19a" "CDB23 db23"; do set -- $p
  printf "*.db_name='%s'\n*.dispatchers='(PROTOCOL=TCP) (SERVICE=%sXDB)'\n" "$1" "$1" > "$T/$2/dbs/spfile$1.ora"
  cp "$T/$2/dbs/spfile$1.ora" "$T/$2/database/SPFILE$1.ORA"
done
printf "*.db_name='OLD'\n" > "$T/db12/dbs/initOLD.ora"; cp "$T/db12/dbs/initOLD.ora" "$T/db12/database/INITOLD.ORA"

# ---------- fake listener and its log ----------
LOG="$T/diag/tnslsnr/db1/listener"; mkdir -p "$LOG/alert" "$LOG/trace"; touch "$LOG/alert/log.xml"
cat > "$T/grid/bin/lsnrctl" <<EOF
#!/bin/sh
if [ "\$1" = services ]; then cat <<'X'
Services Summary...
Service "ORCL" has 1 instance(s).
  Instance "ORCL", status READY, has 1 handler(s) for this service...
Service "ORCLXDB" has 1 instance(s).
  Instance "ORCL", status READY, has 1 handler(s) for this service...
         DISPATCHER <machine: db1, pid: 2345>
Service "PAYDB" has 1 instance(s).
  Instance "PAYDB", status READY, has 1 handler(s) for this service...
Service "OLD" has 1 instance(s).
  Instance "OLD", status READY, has 1 handler(s) for this service...
Service "DB21XDB" has 1 instance(s).
  Instance "DB21", status READY, has 1 handler(s) for this service...
The command completed successfully
X
else cat <<'X'
Listener Log File         $LOG/alert/log.xml
Listening Endpoints Summary...
  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1.example.internal)(PORT=1521)))
  (DESCRIPTION=(ADDRESS=(PROTOCOL=ipc)(KEY=EXTPROC1521)))
  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1.example.internal)(PORT=2100))(Presentation=FTP)(Session=RAW))
The command completed successfully
X
fi
EOF
chmod +x "$T/grid/bin/lsnrctl"; cp "$T/grid/bin/lsnrctl" "$T/grid/bin/lsnrctl.exe"
cat > "$LOG/trace/listener.log" <<'EOF'
14-DEC-2026 09:12:01 * (CONNECT_DATA=(SERVICE_NAME=ORCL)(CID=(PROGRAM=app)(HOST=app01)(USER=svc))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.1.2.3)(PORT=40112)) * establish * ORCL * 0
16-DEC-2026 08:01:44 * (CONNECT_DATA=(SERVICE_NAME=DB21XDB)(CID=(PROGRAM=)(HOST=)(USER=))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.9.9.9)(PORT=51516)) * establish * DB21XDB * 0
EOF

# ---------- Unix inputs ----------
cat > "$T/oratab" <<EOF
# comment
ORCL:$T/db19a:N
PAYDB:$T/db19b:Y
OLD:$T/db12:N
CDB23:$T/db23:N
DB21:$T/db21:N
+ASM:$T/grid:N
EOF
cat > "$T/ps" <<EOF
  PID USER     COMMAND
 1001 oracle   ora_pmon_ORCL
 1002 oracle   ora_pmon_PAYDB
 1003 oracle   ora_pmon_OLD
 1004 oracle   ora_pmon_DB21
 1005 oracle   ora_pmon_+ASM
 1006 grid     $T/grid/bin/tnslsnr LISTENER -inherit
EOF
runsh() { O24_TEST_NOSU=1 O24_TEST_ORATAB="$T/oratab" O24_TEST_PS="${1:-$T/ps}" sh "$SH"; }
col() { echo "$1" | awk -F'|' -v s="$2" -v c="$3" '$3==s {print $c}'; }   # output SID column-number

echo 'Unix script'
OUT=$(runsh)
check '14 columns'                               "$(echo "$OUT" | head -1 | awk -F'|' '{print NF}')" 14
check 'ORCL 19.21: UNPATCHED'                    "$(col "$OUT" ORCL 6)" UNPATCHED
check 'ORCL: XDB service registered'             "$(col "$OUT" ORCL 7)" ORCLXDB
check 'ORCL: EXPOSED'                            "$(col "$OUT" ORCL 11)" EXPOSED
check 'ORCL: default only, BLOCK-NOW'            "$(col "$OUT" ORCL 12)/$(col "$OUT" ORCL 13)" DEFAULT-ONLY/BLOCK-NOW
check 'PAYDB 19.33: patched'                     "$(col "$OUT" PAYDB 11)" patched
check 'OLD 12c: NO-FIX, path closed'             "$(col "$OUT" OLD 11)" 'XDB-path-closed(NO-FIX)'
check 'OLD 12c: version from sqlplus (needs LD_LIBRARY_PATH)' "$(col "$OUT" OLD 5)" 12.1.0.2.0
check 'FTP endpoint kept out of ListenerEndpoints' "$(col "$OUT" ORCL 10)" db1.example.internal:1521
like  'FTP port noted'                           "$(col "$OUT" ORCL 14)" '*xdb-ftp-port-open(2100)*'
mkdir -p "$T/db21/inventory/oneoffs/88888888" "$T/db12/inventory/oneoffs/77777777"
OUTF=$(O24_FIX_PATCHES="88888888 99999999" O24_TEST_NOSU=1 O24_TEST_ORATAB="$T/oratab" O24_TEST_PS="$T/ps" sh "$SH")
check 'FIX_PATCHES: 21c with the listed patch is patched' "$(col "$OUTF" DB21 6)/$(col "$OUTF" DB21 11)" patched/patched
like  'FIX_PATCHES: noted'                       "$(col "$OUTF" DB21 14)" '*fix-patch-88888888*'
check 'FIX_PATCHES: other patches ignored (12c stays NO-FIX)' "$(col "$OUTF" OLD 6)" NO-FIX
check 'CDB23 stopped: XDB from spfile, EXPOSED'  "$(col "$OUT" CDB23 7)/$(col "$OUT" CDB23 11)" 'configured(not-confirmed)/EXPOSED'
like  'DB21 21c: in use, COORDINATE'             "$(col "$OUT" DB21 12)/$(col "$OUT" DB21 13)" 'IN-USE(xdb-connects:1 *)/COORDINATE'
check 'DB21: CHECK-CSPU'                         "$(col "$OUT" DB21 11)" 'EXPOSED?-CHECK-CSPU'
grep -v tnslsnr "$T/ps" > "$T/ps2"
OUT2=$(runsh "$T/ps2")
check 'no listener: ORCL falls back to spfile'   "$(col "$OUT2" ORCL 7)/$(col "$OUT2" ORCL 11)" 'configured(not-confirmed)/EXPOSED'
check 'no listener: usage unknown'               "$(col "$OUT2" ORCL 12)" 'UNKNOWN(listener log not readable)'
: > "$T/empty"
check 'no Oracle: NoOracle row'                  "$(O24_TEST_NOSU=1 O24_TEST_ORATAB="$T/empty" O24_TEST_PS="$T/empty" sh "$SH" | awk -F'|' '{print $11}')" NoOracle

if command -v pwsh >/dev/null 2>&1; then
  echo 'Windows script (mocked services)'
  cat > "$T/harness.ps1" <<EOF
param([switch]\$NoListener)
\$T = '$T'
\$env:COMPUTERNAME = 'DB1'
function global:Get-WmiObject {
  \$l = @(
    [pscustomobject]@{ Name='OracleServiceORCL';  PathName="\$T/db19a/bin/ORACLE.EXE ORCL";  State='Running' },
    [pscustomobject]@{ Name='OracleServicePAYDB'; PathName="\$T/db19b/bin/ORACLE.EXE PAYDB"; State='Running' },
    [pscustomobject]@{ Name='OracleServiceOLD';   PathName="\`"\$T/db12/bin/ORACLE.EXE\`" OLD"; State='Running' },
    [pscustomobject]@{ Name='OracleServiceCDB23'; PathName="\$T/db23/bin/ORACLE.EXE CDB23"; State='Stopped' },
    [pscustomobject]@{ Name='OracleServiceDB21';  PathName="\$T/db21/bin/ORACLE.EXE DB21";  State='Running' })
  if (-not \$NoListener) { \$l += [pscustomobject]@{ Name='OracleOraGrid19Home1TNSListener'; PathName="\$T/grid/bin/TNSLSNR.EXE"; State='Running' } }
  \$l
}
& '$PS1'
EOF
  W=$(pwsh -NoProfile -File "$T/harness.ps1")
  U=$(echo "$OUT" | cut -d'|' -f3-14 | sed "s#$T/##g")
  check 'Windows output identical to Unix (columns 3-14)' "$(echo "$W" | cut -d'|' -f3-14 | sed "s#$T/##g")" "$U"
  WF=$(O24_FIX_PATCHES="88888888" pwsh -NoProfile -File "$T/harness.ps1")
  check 'Windows FIX_PATCHES: 21c patched' "$(col "$WF" DB21 6)" patched
  W2=$(pwsh -NoProfile -File "$T/harness.ps1" -NoListener)
  check 'Windows, no listener: ORCL falls back to spfile' "$(col "$W2" ORCL 11)" EXPOSED
  AUD=$(pwsh -NoProfile -Command "& '$ROOT/tests/ps2-audit.ps1' -Files '$PS1'" | grep -v -e '^==' -e 'cmdlets:')
  check 'Windows script uses no PowerShell 3.0+ features' "$AUD" ''
else
  echo 'Windows script: skipped (pwsh not installed)'
fi

if [ "$FAIL" -gt 0 ]; then echo "$FAIL check(s) failed"; exit 1; fi
echo 'All checks passed'
