#!/bin/sh
# Mock-server tests for both sensor scripts. Builds fake Oracle homes, fake processes, a fake listener and a fake
# listener log in a temporary folder, runs the scripts against them, and checks every column that matters.
# Needs: Linux, root (the Unix script runs Oracle programs as their owner, so the test needs real 'runuser' and the
# 'nobody' user). The Windows script is also tested when PowerShell 7 (pwsh) is installed.
# Usage: sudo sh tests/run-tests.sh
# shellcheck disable=SC2016  # the mock programs are written with literal $ variables on purpose
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo 'run as root (the Unix script switches to the Oracle owner, here "nobody")'; exit 2; }
id nobody >/dev/null 2>&1 || { echo 'needs a "nobody" user'; exit 2; }
T=$(mktemp -d /tmp/o24t.XXXXXX); trap 'rm -rf "$T"' EXIT
chmod 755 "$T"
FAIL=0
check() { if [ "$2" = "$3" ]; then echo "  ok    $1"; else echo "  FAIL  $1"; echo "          got  '$2'"; echo "          want '$3'"; FAIL=$((FAIL + 1)); fi; }
# shellcheck disable=SC2254  # the pattern is meant as a glob
like()  { case "$2" in $3) echo "  ok    $1" ;; *) echo "  FAIL  $1 (got '$2', want $3)"; FAIL=$((FAIL + 1)) ;; esac; }

# test copies of the scripts with their test hooks switched on
sed 's/^TESTING=0 /TESTING=1 /' "$ROOT/scripts/Oracle24Shell-Check.sh" > "$T/check.sh"
sed 's/^\$Testing = 0 /$Testing = 1 /' "$ROOT/scripts/Oracle24Shell-Check.ps1" > "$T/check.ps1"
grep -q '^TESTING=1 ' "$T/check.sh" || { echo 'could not enable test hooks in the Unix script'; exit 2; }
grep -q '^\$Testing = 1 ' "$T/check.ps1" || { echo 'could not enable test hooks in the Windows script'; exit 2; }
RL="$T/runlog"; mkdir -p "$RL"; chmod 777 "$RL"   # mock programs record who ran them here

# ---------- fake Oracle homes ----------
mkhome() { # dir version tool(oraversion|sqlplus-release|sqlplus-version)
  h="$T/$1"; mkdir -p "$h/bin" "$h/dbs" "$h/database" "$h/lib"
  case "$3" in
    oraversion) printf '#!/bin/sh\nid -un >> %s/who\necho %s\n' "$RL" "$2" > "$h/bin/oraversion" ;;
    sqlplus-release)   # 11g/12c: only the base release; needs LD_LIBRARY_PATH like a real old home
      printf '#!/bin/sh\nid -un >> %s/who\ncase "$LD_LIBRARY_PATH" in %s/lib) ;; *) echo "error while loading shared libraries" >&2; exit 127 ;; esac\necho ""\necho "SQL*Plus: Release %s Production"\n' "$RL" "$h" "$2" > "$h/bin/sqlplus" ;;
    sqlplus-version) printf '#!/bin/sh\nid -un >> %s/who\necho "SQL*Plus: Release 19.0.0.0.0 - Production"\necho "Version %s"\n' "$RL" "$2" > "$h/bin/sqlplus" ;;
  esac
  printf '#!/bin/sh\necho "%s"\n' "$h" > "$h/bin/orabasehome"
  touch "$h/bin/oracle"
  for f in "$h/bin/"*; do chmod 755 "$f"; cp "$f" "$f.exe"; done
  # Windows has no LD_LIBRARY_PATH
  [ "$3" = sqlplus-release ] && printf '#!/bin/sh\necho ""\necho "SQL*Plus: Release %s Production"\n' "$2" > "$h/bin/sqlplus.exe"
  return 0
}
mkhome db19a  19.21.0.0.0 oraversion        # ORCL    unpatched 19c, default XDB (service has a db_domain)
mkhome db19old 19.3.0.0.0 oraversion        # stale oratab target for ORCL
mkhome db19b  19.33.0.0.0 oraversion        # PAYDB   19.33
mkhome db19r  19.21.0.0.0 sqlplus-version   # REVERT  XDB removed live, spfile still has it
mkhome db12   12.1.0.2.0  sqlplus-release   # OLD     12c, no XDB
mkhome db23   23.26.3.0.0 oraversion        # CDB23 (running, db_pmon) and STOP23 (stopped)
mkhome db21   21.18.0.0.0 oraversion        # DB21    21c, XDB in use
mkhome grid   19.21.0.0.0 oraversion        # listener home
mkhome grid2  19.21.0.0.0 oraversion        # second listener home, owned by root (must not be run)
mkhome evil   19.21.0.0.0 oraversion        # planted pmon, home owned by root
mkhome ww     19.21.0.0.0 oraversion        # pmon whose bin directory anyone can write
mkhome wevil  19.21.0.0.0 oraversion        # Windows: home that Users can write
for h in evil ww wevil grid2; do
  printf '#!/bin/sh\ntouch %s/pwned-%s\necho 19.21.0.0.0\n' "$RL" "$h" > "$T/$h/bin/oraversion"
  printf '#!/bin/sh\ntouch %s/pwned-%s\necho "Version 19.21.0.0.0"\n' "$RL" "$h" > "$T/$h/bin/sqlplus"
  for f in oraversion sqlplus; do chmod 755 "$T/$h/bin/$f"; cp "$T/$h/bin/$f" "$T/$h/bin/$f.exe"; done
done
spf() { printf '%s\n' "$3" > "$T/$1/dbs/spfile$2.ora"; cp "$T/$1/dbs/spfile$2.ora" "$T/$1/database/SPFILE$2.ORA"; }
spf db19a ORCL   "*.db_name='ORCL'
*.dispatchers='(PROTOCOL=TCP) (SERVICE=ORCLXDB)'
*.max_dispatchers=5"
spf db19r REVERT "*.db_name='REVERT'
REVERT.dispatchers='(PROTOCOL=TCP) (SERVICE=REVERTXDB)'
*.dispatchers='(PROTOCOL=TCP)'"
spf db23 CDB23   "*.db_name='CDB23'"
spf db23 STOP23  "*.db_name='STOP23'
*.dispatchers='(PROTOCOL=TCP) (SERVICE=STOP23XDB)'"
printf "*.db_name='OLD'\n" > "$T/db12/dbs/initOLD.ora"; cp "$T/db12/dbs/initOLD.ora" "$T/db12/database/INITOLD.ORA"

# ---------- fake listener (output comes from files, so each test can change it) ----------
LOGD="$T/diag/tnslsnr/db1/listener"; mkdir -p "$LOGD/alert" "$LOGD/trace"; touch "$LOGD/alert/log.xml"
LOG="$LOGD/trace/listener.log"
for h in grid grid2; do
  printf '#!/bin/sh\nid -un >> %s/who\necho "TNS_ADMIN=$TNS_ADMIN" >> %s/tns\nif [ "$1" = services ]; then cat %s/services.txt; else cat %s/status.txt %s/status.extra 2>/dev/null; fi\n' "$RL" "$RL" "$T" "$T" "$T" > "$T/$h/bin/lsnrctl"
  chmod 755 "$T/$h/bin/lsnrctl"; cp "$T/$h/bin/lsnrctl" "$T/$h/bin/lsnrctl.exe"; touch "$T/$h/bin/tnslsnr"
done
chown -R nobody "$T"/db19a "$T"/db19old "$T"/db19b "$T"/db19r "$T"/db12 "$T"/db23 "$T"/db21 "$T"/grid "$T"/ww
chmod 777 "$T/ww/bin"
cat > "$T/services.txt" <<'EOF'
Services Summary...
Service "ORCL" has 1 instance(s).
  Instance "ORCL", status READY, has 1 handler(s) for this service...
Service "ORCLXDB.example.com" has 1 instance(s).
  Instance "ORCL", status READY, has 1 handler(s) for this service...
      Handler(s):
        "D000" established:0 refused:0 current:0 max:1022 state:ready
           DISPATCHER <machine: db1, pid: 2345>
Service "PAYDB" has 1 instance(s).
  Instance "PAYDB", status READY, has 2 handler(s) for this service...
           DISPATCHER <machine: db1, pid: 2346>
Service "OLD" has 1 instance(s).
  Instance "OLD", status READY, has 1 handler(s) for this service...
Service "CDB23" has 1 instance(s).
  Instance "CDB23", status READY, has 1 handler(s) for this service...
Service "CDB23XDB" has 1 instance(s).
  Instance "CDB23", status READY, has 1 handler(s) for this service...
Service "DB21XDB.corp.example" has 1 instance(s).
  Instance "DB21", status READY, has 1 handler(s) for this service...
Service "REVERT" has 1 instance(s).
  Instance "REVERT", status READY, has 1 handler(s) for this service...
The command completed successfully
EOF
cat > "$T/status.txt" <<EOF
Listener Log File         $LOGD/alert/log.xml
Listening Endpoints Summary...
  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1.example.internal)(PORT=1521)))
  (DESCRIPTION=(ADDRESS=(PROTOCOL=ipc)(KEY=EXTPROC1521)))
The command completed successfully
EOF
MAINLOG='01-OCT-2026 08:00:00 * (CONNECT_DATA=(SERVICE_NAME=ORCL)(CID=(PROGRAM=app)(HOST=app01)(USER=svc))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.5)(PORT=40112)) * establish * ORCL * 0
10-NOV-2026 09:00:00 * (CONNECT_DATA=(SERVICE_NAME=DB21XDB.corp.example)(CID=(PROGRAM=)(HOST=)(USER=))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.1.1.1)(PORT=51516)) * establish * DB21XDB.corp.example * 0
2026-11-20T10:00:00.123+00:00 * (CONNECT_DATA=(SERVICE_NAME=DB21XDB)(CID=(PROGRAM=)(HOST=)(USER=))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.1.1.2)(PORT=51517)) * establish * DB21XDB * 0
16-DEC-2026 06:00:00 * (CONNECT_DATA=(SERVICE_NAME=CDB23XDB)(CID=(PROGRAM=)(HOST=)(USER=))) * (ADDRESS=(PROTOCOL=tcp)(HOST=203.0.113.9)(PORT=4444)) * establish * CDB23XDB * 0
16-DEC-2026 07:00:00 * (CONNECT_DATA=(SERVICE_NAME=ORCL)(CID=(PROGRAM=app)(HOST=app01)(USER=svc))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.5)(PORT=40113)) * establish * ORCL * 0'
printf '%s\n' "$MAINLOG" > "$LOG"; chmod 644 "$LOG"

# ---------- fake processes (/proc and ps) ----------
P="$T/proc"
mkproc() { # pid owner exe [root]
  mkdir -p "$P/$1"; ln -s "$3" "$P/$1/exe"; ln -s "${4:-/}" "$P/$1/root"
  printf 'PATH=/usr/bin\0TNS_ADMIN=%s/grid/network/admin\0' "$T" > "$P/$1/environ"; chown "$2" "$P/$1"
}
mkproc 1001 nobody "$T/db19a/bin/oracle"
mkproc 1002 nobody "$T/db19b/bin/oracle"
mkproc 1003 nobody "$T/db12/bin/oracle"
mkproc 1004 nobody "$T/db23/bin/oracle"
mkproc 1005 nobody "$T/db21/bin/oracle"
mkproc 1006 nobody "$T/db19r/bin/oracle"
mkproc 1010 root   "$T/evil/bin/oracle"
mkproc 1011 nobody "$T/ww/bin/oracle"
mkproc 1012 nobody /usr/bin/sleep
mkproc 1013 nobody /u01/app/oracle/product/19/bin/oracle "$T"
mkproc 1020 nobody "$T/grid/bin/tnslsnr"
mkproc 1021 root   "$T/grid2/bin/tnslsnr"
cat > "$T/ps" <<EOF
  PID COMMAND
 1001 ora_pmon_ORCL
 1002 ora_pmon_PAYDB
 1003 ora_pmon_OLD
 1004 db_pmon_CDB23
 1005 ora_pmon_DB21
 1006 ora_pmon_REVERT
 1010 ora_pmon_EVIL
 1011 ora_pmon_WW
 1012 ora_pmon_FAKE
 1013 ora_pmon_CTR
 1020 $T/grid/bin/tnslsnr LISTENER -inherit
EOF
cat > "$T/oratab" <<EOF
# comment
ORCL:$T/db19old:N
PAYDB:$T/db19b:Y
OLD:$T/db12:N
STOP23:$T/db23:N
DB21:$T/db21:N
REVERT:$T/db19r:N
GONE:$T/removed-home:N
+ASM:$T/grid:N
EOF

run() { O24_TEST_PROC="$P" O24_TEST_ORATAB="$T/oratab" O24_TEST_PS="${PSF:-$T/ps}" O24_TEST_TODAY="${TODAY:-2026-12-16}" sh "$T/check.sh"; }
f() { echo "$1" | awk -F'|' -v s="$2" -v c="$3" '$2==s {print $c}'; }    # output SID column
fd() { echo "$1" | awk -F'|' -v s="$2" -v c="$3" '$1==s {print $c}'; }   # detail output SID column

echo 'Unix script: main scenario'
OUT=$(run)
check 'every row has 15 columns'                 "$(echo "$OUT" | awk -F'|' '{print NF}' | sort -u)" 15
check 'Rev column'                               "$(echo "$OUT" | awk -F'|' '{print $15}' | sort -u)" o24-3
check 'instances found (FAKE and stale GONE left out)' "$(echo "$OUT" | cut -d'|' -f2 | sort | tr '\n' ' ')" 'CDB23 CTR DB21 EVIL OLD ORCL PAYDB REVERT STOP23 WW '
check 'ORCL: 19.21 UNPATCHED, home from /proc'   "$(f "$OUT" ORCL 1)|$(f "$OUT" ORCL 4)|$(f "$OUT" ORCL 5)" "$T/db19a|19.21.0.0.0|UNPATCHED"
check 'ORCL: XDB service with db_domain found (finding 1)' "$(f "$OUT" ORCL 6)" ORCLXDB.example.com
check 'ORCL: *.dispatchers read, max_dispatchers ignored' "$(f "$OUT" ORCL 7)" "'(PROTOCOL=TCP) (SERVICE=ORCLXDB)'"
check 'ORCL: EXPOSED / DEFAULT-ONLY / BLOCK-NOW'  "$(f "$OUT" ORCL 10)|$(f "$OUT" ORCL 11)|$(f "$OUT" ORCL 12)|$(f "$OUT" ORCL 13)" 'EXPOSED|EXPOSED|DEFAULT-ONLY|BLOCK-NOW'
check 'ORCL: oratab points elsewhere (finding 5)' "$(f "$OUT" ORCL 14)" 'oratab-differs;'
check 'ListenerEndpoints'                        "$(f "$OUT" ORCL 9)" db1.example.internal:1521
check 'no HTTP port'                             "$(f "$OUT" ORCL 8)" none
check 'PAYDB 19.33: patched(version)'            "$(f "$OUT" PAYDB 5)|$(f "$OUT" PAYDB 10)|$(f "$OUT" PAYDB 11)|$(f "$OUT" PAYDB 13)" 'patched(version)|patched|PATCHED|-'
check 'PAYDB: shared-server dispatcher noted'    "$(f "$OUT" PAYDB 14)" 'dispatcher-on:PAYDB;'
check 'OLD 12c: version from sqlplus Release line, with LD_LIBRARY_PATH' "$(f "$OUT" OLD 4)|$(f "$OUT" OLD 14)" '12.1.0.2.0|base-release-only;'
check 'OLD: NO-FIX, path closed, MITIGATED/PATCH' "$(f "$OUT" OLD 10)|$(f "$OUT" OLD 11)|$(f "$OUT" OLD 13)" 'XDB-path-closed(NO-FIX)|MITIGATED|PATCH'
check 'CDB23: db_pmon found though not in oratab (finding 2)' "$(f "$OUT" CDB23 1)|$(f "$OUT" CDB23 3)" "$T/db23|Y"
check 'CDB23: connects only since disclosure = INVESTIGATE (finding 9)' "$(f "$OUT" CDB23 12)|$(f "$OUT" CDB23 13)" 'NEW-SINCE-DISCLOSURE|INVESTIGATE'
check 'CDB23: spfile fixed, restart pending'     "$(f "$OUT" CDB23 14)" 'spfile-fixed-restart-pending;'
check 'STOP23: stopped, XDB from spfile, EXPOSED' "$(f "$OUT" STOP23 3)|$(f "$OUT" STOP23 6)|$(f "$OUT" STOP23 10)|$(f "$OUT" STOP23 14)" 'N|configured(not-confirmed)|EXPOSED|instance-down;'
check 'DB21: CHECK-CSPU, in use, COORDINATE'     "$(f "$OUT" DB21 10)|$(f "$OUT" DB21 12)|$(f "$OUT" DB21 13)" 'EXPOSED?-CHECK-CSPU|IN-USE|COORDINATE'
check 'REVERT: version from sqlplus Version line' "$(f "$OUT" REVERT 4)|$(f "$OUT" REVERT 14)" '19.21.0.0.0|reverts-on-restart;'
check 'REVERT: <SID>.dispatchers beats *.dispatchers' "$(f "$OUT" REVERT 7)" "'(PROTOCOL=TCP) (SERVICE=REVERTXDB)'"
check 'REVERT: closed live but reverts on restart (finding 13)' "$(f "$OUT" REVERT 10)|$(f "$OUT" REVERT 11)|$(f "$OUT" REVERT 13)" 'XDB-path-closed(UNPATCHED)|MITIGATED-UNTIL-RESTART|FIX-SPFILE'
check 'EVIL: root-owned home not run (finding 7)' "$(f "$OUT" EVIL 4)|$(f "$OUT" EVIL 10)" 'unknown|REVIEW(version unknown)'
like  'EVIL: reason noted'                       "$(f "$OUT" EVIL 14)" '*not-run(owned-by-root)*'
like  'WW: world-writable bin not run'           "$(f "$OUT" WW 14)" '*not-run(writable:bin)*'
check 'CTR: containerised instance = REVIEW'     "$(f "$OUT" CTR 10)|$(f "$OUT" CTR 11)" 'REVIEW(containerised)|REVIEW'
check 'nothing planted was executed'             "$(find "$RL" -name 'pwned*' | wc -l | tr -d ' ')" 0
check 'every Oracle program ran as the owner, never root' "$(sort -u "$RL/who")" nobody
check 'listener TNS_ADMIN passed from its environment' "$(sort -u "$RL/tns")" "TNS_ADMIN=$T/grid/network/admin"
check 'second run gives identical rows (stable for Tanium)' "$(run)" "$OUT"

echo 'Unix script: detail sensor'
D=$(O24_MODE=detail run)
check 'detail rows have 12 columns'              "$(echo "$D" | awk -F'|' '{print NF}' | sort -u)" 12
check 'DB21: 2 connects before, both name forms and both timestamp formats' "$(fd "$D" DB21 3)|$(fd "$D" DB21 4)|$(fd "$D" DB21 5)|$(fd "$D" DB21 6)" '2|0|2|2026-11-20T10:00:00'
check 'CDB23: 1 connect since disclosure'        "$(fd "$D" CDB23 3)|$(fd "$D" CDB23 4)|$(fd "$D" CDB23 6)" '0|1|16-DEC-2026 06:00:00'
check 'log window'                               "$(fd "$D" ORCL 10)|$(fd "$D" ORCL 11)" '01-OCT-2026 08:00:00|16-DEC-2026 07:00:00'

echo 'Unix script: listener log age'
check 'stale log = UNKNOWN(log-stale), action REVIEW (finding 8)' "$(TODAY=2026-12-20 run | awk -F'|' '$2=="ORCL" {print $12"|"$13}')" 'UNKNOWN(log-stale)|REVIEW'
printf '%s\n' "$MAINLOG" | grep '16-DEC-2026 07' > "$LOG"
check 'short log = NO-USE-SHORT-LOG, CONFIRM-OWNER (finding 8)' "$(run | awk -F'|' '$2=="ORCL" {print $12"|"$13}')" 'NO-USE-SHORT-LOG|CONFIRM-OWNER'
rm -f "$LOG"
cat > "$LOGD/alert/log.xml" <<'EOF'
<msg time='2026-10-01T08:00:00.000+00:00' org_id='oracle' comp_id='tnslsnr'
 type='UNKNOWN' level='16' host_id='db1' host_addr='10.0.0.1'>
 <txt>01-OCT-2026 08:00:00 * (CONNECT_DATA=(SERVICE_NAME=ORCL)(CID=(PROGRAM=app)(HOST=app01)(USER=svc))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.5)(PORT=40112)) * establish * ORCL * 0
 </txt>
</msg>
<msg time='2026-12-16T07:00:00.000+00:00' org_id='oracle' comp_id='tnslsnr'
 type='UNKNOWN' level='16' host_id='db1' host_addr='10.0.0.1'>
 <txt>16-DEC-2026 07:00:00 * (CONNECT_DATA=(SERVICE_NAME=ORCLXDB)(CID=(PROGRAM=)(HOST=)(USER=))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.9)(PORT=40113)) * establish * ORCLXDB * 0
 </txt>
</msg>
EOF
chmod 644 "$LOGD/alert/log.xml"
check 'only log.xml: read through its <txt> lines' "$(run | awk -F'|' '$2=="ORCL" {print $12"|"$13}')" 'NEW-SINCE-DISCLOSURE|INVESTIGATE'
rm -f "$LOGD/alert/log.xml"
check 'no log file = UNKNOWN(log-unreadable)'    "$(run | awk -F'|' '$2=="ORCL" {print $12"|"$13}')" 'UNKNOWN(log-unreadable)|REVIEW'
: > "$LOGD/alert/log.xml"
printf '%s\n%s\n' "$MAINLOG" '16-DEC-2026 05:00:00 * http * (ADDRESS=(PROTOCOL=tcp)(HOST=198.51.100.7)(PORT=5555)) * handoff * http * 0' > "$LOG"; chmod 644 "$LOG"
DH=$(O24_MODE=detail run)
check 'HTTP handoff since disclosure counted'    "$(fd "$DH" ORCL 7)|$(fd "$DH" ORCL 8)|$(fd "$DH" ORCL 9)" '0|1|16-DEC-2026 05:00:00'
printf '%s\n' "$MAINLOG" > "$LOG"

echo 'Unix script: HTTP/FTP presentation endpoint (finding 3)'
echo '  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1.example.internal)(PORT=8080))(Presentation=HTTP)(Session=RAW))' > "$T/status.extra"
OUTH=$(run)
check 'port reported, kept out of ListenerEndpoints' "$(f "$OUTH" ORCL 8)|$(f "$OUTH" ORCL 9)" '8080|db1.example.internal:1521'
check 'OLD (no XDB service) still EXPOSED via the port' "$(f "$OUTH" OLD 10)|$(f "$OUTH" OLD 11)" 'EXPOSED-NO-FIX(http-port)|EXPOSED'
check 'ORCL: port set, no use = CONFIRM-OWNER'   "$(f "$OUTH" ORCL 12)|$(f "$OUTH" ORCL 13)" 'PORT-SET-NO-RECENT-USE|CONFIRM-OWNER'
like  'port noted'                               "$(f "$OUTH" ORCL 14)" '*xdb-http-port-open;*'
echo '  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1.example.internal)(PORT=2100))(Presentation=FTP)(Session=RAW))' > "$T/status.extra"
OUTF=$(run)
check 'FTP port alone also opens the path'       "$(f "$OUTF" OLD 10)|$(f "$OUTF" OLD 8)" 'EXPOSED-NO-FIX(http-port)|none'
like  'FTP port noted'                           "$(f "$OUTF" OLD 14)" '*xdb-ftp-port-open(2100);*'
rm -f "$T/status.extra"

echo 'Unix script: second listener that must not be run (finding 4)'
{ cat "$T/ps"; echo " 1021 $T/grid2/bin/tnslsnr LSNR2"; } > "$T/ps-two"
OUT2=$(PSF="$T/ps-two" run)
check 'ORCL still open from the readable listener' "$(f "$OUT2" ORCL 10)" EXPOSED
check 'REVERT not called closed: falls back to its spfile' "$(f "$OUT2" REVERT 6)|$(f "$OUT2" REVERT 10)" 'configured(not-confirmed)|EXPOSED'
like  'REVERT: lsnrctl-unreadable noted'         "$(f "$OUT2" REVERT 14)" '*lsnrctl-unreadable;*'
check 'OLD: spfile has no XDB, so still closed'  "$(f "$OUT2" OLD 6)|$(f "$OUT2" OLD 10)" 'not-configured|XDB-path-closed(NO-FIX)'
check 'root-owned listener home was not run'     "$(find "$RL" -name 'pwned*' | wc -l | tr -d ' ')|$(sort -u "$RL/who")" '0|nobody'

echo 'Unix script: patch evidence settings (finding 6)'
OUTR=$(O24_REQUIRE=1 run)
check 'REQUIRE_PATCH_EVIDENCE: 19.33 alone is UNCONFIRMED' "$(f "$OUTR" PAYDB 5)|$(f "$OUTR" PAYDB 10)|$(f "$OUTR" PAYDB 11)" 'UNCONFIRMED(version-only)|XDB-path-closed(UNCONFIRMED(version-only))|MITIGATED'
mkdir -p "$T/db21/inventory/oneoffs/36000001/etc/config" "$T/db12/inventory/oneoffs/77777777"
printf '<oneoff>\n<bug number="39999999" value="XDB PROTOCOL SERVER"/>\n</oneoff>\n' > "$T/db21/inventory/oneoffs/36000001/etc/config/inventory.xml"
OUTB=$(O24_FIX_BUGS="39999999" run)
check 'FIX_BUGS: 21c with the fix bug is patched' "$(f "$OUTB" DB21 5)|$(f "$OUTB" DB21 11)" 'patched(bug 39999999)|PATCHED'
like  'FIX_BUGS: noted'                          "$(f "$OUTB" DB21 14)" '*fix-bug-39999999;*'
OUTP=$(O24_FIX_PATCHES="77777777 88888888" O24_REQUIRE=1 run)
check 'FIX_PATCHES: 12c with the patch is patched' "$(f "$OUTP" OLD 5)" 'patched(patch 77777777)'
check 'FIX_PATCHES: others unchanged'            "$(f "$OUTP" DB21 5)|$(f "$OUTP" PAYDB 5)" 'CHECK-CSPU|UNCONFIRMED(version-only)'
rm -rf "$T/db21/inventory" "$T/db12/inventory"

echo 'Unix script: no Oracle'
: > "$T/empty"
check 'NoOracle row'                             "$(O24_TEST_PROC="$P" O24_TEST_ORATAB="$T/empty" O24_TEST_PS="$T/empty" sh "$T/check.sh")" '-|-|-|-|-|-|-|-|-|NoOracle|NO-ORACLE|-|-||o24-3'

if command -v pwsh >/dev/null 2>&1; then
  echo 'Windows script (mocked services and ACLs)'
  cat > "$T/harness.ps1" <<EOF
param([switch]\$TwoListeners)
\$T = '$T'
function global:Get-WmiObject {
  \$l = @(
    [pscustomobject]@{ Name='OracleServiceORCL';   PathName="\$T/db19a/bin/ORACLE.EXE ORCL";    State='Running' },
    [pscustomobject]@{ Name='OracleServicePAYDB';  PathName="\$T/db19b/bin/ORACLE.EXE PAYDB";   State='Running' },
    [pscustomobject]@{ Name='OracleServiceOLD';    PathName="\`"\$T/db12/bin/ORACLE.EXE\`" OLD"; State='Running' },
    [pscustomobject]@{ Name='OracleServiceCDB23';  PathName="\$T/db23/bin/ORACLE.EXE CDB23";    State='Running' },
    [pscustomobject]@{ Name='OracleServiceSTOP23'; PathName="\$T/db23/bin/ORACLE.EXE STOP23";   State='Stopped' },
    [pscustomobject]@{ Name='OracleServiceDB21';   PathName="\$T/db21/bin/ORACLE.EXE DB21";     State='Running' },
    [pscustomobject]@{ Name='OracleServiceREVERT'; PathName="\$T/db19r/bin/ORACLE.EXE REVERT";  State='Running' },
    [pscustomobject]@{ Name='OracleServiceWEVIL';  PathName="\$T/wevil/bin/ORACLE.EXE WEVIL";   State='Running' },
    [pscustomobject]@{ Name='OracleOraGrid19Home1TNSListener'; PathName="\$T/grid/bin/TNSLSNR.EXE"; State='Running' })
  if (\$TwoListeners) { \$l += [pscustomobject]@{ Name='OracleOraGrid2TNSListenerLSNR2'; PathName="\$T/wevil/bin/TNSLSNR.EXE"; State='Running' } }
  \$l
}
# Users can modify everything under 'wevil'; db19b has an inherit-only Users rule, which must be ignored
function global:Get-Acl([string]\$Path) {
  \$o = New-Object PSObject -Property @{ P = \$Path }
  \$o | Add-Member ScriptMethod GetAccessRules {
    \$r = @()
    if (\$this.P -like '*wevil*') { \$r += [pscustomobject]@{ AccessControlType='Allow'; PropagationFlags='None'; IdentityReference=[pscustomobject]@{ Value='S-1-5-32-545' }; FileSystemRights=[System.Security.AccessControl.FileSystemRights]::Modify } }
    if (\$this.P -like '*db19b*') { \$r += [pscustomobject]@{ AccessControlType='Allow'; PropagationFlags='InheritOnly'; IdentityReference=[pscustomobject]@{ Value='S-1-5-32-545' }; FileSystemRights=[System.Security.AccessControl.FileSystemRights]::Modify } }
    \$r += [pscustomobject]@{ AccessControlType='Allow'; PropagationFlags='None'; IdentityReference=[pscustomobject]@{ Value='S-1-5-32-545' }; FileSystemRights=[System.Security.AccessControl.FileSystemRights]::ReadAndExecute }
    ,\$r
  }
  \$o
}
& '$T/check.ps1'
EOF
  pw() { pwsh -NoProfile -File "$T/harness.ps1" "$@" 2>&1; }
  SIDS='CDB23 DB21 OLD ORCL PAYDB REVERT STOP23'
  pick() { for s in $SIDS; do echo "$1" | awk -F'|' -v s="$s" '$2==s'; done | sed 's/oratab-differs; *//'; }
  pickd() { for s in $SIDS; do echo "$1" | awk -F'|' -v s="$s" '$1==s'; done; }
  W=$(O24_TEST_TODAY=2026-12-16 pw)
  check 'Windows: every row has 15 columns'      "$(echo "$W" | awk -F'|' '{print NF}' | sort -u)" 15
  check 'Windows: same rows as Unix for the shared instances' "$(pick "$W")" "$(pick "$OUT")"
  check 'Windows: Users-writable home not run'   "$(f "$W" WEVIL 4)|$(find "$RL" -name 'pwned*' | wc -l | tr -d ' ')" 'unknown|0'
  like  'Windows: reason noted'                  "$(f "$W" WEVIL 14)" '*not-run(writable:*'
  check 'Windows detail: same as Unix'           "$(pickd "$(O24_TEST_TODAY=2026-12-16 O24_MODE=detail pw)")" "$(pickd "$D")"
  echo '  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1.example.internal)(PORT=8080))(Presentation=HTTP)(Session=RAW))' > "$T/status.extra"
  check 'Windows: HTTP port, same as Unix'       "$(pick "$(O24_TEST_TODAY=2026-12-16 pw)")" "$(pick "$OUTH")"
  rm -f "$T/status.extra"
  check 'Windows: stale log'                     "$(O24_TEST_TODAY=2026-12-20 pw | awk -F'|' '$2=="ORCL" {print $12}')" 'UNKNOWN(log-stale)'
  W2=$(O24_TEST_TODAY=2026-12-16 pw -TwoListeners)
  check 'Windows: unrunnable second listener, same fallback as Unix' "$(f "$W2" REVERT 6)|$(f "$W2" REVERT 10)|$(f "$W2" OLD 10)" 'configured(not-confirmed)|EXPOSED|XDB-path-closed(NO-FIX)'
  mkdir -p "$T/db21/inventory/oneoffs/36000001/etc/config"
  printf '<oneoff>\n<bug number="39999999" value="XDB PROTOCOL SERVER"/>\n</oneoff>\n' > "$T/db21/inventory/oneoffs/36000001/etc/config/inventory.xml"
  check 'Windows: FIX_BUGS and REQUIRE'          "$(O24_TEST_TODAY=2026-12-16 O24_FIX_BUGS=39999999 O24_REQUIRE=1 pw | awk -F'|' '$2=="DB21"||$2=="PAYDB" {print $2":"$5}' | sort | tr '\n' ' ')" 'DB21:patched(bug 39999999) PAYDB:UNCONFIRMED(version-only) '
  printf 'function global:Get-WmiObject { @() }\n& %s\n' "'$T/check.ps1'" > "$T/nosvc.ps1"
  check 'Windows: NoOracle row'                  "$(pwsh -NoProfile -File "$T/nosvc.ps1")" '-|-|-|-|-|-|-|-|-|NoOracle|NO-ORACLE|-|-||o24-3'
  PE=$(pwsh -NoProfile -Command "\$t=\$null; \$e=\$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$ROOT/scripts/Oracle24Shell-Check.ps1', [ref]\$t, [ref]\$e); \$e | ForEach-Object { 'line ' + \$_.Extent.StartLineNumber + ': ' + \$_.Message }")
  check 'Windows script parses with no errors (PowerShell parser)' "$PE" ''
  AUD=$(pwsh -NoProfile -Command "& '$ROOT/tests/ps2-audit.ps1' -Files '$ROOT/scripts/Oracle24Shell-Check.ps1'" | grep -v -e '^==' -e 'cmdlets:')
  check 'Windows script uses no PowerShell 3.0+ features' "$AUD" ''
else
  echo 'Windows script: skipped (pwsh not installed)'
fi

if [ "$FAIL" -gt 0 ]; then echo "$FAIL check(s) failed"; exit 1; fi
echo 'All checks passed'
