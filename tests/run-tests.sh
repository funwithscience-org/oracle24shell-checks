#!/bin/sh
# Mock-server tests for both sensor scripts. Builds fake Oracle homes, fake processes, a fake listener and a fake
# listener log in a temporary folder, runs the scripts against them, and checks every column that matters.
# Needs: Linux, root (the Unix script runs Oracle programs as their owner, so the test needs real 'runuser' and the
# 'nobody' user). The Windows script is also tested when PowerShell 7 (pwsh) is installed.
# Usage: sudo sh tests/run-tests.sh      (O24_SH=bash to run the Unix script under bash instead of sh)
# shellcheck disable=SC2016  # the mock programs are written with literal $ variables on purpose
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo 'run as root (the Unix script switches to the Oracle owner, here "nobody")'; exit 2; }
id nobody >/dev/null 2>&1 || { echo 'needs a "nobody" user'; exit 2; }
T=$(mktemp -d /tmp/o24t.XXXXXX); KP=''
# shellcheck disable=SC2154  # k is the trap's own loop variable
trap 'for k in $KP; do kill "$k" 2>/dev/null; done; rm -rf "$T"' EXIT
SHX=${O24_SH:-sh}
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
mkhome aclfail 19.21.0.0.0 oraversion       # Windows: home whose ACL can't be read
mkhome forge  19.33.0.0.0 oraversion        # a user's own fake 'instance' claiming 19.33
mkhome kern   19.21.0.0.0 oraversion        # real-kernel tests: binary replaced while running
mkhome kern2  19.21.0.0.0 oraversion        # real-kernel tests: binary seen through another mount namespace
for h in evil ww wevil aclfail grid2; do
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
*.db_unique_name='stop23_a'
*.log_archive_config='DG_CONFIG=(stop23_a,STOP23_B)'
*.dispatchers='(PROTOCOL=TCP) (SERVICE=STOP23XDB)'"
printf "*.db_name='OLD'\n" > "$T/db12/dbs/initOLD.ora"; cp "$T/db12/dbs/initOLD.ora" "$T/db12/database/INITOLD.ORA"
pf() { printf '%s\n' "$3" > "$T/$1/dbs/init$2.ora"; cp "$T/$1/dbs/init$2.ora" "$T/$1/database/INIT$2.ORA"; }
# hand-written pfiles (R2): no prefix, spaces round '=', any case, a commented-out line and max_dispatchers
pf db19a PF  "db_name=PF
# dispatchers='(PROTOCOL=TCP)(SERVICE=NOTMEXDB)'
max_dispatchers = 5
log_archive_config = 'dg_config=(pf_y, pf)'
dispatchers = \"(PROTOCOL=TCP)(SERVICE=PFXDB)\""
pf db19a PFR "db_name=PFR
DISPATCHERS=\"(PROTOCOL=TCP)(SERVICE=PFRXDB)\""
# R10: SID-specific '' overrides *.dispatchers; R6: spfile kept in ASM
spf db19a EMPTYD "*.db_name='EMPTYD'
*.dispatchers='(PROTOCOL=TCP) (SERVICE=EMPTYDXDB)'
EMPTYD.dispatchers=''"
pf db19a ASMDB "SPFILE='+DATA/ASMDB/spfileASMDB.ora'"
pf db19a SBY "SPFILE='+DATA/SBY/spfileSBY.ora'"   # a standby with its spfile in ASM, applying redo

# ---------- fake listener (output comes from files, so each test can change it) ----------
LOGD="$T/diag/tnslsnr/db1/listener"; mkdir -p "$LOGD/alert" "$LOGD/trace"; touch "$LOGD/alert/log.xml"
LOG="$LOGD/trace/listener.log"
for h in grid grid2; do
  printf '#!/bin/sh\nid -un >> %s/who\necho "TNS_ADMIN=$TNS_ADMIN" >> %s/tns\nif [ "$1" = services ]; then cat %s/services.txt; else cat %s/status.txt %s/status.extra 2>/dev/null; fi\n' "$RL" "$RL" "$T" "$T" "$T" > "$T/$h/bin/lsnrctl"
  chmod 755 "$T/$h/bin/lsnrctl"; cp "$T/$h/bin/lsnrctl" "$T/$h/bin/lsnrctl.exe"; touch "$T/$h/bin/tnslsnr"
done
chown -R nobody "$T"/db19a "$T"/db19old "$T"/db19b "$T"/db19r "$T"/db12 "$T"/db23 "$T"/db21 "$T"/grid "$T"/ww "$T"/forge
chmod 777 "$T/ww/bin"
chown root "$T/grid" "$T/grid/bin"   # Grid Infrastructure layout (R1): home and bin owned by root, lsnrctl by the grid user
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
Service "PFR" has 1 instance(s).
  Instance "PFR", status READY, has 1 handler(s) for this service...
Service "EMPTYD" has 1 instance(s).
  Instance "EMPTYD", status READY, has 1 handler(s) for this service...
Service "EMPTYDXDB" has 1 instance(s).
  Instance "EMPTYD", status READY, has 1 handler(s) for this service...
Service "ASMDB" has 1 instance(s).
  Instance "ASMDB", status READY, has 1 handler(s) for this service...
Service "SBYXDB" has 1 instance(s).
  Instance "SBY", status READY, has 1 handler(s) for this service...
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
  mkdir -p "$P/$1"; ln -s "$3" "$P/$1/exe"; ln -s "${4:-/}" "$P/$1/root"; mkdir -p "$P/$1/ns"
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
mkproc 1014 nobody "$T/db19a/bin/oracle"
mkproc 1015 nobody "$T/db19a/bin/oracle"
mkproc 1016 nobody "$T/db19a/bin/oracle"
mkproc 1017 nobody "$T/forge/bin/oracle"
mkproc 1018 nobody "$T/db19a/bin/oracle (deleted)"
mkproc 1019 nobody "$T/db19b/bin/oracle (deleted)"
mkproc 1022 nobody "$T/db19a/bin/oracle"
mkproc 1023 nobody "$T/db19a/bin/oracle"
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
 1014 ora_pmon_PFR
 1015 ora_pmon_EMPTYD
 1016 ora_pmon_ASMDB
 1017 ora_pmon_FORGE
 1018 ora_pmon_REPL
 1019 ora_pmon_REPLP
 1022 ora_pmon_SBY
 1023 ora_mrp0_SBY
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
PF:$T/db19a:N
PFR:$T/db19a:N
EMPTYD:$T/db19a:N
ASMDB:$T/db19a:N
REPL:$T/db19a:N
REPLP:$T/db19b:N
SBY:$T/db19a:N
GONE:$T/removed-home:N
+ASM:$T/grid:N
EOF

run() { O24_TEST_PROC="$P" O24_TEST_ORATAB="$T/oratab" O24_TEST_PS="${PSF:-$T/ps}" O24_TEST_TODAY="${TODAY:-2026-12-16}" timeout 300 "$SHX" "$T/check.sh"; }
f() { echo "$1" | awk -F'|' -v s="$2" -v c="$3" '$2==s {print $c}'; }    # output SID column
fd() { echo "$1" | awk -F'|' -v s="$2" -v c="$3" '$1==s {print $c}'; }   # detail output SID column

echo 'Unix script: main scenario'
OUT=$(run)
check 'every row has 16 columns'                 "$(echo "$OUT" | awk -F'|' '{print NF}' | sort -u)" 16
check 'Rev column'                               "$(echo "$OUT" | awk -F'|' '{print $15}' | sort -u)" o24-7
check 'instances found (FAKE and stale GONE left out)' "$(echo "$OUT" | cut -d'|' -f2 | sort | tr '\n' ' ')" 'ASMDB CDB23 CTR DB21 EMPTYD EVIL FORGE OLD ORCL PAYDB PF PFR REPL REPLP REVERT SBY STOP23 WW '
check 'grid-style listener home (root-owned home and bin) is used (R1)' "$(f "$OUT" ORCL 6)|$(f "$OUT" REVERT 11)" 'ORCLXDB.example.com|MITIGATED-UNTIL-RESTART'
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
check 'STOP23: stopped, XDB from spfile, EXPOSED' "$(f "$OUT" STOP23 3)|$(f "$OUT" STOP23 6)|$(f "$OUT" STOP23 10)|$(f "$OUT" STOP23 14)" 'N|configured(not-confirmed)|EXPOSED|instance-down; dataguard-check-group;'
check 'STOP23: Data Guard group from the spfile; BLOCK-NOW held back' "$(f "$OUT" STOP23 16)|$(f "$OUT" STOP23 12)|$(f "$OUT" STOP23 13)" 'STOP23[stop23_a,stop23_b]/stop23_a|DEFAULT-ONLY|CONFIRM-OWNER'
check 'PF: group from a pfile; db_unique_name defaults to db_name' "$(f "$OUT" PF 16)" 'PF[pf,pf_y]/pf'
check 'SBY: standby applying redo, spfile in ASM: BLOCK-NOW held back' "$(f "$OUT" SBY 16)|$(f "$OUT" SBY 12)|$(f "$OUT" SBY 13)|$(f "$OUT" SBY 14)" '?|DEFAULT-ONLY|CONFIRM-OWNER|redo-apply-running; dataguard-check-group;'
check 'no Data Guard = -, spfile in ASM = ?'     "$(f "$OUT" ORCL 16)|$(f "$OUT" ASMDB 16)" '-|?'
check 'DB21: CHECK-CSPU, in use, COORDINATE'     "$(f "$OUT" DB21 10)|$(f "$OUT" DB21 12)|$(f "$OUT" DB21 13)" 'EXPOSED?-CHECK-CSPU|IN-USE|COORDINATE'
check 'REVERT: version from sqlplus Version line' "$(f "$OUT" REVERT 4)|$(f "$OUT" REVERT 14)" '19.21.0.0.0|reverts-on-restart;'
check 'REVERT: <SID>.dispatchers beats *.dispatchers' "$(f "$OUT" REVERT 7)" "'(PROTOCOL=TCP) (SERVICE=REVERTXDB)'"
check 'REVERT: closed live but reverts on restart (finding 13)' "$(f "$OUT" REVERT 10)|$(f "$OUT" REVERT 11)|$(f "$OUT" REVERT 13)" 'XDB-path-closed(UNPATCHED)|MITIGATED-UNTIL-RESTART|FIX-SPFILE'
check 'EVIL: root-owned home not run (finding 7)' "$(f "$OUT" EVIL 4)|$(f "$OUT" EVIL 10)" 'unknown|REVIEW(version unknown)'
like  'EVIL: reason noted'                       "$(f "$OUT" EVIL 14)" '*not-run(runs-as-root)*'
like  'WW: world-writable bin not run'           "$(f "$OUT" WW 14)" '*not-run(writable:bin)*'
check 'CTR: containerised instance = REVIEW'     "$(f "$OUT" CTR 10)|$(f "$OUT" CTR 11)" 'REVIEW(containerised)|REVIEW'
check 'PF: hand-written pfile, stopped = EXPOSED (R2)' "$(f "$OUT" PF 6)|$(f "$OUT" PF 7)|$(f "$OUT" PF 10)" 'configured(not-confirmed)|"(PROTOCOL=TCP)(SERVICE=PFXDB)"|EXPOSED'
check 'PFR: upper-case pfile entry, running = MITIGATED-UNTIL-RESTART (R2)' "$(f "$OUT" PFR 11)|$(f "$OUT" PFR 13)|$(f "$OUT" PFR 14)" 'MITIGATED-UNTIL-RESTART|FIX-SPFILE|reverts-on-restart;'
check "EMPTYD: <SID>.dispatchers='' = none, restart pending (R10)" "$(f "$OUT" EMPTYD 7)|$(f "$OUT" EMPTYD 10)|$(f "$OUT" EMPTYD 14)" 'none|EXPOSED|spfile-fixed-restart-pending;'
check 'ASMDB: closed, spfile in ASM = not checked (R6)' "$(f "$OUT" ASMDB 7)|$(f "$OUT" ASMDB 11)|$(f "$OUT" ASMDB 14)" 'spfile-elsewhere(ASM?)|MITIGATED|spfile-not-checked;'
check 'FORGE: unregistered 19.33 "instance" not counted as PATCHED (R9)' "$(f "$OUT" FORGE 5)|$(f "$OUT" FORGE 11)|$(f "$OUT" FORGE 14)" 'patched(version)|REVIEW|not-in-listener; unregistered;'
check 'REPLP: patched home, old binary still running = PATCHED-RESTART-PENDING' "$(f "$OUT" REPLP 5)|$(f "$OUT" REPLP 11)|$(f "$OUT" REPLP 13)" 'patched(version)|PATCHED-RESTART-PENDING|RESTART'
check 'REPL: binary replaced while running, kept (R5)' "$(f "$OUT" REPL 1)|$(f "$OUT" REPL 3)|$(f "$OUT" REPL 14)" "$T/db19a|Y|binary-replaced; not-in-listener;"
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
printf '%s\n%s\n' '15-DEC-2026 22:00:00 * service_update * ORCL * 0' \
  '16-DEC-2026 06:00:00 * (CONNECT_DATA=(SERVICE_NAME=ORCLXDB)(CID=(PROGRAM=)(HOST=)(USER=))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.5)(PORT=1)) * establish * ORCLXDB * 0' > "$LOG"
check 'use since disclosure, but no history before it = IN-USE(history-unknown) (R3)' "$(run | awk -F'|' '$2=="ORCL" {print $12"|"$13}')" 'IN-USE(history-unknown)|CONFIRM-OWNER'
printf '%s\n' "$MAINLOG" > "$LOG"
CAP=$(( $(printf '%s\n' "$MAINLOG" | tail -3 | wc -c) - 10 ))   # the last two lines and all but the timestamp of a third
OUTC=$(O24_LOG_MAX=$CAP run)
like  'capped window: short, and noted (R4)'      "$(f "$OUTC" ORCL 12)|$(f "$OUTC" ORCL 14)" 'NO-USE-SHORT-LOG|*log-capped;'
like  'changed setting adds +s<checksum> to Rev (Q5)' "$(f "$OUTC" ORCL 15)" 'o24-7+s[0-9][0-9][0-9][0-9]'
check 'lines before the cap, and the cut-off line, are not counted' "$(O24_LOG_MAX=$CAP O24_MODE=detail run | awk -F'|' '$1=="DB21" {print $3"|"$4}')" '0|0'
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
like  'REVERT: lsnrctl-unreadable noted with the reason (R1)' "$(f "$OUT2" REVERT 14)" '*lsnrctl-unreadable(runs-as-root);*'
check 'OLD: spfile has no XDB, so still closed'  "$(f "$OUT2" OLD 6)|$(f "$OUT2" OLD 10)" 'not-configured|XDB-path-closed(NO-FIX)'
check 'root-owned listener home was not run'     "$(find "$RL" -name 'pwned*' | wc -l | tr -d ' ')|$(sort -u "$RL/who")" '0|nobody'

echo 'Unix script: no listener running'
grep -v tnslsnr "$T/ps" > "$T/ps-nolsn"
OUTN=$(PSF="$T/ps-nolsn" run)
check 'forged instance with no listener is still not PATCHED' "$(f "$OUTN" FORGE 11)|$(f "$OUTN" FORGE 14)" 'REVIEW|unregistered;'
check 'real instances (in oratab) are not called unregistered' "$(f "$OUTN" ORCL 6)|$(f "$OUTN" ORCL 11)|$(f "$OUTN" PAYDB 11)" 'configured(not-confirmed)|EXPOSED|PATCHED'

echo 'Unix script: time budget'
OUTD=$(O24_DEADLINE=0 run)
check 'past the deadline no Oracle program starts' "$(f "$OUTD" ORCL 4)|$(f "$OUTD" ORCL 11)" 'unknown|REVIEW'
like  'and the row says why'                     "$(f "$OUTD" ORCL 14)" '*not-run(time-budget)*'

echo 'Unix script: log path that is not a regular file (R8)'
cp "$T/status.txt" "$T/status.keep"
mkfifo "$T/fifo.log"; chown nobody "$T/fifo.log"
sed "s#^Listener Log File .*#Listener Log File         $T/fifo.log#" "$T/status.keep" > "$T/status.txt"
START=$(date +%s); OUTQ=$(run); END=$(date +%s)
check 'FIFO as the log: not read, no hang'       "$(f "$OUTQ" ORCL 12)|$([ $((END - START)) -lt 30 ] && echo fast)" 'UNKNOWN(log-unreadable)|fast'
ln -s "$LOG" "$T/link.log"
sed "s#^Listener Log File .*#Listener Log File         $T/link.log#" "$T/status.keep" > "$T/status.txt"
check 'symlink as the log: not read'             "$(run | awk -F'|' '$2=="ORCL" {print $12}')" 'UNKNOWN(log-unreadable)'
cp "$T/status.keep" "$T/status.txt"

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
check 'TRUST_FROM 19.33 with REQUIRE: 19.33 counts again (Q3)' "$(O24_REQUIRE=1 O24_TRUST='19.33 23.26.5' run | awk -F'|' '$2=="PAYDB"||$2=="CDB23" {print $2":"$5}' | sort | tr '\n' ' ')" 'CDB23:UNPATCHED PAYDB:patched(version) '
check 'TRUST_FROM 19.34: 19.33 stays UNCONFIRMED' "$(O24_REQUIRE=1 O24_TRUST='19.34' run | awk -F'|' '$2=="PAYDB" {print $5}')" 'UNCONFIRMED(version-only)'
check 'TRUST_FROM 21.18 lifts a 21c RU'           "$(O24_TRUST='21.18' run | awk -F'|' '$2=="DB21" {print $5}')" 'patched(version)'
REVB=$(O24_FIX_BUGS="39999999" run | awk -F'|' 'NR==1 {print $15}')
rm -rf "$T/db21/inventory" "$T/db12/inventory"

echo 'Unix script: no Oracle'
: > "$T/empty"
check 'NoOracle row'                             "$(O24_TEST_PROC="$P" O24_TEST_ORATAB="$T/empty" O24_TEST_PS="$T/empty" "$SHX" "$T/check.sh")" '-|-|-|-|-|-|-|-|-|NoOracle|NO-ORACLE|-|-||o24-7|-'

echo 'Data Guard merge (tools/merge-dataguard.py)'
if command -v python3 >/dev/null 2>&1; then
  MG="$ROOT/tools/merge-dataguard.py"
  A=$(echo "$OUT" | awk -F'|' '$2=="STOP23"')                       # this side: no XDB use, EXPOSED
  B=$(echo "$A" | sed 's#/stop23_a$#/stop23_b#; s#|DEFAULT-ONLY|CONFIRM-OWNER|#|IN-USE|COORDINATE|#')   # other side uses XDB
  O=$(echo "$OUT" | awk -F'|' '$2=="ORCL"')
  M=$(printf 'dbhost1|%s\ndbhost2|%s\ndbhost1|%s\n' "$A" "$B" "$O" | python3 -I "$MG" --raw)
  check 'standby gets the primary'"'"'s IN-USE, so no blocking on its own log' "$(echo "$M" | awk -F'|' 'NR==1 {print $(NF-2)"|"$(NF-1)"|"$NF}')" 'IN-USE|COORDINATE|from stop23_b on dbhost2'
  check 'ungrouped row keeps its own values'     "$(echo "$M" | awk -F'|' 'NR==3 {print $(NF-2)"|"$(NF-1)}')" 'DEFAULT-ONLY|BLOCK-NOW'
  B2=$(echo "$A" | sed 's#/stop23_a$#/stop23_b#')
  M2=$(printf 'dbhost1|%s\ndbhost2|%s\n' "$A" "$B2" | python3 -I "$MG" --raw)
  check 'both members unused: BLOCK-NOW for both' "$(echo "$M2" | awk -F'|' '{print $(NF-1)}' | sort -u)" 'BLOCK-NOW'
  M3=$(printf 'dbhost1|%s\n' "$A" | python3 -I "$MG" --raw)
  check 'a member missing from the results: CONFIRM-OWNER' "$(echo "$M3" | awk -F'|' '{print $(NF-1)"|"$NF}')" 'CONFIRM-OWNER|from stop23_a on dbhost1; not reported: stop23_b'
  { echo 'Computer Name,OracleHome,SID,Running,Version,PatchStatus,XDBService,Dispatchers,XDBHttpPorts,ListenerEndpoints,Verdict,State,XDBUse,Action,Notes,Rev,DGGroup,Count'
    printf '%s\n%s\n' "dbhost1|$A|1" "dbhost2|$B|1" | python3 -c 'import csv,sys; w=csv.writer(sys.stdout, lineterminator="\n"); [w.writerow(l.rstrip("\n").split("|")) for l in sys.stdin]'
  } > "$T/export.csv"
  MC=$(python3 -I "$MG" "$T/export.csv")
  check 'Tanium CSV export: columns added, values merged' "$(echo "$MC" | head -1 | awk -F, '{print $(NF-2)","$(NF-1)","$NF}')|$(echo "$MC" | python3 -c 'import csv,sys; r=list(csv.reader(sys.stdin)); print(r[1][-2])')" 'GroupXDBUse,GroupAction,GroupNote|COORDINATE'
else echo '  skip  python3 not installed'; fi

echo 'Unix script: busy listener log (R4)'
awk 'BEGIN { for (d = 0; d < 61; d++) { day = d < 15 ? sprintf("%02d-OCT-2026", d + 17) : (d < 45 ? sprintf("%02d-NOV-2026", d - 14) : sprintf("%02d-DEC-2026", d - 44)); if (d >= 15 && d < 45 && d - 14 > 30) continue
  for (i = 0; i < 8200; i++) printf "%s %02d:%02d:%02d * (CONNECT_DATA=(SERVICE_NAME=ORCL)(CID=(PROGRAM=app)(HOST=app01)(USER=svc))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.%d)(PORT=%d)) * establish * ORCL * 0\n", day, int(i / 342), int(i / 6) % 60, i % 60, i % 250, 40000 + i } }' > "$LOG"
START=$(date +%s); OUTB2=$(run); END=$(date +%s)
check "$(($(wc -c < "$LOG") / 1048576)) MB log over 2 months: DEFAULT-ONLY, not capped" "$(f "$OUTB2" ORCL 12)|$(f "$OUTB2" ORCL 13)" 'DEFAULT-ONLY|BLOCK-NOW'
echo "        (Unix run took $((END - START)) s)"
printf '%s\n' "$MAINLOG" > "$LOG"

echo 'Unix script: real kernel (/proc of live processes)'
if cp /bin/sleep "$T/kern/bin/oracle" && cp /bin/sleep "$T/kern2/bin/oracle" && cp /bin/sleep "$T/kern2/alt"; then
  "$T/kern/bin/oracle" 600 & K1=$!; KP="$KP $K1"
  cp /bin/sleep "$T/kern/bin/oracle.new"; mv -f "$T/kern/bin/oracle.new" "$T/kern/bin/oracle"
  if unshare -m --propagation private true 2>/dev/null; then
    unshare -m --propagation private sh -c "mount --bind '$T/kern2/alt' '$T/kern2/bin/oracle' && exec '$T/kern2/bin/oracle' 600" & K2=$!; KP="$KP $K2"
  else K2=''; fi
  sleep 1
  ln -s "/proc/$K1" "$P/$K1"; { cat "$T/ps"; echo " $K1 ora_pmon_KREPL"; } > "$T/ps-kern"
  [ -n "$K2" ] && { ln -s "/proc/$K2" "$P/$K2"; echo " $K2 ora_pmon_KCTR" >> "$T/ps-kern"; }
  OUTK=$(PSF="$T/ps-kern" run)
  like  'replaced binary on a real kernel: kept, binary-replaced (R5)' "$(f "$OUTK" KREPL 1)|$(f "$OUTK" KREPL 14)" "$T/kern|*binary-replaced;*"
  if [ -n "$K2" ]; then
    check 'other mount namespace, same path, different binary: containerised (R7)' "$(f "$OUTK" KCTR 10)|$(f "$OUTK" KCTR 11)" 'REVIEW(containerised)|REVIEW'
  else echo '  skip  mount-namespace test (unshare not permitted here)'; fi
else echo '  skip  real-kernel tests'; fi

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
    [pscustomobject]@{ Name='OracleServiceACLF';   PathName="\$T/aclfail/bin/ORACLE.EXE ACLF"; State='Running' },
    [pscustomobject]@{ Name='OracleServicePF';     PathName="\$T/db19a/bin/ORACLE.EXE PF";     State='Stopped' },
    [pscustomobject]@{ Name='OracleServicePFR';    PathName="\$T/db19a/bin/ORACLE.EXE PFR";    State='Running' },
    [pscustomobject]@{ Name='OracleServiceEMPTYD'; PathName="\$T/db19a/bin/ORACLE.EXE EMPTYD"; State='Running' },
    [pscustomobject]@{ Name='OracleServiceASMDB';  PathName="\$T/db19a/bin/ORACLE.EXE ASMDB";  State='Running' },
    [pscustomobject]@{ Name='OracleOraGrid19Home1TNSListener'; PathName="\$T/grid/bin/TNSLSNR.EXE"; State='Running' })
  if (\$TwoListeners) { \$l += [pscustomobject]@{ Name='OracleOraGrid2TNSListenerLSNR2'; PathName="\$T/wevil/bin/TNSLSNR.EXE"; State='Running' } }
  \$l
}
# Users can modify everything under 'wevil'; db19b has an inherit-only Users rule, which must be ignored
function global:Get-Acl([string]\$Path) {
  if (\$Path -like '*aclfail*') { throw 'access denied' }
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
  SIDS='ASMDB CDB23 DB21 EMPTYD OLD ORCL PAYDB PF PFR REVERT STOP23'
  pick() { for s in $SIDS; do echo "$1" | awk -F'|' -v s="$s" '$2==s'; done | sed 's/oratab-differs; *//'; }
  pickd() { for s in $SIDS; do echo "$1" | awk -F'|' -v s="$s" '$1==s'; done; }
  W=$(O24_TEST_TODAY=2026-12-16 pw)
  check 'Windows: every row has 16 columns'      "$(echo "$W" | awk -F'|' '{print NF}' | sort -u)" 16
  check 'Windows: same rows as Unix for the shared instances' "$(pick "$W")" "$(pick "$OUT")"
  check 'Windows: Users-writable home not run'   "$(f "$W" WEVIL 4)|$(find "$RL" -name 'pwned*' | wc -l | tr -d ' ')" 'unknown|0'
  like  'Windows: reason noted'                  "$(f "$W" WEVIL 14)" '*not-run(writable:*'
  like  'Windows: unreadable ACL = refused (R11)'  "$(f "$W" ACLF 4)|$(f "$W" ACLF 14)" 'unknown|*not-run(acl-unreadable:*'
  check 'Windows detail: same as Unix'           "$(pickd "$(O24_TEST_TODAY=2026-12-16 O24_MODE=detail pw)")" "$(pickd "$D")"
  echo '  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1.example.internal)(PORT=8080))(Presentation=HTTP)(Session=RAW))' > "$T/status.extra"
  check 'Windows: HTTP port, same as Unix'       "$(pick "$(O24_TEST_TODAY=2026-12-16 pw)")" "$(pick "$OUTH")"
  rm -f "$T/status.extra"
  check 'Windows: stale log'                     "$(O24_TEST_TODAY=2026-12-20 pw | awk -F'|' '$2=="ORCL" {print $12}')" 'UNKNOWN(log-stale)'
  check 'Windows: capped window, same as Unix'    "$(pick "$(O24_TEST_TODAY=2026-12-16 O24_LOG_MAX=$CAP pw)")" "$(pick "$OUTC")"
  printf '%s\n%s\n' '15-DEC-2026 22:00:00 * service_update * ORCL * 0' \
    '16-DEC-2026 06:00:00 * (CONNECT_DATA=(SERVICE_NAME=ORCLXDB)(CID=(PROGRAM=)(HOST=)(USER=))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.5)(PORT=1)) * establish * ORCLXDB * 0' > "$LOG"
  check 'Windows: no history before disclosure (R3)' "$(O24_TEST_TODAY=2026-12-16 pw | awk -F'|' '$2=="ORCL" {print $12"|"$13}')" 'IN-USE(history-unknown)|CONFIRM-OWNER'
  printf '%s\n' "$MAINLOG" > "$LOG"
  check 'Windows: same Rev settings marker as Unix (Q5)' "$(O24_TEST_TODAY=2026-12-16 O24_FIX_BUGS=39999999 pw | awk -F'|' 'NR==1 {print $15}')" "$REVB"
  like  'Windows: time budget'                   "$(O24_TEST_TODAY=2026-12-16 O24_DEADLINE=0 pw | awk -F'|' '$2=="ORCL" {print $4"|"$14}')" 'unknown|*not-run(time-budget)*'
  check 'Windows: TRUST_FROM'                     "$(O24_TEST_TODAY=2026-12-16 O24_REQUIRE=1 O24_TRUST='19.33' pw | awk -F'|' '$2=="PAYDB" {print $5}')" 'patched(version)'
  cp "$T/grid/bin/lsnrctl.exe" "$T/wevil/bin/lsnrctl.exe"
  W2=$(O24_TEST_TODAY=2026-12-16 pw -TwoListeners)
  check 'Windows: unrunnable second listener, same fallback as Unix' "$(f "$W2" REVERT 6)|$(f "$W2" REVERT 10)|$(f "$W2" OLD 10)" 'configured(not-confirmed)|EXPOSED|XDB-path-closed(NO-FIX)'
  like  'Windows: listener refusal reason noted'  "$(f "$W2" REVERT 14)" '*lsnrctl-unreadable(writable:*'
  mkdir -p "$T/db21/inventory/oneoffs/36000001/etc/config"
  printf '<oneoff>\n<bug number="39999999" value="XDB PROTOCOL SERVER"/>\n</oneoff>\n' > "$T/db21/inventory/oneoffs/36000001/etc/config/inventory.xml"
  check 'Windows: FIX_BUGS and REQUIRE'          "$(O24_TEST_TODAY=2026-12-16 O24_FIX_BUGS=39999999 O24_REQUIRE=1 pw | awk -F'|' '$2=="DB21"||$2=="PAYDB" {print $2":"$5}' | sort | tr '\n' ' ')" 'DB21:patched(bug 39999999) PAYDB:UNCONFIRMED(version-only) '
  printf 'function global:Get-WmiObject { @() }\n& %s\n' "'$T/check.ps1'" > "$T/nosvc.ps1"
  check 'Windows: NoOracle row'                  "$(pwsh -NoProfile -File "$T/nosvc.ps1")" '-|-|-|-|-|-|-|-|-|NoOracle|NO-ORACLE|-|-||o24-7|-'
  awk 'BEGIN { for (d = 0; d < 61; d++) { day = d < 15 ? sprintf("%02d-OCT-2026", d + 17) : (d < 45 ? sprintf("%02d-NOV-2026", d - 14) : sprintf("%02d-DEC-2026", d - 44)); if (d >= 15 && d < 45 && d - 14 > 30) continue
    for (i = 0; i < 8200; i++) printf "%s %02d:%02d:%02d * (CONNECT_DATA=(SERVICE_NAME=ORCL)(CID=(PROGRAM=app)(HOST=app01)(USER=svc))) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.0.0.%d)(PORT=%d)) * establish * ORCL * 0\n", day, int(i / 342), int(i / 6) % 60, i % 60, i % 250, 40000 + i } }' > "$LOG"
  START=$(date +%s); WB=$(O24_TEST_TODAY=2026-12-16 pw); END=$(date +%s)
  check 'Windows: busy log, DEFAULT-ONLY'          "$(f "$WB" ORCL 12)" 'DEFAULT-ONLY'
  echo "        (Windows run took $((END - START)) s)"
  printf '%s\n' "$MAINLOG" > "$LOG"
  PE=$(pwsh -NoProfile -Command "\$t=\$null; \$e=\$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$ROOT/scripts/Oracle24Shell-Check.ps1', [ref]\$t, [ref]\$e); \$e | ForEach-Object { 'line ' + \$_.Extent.StartLineNumber + ': ' + \$_.Message }")
  check 'Windows script parses with no errors (PowerShell parser)' "$PE" ''
  AUD=$(pwsh -NoProfile -Command "& '$ROOT/tests/ps2-audit.ps1' -Files '$ROOT/scripts/Oracle24Shell-Check.ps1'" | grep -v -e '^==' -e 'cmdlets:')
  check 'Windows script uses no PowerShell 3.0+ features' "$AUD" ''
else
  echo 'Windows script: skipped (pwsh not installed)'
fi

if [ "$FAIL" -gt 0 ]; then echo "$FAIL check(s) failed"; exit 1; fi
echo 'All checks passed'
