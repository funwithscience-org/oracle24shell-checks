#!/bin/sh
# Mock tests for Oracle24Shell-Block.sh: a fake sqlplus that keeps a tiny "database" in files, the real sensor
# (its test copy) and a fake listener. Needs Linux, root, the 'nobody' user.
# Usage: sudo sh tests/run-block-tests.sh [path to Oracle24Shell-Check.sh; default: the repo's]
# shellcheck disable=SC2016,SC2254,SC2010,SC2012  # literal $ in mock programs; like() takes a glob; ls on test files
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd); SENSOR_SRC=${1:-$ROOT/scripts/Oracle24Shell-Check.sh}
[ "$(id -u)" = 0 ] || { echo 'run as root'; exit 2; }
T=$(mktemp -d /tmp/o24b.XXXXXX); trap 'rm -rf "$T"' EXIT; chmod 755 "$T"
SREV=$(sed -n "s/^REV='\([^']*\)'.*/\1/p" "$SENSOR_SRC")
FAIL=0
check() { if [ "$2" = "$3" ]; then echo "  ok    $1"; else echo "  FAIL  $1"; echo "          got  '$2'"; echo "          want '$3'"; FAIL=$((FAIL + 1)); fi; }
like()  { case "$2" in $3) echo "  ok    $1" ;; *) echo "  FAIL  $1 (got '$2', want $3)"; FAIL=$((FAIL + 1)) ;; esac; }
sed 's/^TESTING=0 /TESTING=1 /' "$SENSOR_SRC" > "$T/Oracle24Shell-Check.sh"
sed 's/^TESTING=0 /TESTING=1 /' "$ROOT/samples/Oracle24Shell-Block.sh" > "$T/block.sh"
chmod 700 "$T/Oracle24Shell-Check.sh" "$T/block.sh"

# ---- homes ----
mkhome() { h="$T/$1"; mkdir -p "$h/bin" "$h/dbs" "$h/lib"; printf '#!/bin/sh\necho %s\n' "$2" > "$h/bin/oraversion"
  printf '#!/bin/sh\necho %s\n' "$h" > "$h/bin/orabasehome"; touch "$h/bin/oracle" "$h/bin/tnslsnr"; chmod 755 "$h/bin/"*; }
mkhome db19 19.21.0.0.0; mkhome db19p 19.33.0.0.0; mkhome grid 19.21.0.0.0
# ---- fake sqlplus: state per SID in $T/db/<SID>/ ----
cat > "$T/db19/bin/sqlplus" <<EOF
#!/bin/sh
T=$T; S=\$T/db/\$ORACLE_SID; in=\$(cat); id -un >> \$T/who
[ -d "\$S" ] || { echo 'ORA-01034: ORACLE not available'; exit 1; }
[ -f "\$S/nologin" ] && { echo 'ORA-01017: invalid username/password'; exit 1; }
xdb_off() { rm -f \$T/svc/\$ORACLE_SID.xdb; }
xdb_on() { printf 'Service "%sXDB" has 1 instance(s).\n  Instance "%s", status READY\n' "\$ORACLE_SID" "\$ORACLE_SID" > \$T/svc/\$ORACLE_SID.xdb; }
case "\$in" in
*O24:PRECHECK*)
  echo "O24|inst|\$(cat \$S/status)|\$ORACLE_SID"; echo "O24|db|\$(cat \$S/role)|\$(cat \$S/openmode)"
  echo "O24|par|cluster_database|\$(cat \$S/rac)"; echo "O24|par|spfile|\$(cat \$S/spfilepath)"
  echo "O24|par|db_name|\$(cat \$S/dbname)"; echo "O24|par|db_unique_name|\$(cat \$S/dbun)"; echo "O24|par|log_archive_config|\$(cat \$S/lac)"
  echo "O24|sbdest|\$(cat \$S/sbdest)"
  echo "O24|mem|\$(grep -c . \$S/mem)"; sed 's/^/O24|memv|/' \$S/mem | grep -v '|\$'
  echo "O24|spf|\$(grep -c . \$S/spf)"; sed 's/^/O24|spfv|/' \$S/spf | grep -v 'spfv|\$'
  echo "O24|circ|\$(cat \$S/circ)"; echo 'O24|end|ok' ;;
*O24:BACKUP*) f=\$(printf '%s' "\$in" | sed -n "s/^create pfile='\\(.*\\)' from spfile;\$/\\1/p"); echo "*.dispatchers=copy" > "\$f" || exit 3; echo 'O24|end|ok' ;;
*O24:APPLY*)
  echo "\$in" >> \$S/applied
  [ -f \$S/failapply ] && { echo 'ORA-02097: parameter cannot be modified because specified value is invalid'; exit 3; }
  : > \$S/mem; : > \$S/spf; [ -f \$S/sticky ] || [ -f \$S/never ] || xdb_off; echo 'O24|end|ok' ;;
*O24:DISPLIST*) echo 'O24|disp|D000'; echo 'O24|end|ok' ;;
*O24:DISPSTOP*) echo stop >> \$S/dispstopped; [ -f \$S/sticky ] && xdb_off ;;
*O24:ROLLBACK*)
  [ -f \$S/failrollback ] && { echo 'ORA-00119: invalid specification'; exit 3; }
  v=\$(printf '%s' "\$in" | sed -n "s/^alter system set dispatchers='\\(.*\\)' scope=both sid='\\*';\$/\\1/p")
  echo "\$v" > \$S/mem; echo "*|\$v" > \$S/spf; xdb_on; echo 'O24|end|ok' ;;
*) echo 'SP2-0734: unknown command'; exit 3 ;;
esac
EOF
chmod 755 "$T/db19/bin/sqlplus"; cp "$T/db19/bin/sqlplus" "$T/db19p/bin/sqlplus"
# ---- listener ----
mkdir -p "$T/svc"; LOG="$T/listener.log"
printf '#!/bin/sh\nif [ "$1" = services ]; then cat %s/svc/* 2>/dev/null; else cat %s/status.txt; fi\n' "$T" "$T" > "$T/grid/bin/lsnrctl"; chmod 755 "$T/grid/bin/lsnrctl"
printf 'Listener Log File         %s\nListening Endpoints Summary...\n  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db1)(PORT=1521)))\n' "$LOG" > "$T/status.txt"
printf '01-OCT-2026 08:00:00 * service_update * ORCL * 0\n20-NOV-2026 09:00:00 * (CONNECT_DATA=(SERVICE_NAME=INUSEXDB)) * (ADDRESS=(PROTOCOL=tcp)(HOST=10.1.1.1)(PORT=5)) * establish * INUSEXDB * 0\n16-DEC-2026 07:00:00 * service_update * ORCL * 0\n' > "$LOG"
# ---- instances ----
P="$T/proc"; : > "$T/ps"; : > "$T/oratab"; n=1000
mkinst() { # SID home  (default: plain DBCA database)
  n=$((n + 1)); s=$1; h="$T/${2:-db19}"; d="$T/db/$s"; mkdir -p "$d" "$P/$n"
  ln -s "$h/bin/oracle" "$P/$n/exe"; ln -s / "$P/$n/root"; : > "$P/$n/environ"; chown nobody "$P/$n"
  echo " $n ora_pmon_$s" >> "$T/ps"; echo "$s:$h:N" >> "$T/oratab"
  echo OPEN > "$d/status"; echo PRIMARY > "$d/role"; echo 'READ WRITE' > "$d/openmode"; echo FALSE > "$d/rac"
  echo "+DATA/$s/spfile$s.ora" > "$d/spfilepath"; echo 0 > "$d/circ"
  echo "$s" > "$d/dbname"; echo "$s" | tr '[:upper:]' '[:lower:]' > "$d/dbun"; echo - > "$d/lac"; echo 0 > "$d/sbdest"
  echo "(PROTOCOL=TCP) (SERVICE=${s}XDB)" > "$d/mem"; echo "*|(PROTOCOL=TCP) (SERVICE=${s}XDB)" > "$d/spf"
  printf 'Service "%s" has 1 instance(s).\n  Instance "%s", status READY\n' "$s" "$s" > "$T/svc/$s.base"
  printf 'Service "%sXDB" has 1 instance(s).\n  Instance "%s", status READY\n' "$s" "$s" > "$T/svc/$s.xdb"
}
for s in ORCL TWO RAC1 STBY EXTRA BUSY PFILE NOLOG STICKY NEVER FAILAP DEAD INUSE SIDSP SNAP STBYRO DGP DGU DGL DGM; do mkinst $s; done; mkinst PAT db19p
# Data Guard: STBY/STBYRO standbys and DGP a primary in groups named in LOG_ARCHIVE_CONFIG (spfile in ASM, so the
# sensor can't see the group); DGU a primary with a standby destination but no DG_CONFIG; DGL a primary whose local
# spfile the sensor reads (so the sensor itself holds BLOCK-NOW back); DGM a sensor group that disagrees with the database
for s in STBY STBYRO DGP DGL; do l=$(echo "$s" | tr '[:upper:]' '[:lower:]'); echo "DG_CONFIG=(${l}_a,${l}_b)" > "$T/db/$s/lac"; echo "${l}_a" > "$T/db/$s/dbun"; done
# STBYRO applies redo (MRP0 running), so the sensor itself holds its BLOCK-NOW back; STBY is a standby whose apply is stopped
MRP=$(awk '$2=="ora_pmon_STBYRO" {print " " $1 + 5000 " ora_mrp0_STBYRO"}' "$T/ps"); echo "$MRP" >> "$T/ps"
echo 1 > "$T/db/DGU/sbdest"; echo 'DG_CONFIG=(dgm_a,dgm_b)' > "$T/db/DGM/lac"
printf "*.db_name='DGL'\n*.db_unique_name='dgl_a'\n*.log_archive_config='DG_CONFIG=(dgl_a,dgl_b)'\n*.dispatchers='(PROTOCOL=TCP) (SERVICE=DGLXDB)'\n" > "$T/db19/dbs/spfileDGL.ora"
printf "*.db_name='DGM'\n*.db_unique_name='other_a'\n*.log_archive_config='DG_CONFIG=(other_a,other_b)'\n*.dispatchers='(PROTOCOL=TCP) (SERVICE=DGMXDB)'\n" > "$T/db19/dbs/spfileDGM.ora"
echo "(PROTOCOL=TCP) (SERVICE=APPSS)" >> "$T/db/TWO/mem"; echo "*|(PROTOCOL=TCP) (SERVICE=APPSS)" >> "$T/db/TWO/spf"
echo TRUE > "$T/db/RAC1/rac"
echo MOUNTED > "$T/db/STBY/status"; echo 'PHYSICAL STANDBY' > "$T/db/STBY/role"; echo MOUNTED > "$T/db/STBY/openmode"
echo "(PROTOCOL=TCP)(SERVICE=EXTRAXDB)(DISPATCHERS=3)" > "$T/db/EXTRA/mem"; echo "*|(PROTOCOL=TCP)(SERVICE=EXTRAXDB)(DISPATCHERS=3)" > "$T/db/EXTRA/spf"
echo 'SNAPSHOT STANDBY' > "$T/db/SNAP/role"
echo 'PHYSICAL STANDBY' > "$T/db/STBYRO/role"; echo 'READ ONLY WITH APPLY' > "$T/db/STBYRO/openmode"
echo 2 > "$T/db/BUSY/circ"; echo - > "$T/db/PFILE/spfilepath"; touch "$T/db/NOLOG/nologin" "$T/db/STICKY/sticky" "$T/db/NEVER/never" "$T/db/FAILAP/failapply" "$T/db/DEAD/never" "$T/db/DEAD/failrollback"
echo "SIDSP|(PROTOCOL=TCP) (SERVICE=SIDSPXDB)" > "$T/db/SIDSP/spf"
n=$((n + 1)); mkdir -p "$P/$n"; ln -s "$T/grid/bin/tnslsnr" "$P/$n/exe"; ln -s / "$P/$n/root"; : > "$P/$n/environ"; chown nobody "$P/$n"
echo " $n $T/grid/bin/tnslsnr LISTENER -inherit" >> "$T/ps"
chown -R nobody "$T/db19" "$T/db19p" "$T/grid" "$T/db" "$T/svc" "$LOG"; chmod 777 "$T"; touch "$T/who"; chmod 666 "$T/who"
export O24_TEST_PROC="$P" O24_TEST_ORATAB="$T/oratab" O24_TEST_PS="$T/ps" O24_TEST_TODAY=2026-12-16 O24_TEST_STATE="$T/state" O24_TEST_WAIT=0
blk() { sh "$T/block.sh" "$@"; }
r() { echo "$1" | awk -F'|' -v s="$2" '$1==s {print $2}'; }
snap() { cat "$T"/db/*/mem "$T"/db/*/spf; ls "$T/svc"; }

echo 'plan mode'
B=$(snap); OUT=$(blk)
check 'every row has 4 columns' "$(echo "$OUT" | awk -F'|' '{print NF}' | sort -u)" 4
check 'ORCL plain default: WOULD-BLOCK' "$(r "$OUT" ORCL)" WOULD-BLOCK
check 'TWO: a second dispatcher entry'  "$(r "$OUT" TWO)" 'SKIPPED(dispatchers-not-single)'
check 'RAC1: cluster database'          "$(r "$OUT" RAC1)" 'SKIPPED(rac)'
check 'STBY: standby skipped by default' "$(r "$OUT" STBY)" 'SKIPPED(standby)'
check 'STBY: --include-standby alone is not enough' "$(r "$(blk --include-standby --sid STBY)" STBY)" 'SKIPPED(dataguard-group-not-cleared)'
check 'STBY: --include-standby with its group cleared would block it' "$(r "$(blk --include-standby --dg-cleared 'STBY[stby_a,stby_b]' --sid STBY)" STBY)" WOULD-BLOCK
check 'DGP: primary in Data Guard, group not cleared' "$(r "$OUT" DGP)" 'SKIPPED(dataguard-group-not-cleared)'
like  'DGP: the detail names the group to clear' "$(echo "$OUT" | awk -F'|' '$1=="DGP" {print $3}')" "*--dg-cleared 'DGP\[dgp_a,dgp_b\]'*"
check 'DGP: another group cleared is not enough' "$(r "$(blk --dg-cleared 'XYZ[a,b]' --sid DGP)" DGP)" 'SKIPPED(dataguard-group-not-cleared)'
check 'DGP: its group cleared, would block' "$(r "$(blk --dg-cleared 'dgp[dgp_a,dgp_b]' --sid DGP)" DGP)" WOULD-BLOCK
check 'DGU: standby destination but no DG_CONFIG' "$(r "$(blk --dg-cleared 'DGU[a,b]' --sid DGU)" DGU)" 'SKIPPED(dataguard-unpaired)'
check 'DGL: sensor held BLOCK-NOW back for its group' "$(r "$OUT" DGL)" 'SKIPPED(dataguard-group-not-cleared)'
check 'DGL: cleared, would block'        "$(r "$(blk --dg-cleared 'DGL[dgl_a,dgl_b]' --sid DGL)" DGL)" WOULD-BLOCK
check 'DGM: sensor and database disagree on the group' "$(r "$(blk --dg-cleared 'DGM[dgm_a,dgm_b]' --sid DGM)" DGM)" 'SKIPPED(dataguard-mismatch)'
check 'a malformed --dg-cleared is refused' "$(blk --dg-cleared 'x;y' | cut -d'|' -f2)" 'REFUSED(bad-dg-group)'
check 'SNAP: other roles are left alone'  "$(r "$OUT" SNAP)" 'SKIPPED(role)'
check 'EXTRA: entry has extra attributes' "$(r "$OUT" EXTRA)" 'SKIPPED(dispatchers-not-default)'
check 'BUSY: shared connections open'   "$(r "$OUT" BUSY)" 'SKIPPED(shared-connections)'
check 'PFILE: no spfile'                "$(r "$OUT" PFILE)" 'SKIPPED(no-spfile)'
check 'NOLOG: OS login fails'           "$(r "$OUT" NOLOG)" 'SKIPPED(no-login)'
check 'SIDSP: SID-specific spfile entry' "$(r "$OUT" SIDSP)" 'SKIPPED(sid-specific)'
check 'INUSE: sensor says COORDINATE'   "$(r "$OUT" INUSE)" 'SKIPPED(sensor:COORDINATE)'
check 'PAT: patched, nothing to do'     "$(r "$OUT" PAT)" ALREADY-MITIGATED
check 'plan mode changed nothing'       "$(snap)" "$B"
check 'plan mode ran no change statement' "$(ls "$T"/db/*/applied 2>/dev/null | wc -l | tr -d ' ')" 0
check 'sqlplus only ever ran as the owner' "$(sort -u "$T/who")" nobody

echo 'apply mode'
OUT=$(blk --apply)
check 'ORCL: BLOCKED'                   "$(r "$OUT" ORCL)" BLOCKED
check 'ORCL: dispatchers empty, XDB service gone' "$(cat "$T/db/ORCL/mem" "$T/db/ORCL/spf" | wc -c | tr -d ' ')/$(ls "$T/svc" | grep -c '^ORCL.xdb')" 0/0
check 'ORCL: before-record and pfile copy kept' "$(grep -c '^service=ORCLXDB$' "$T/state/state/ORCL.before")/$(ls "$T/state/pfile/ORCL" | wc -l | tr -d ' ')" 1/1
check 'STICKY: BLOCKED after stopping the leftover dispatcher' "$(r "$OUT" STICKY)/$(wc -l < "$T/db/STICKY/dispstopped" | tr -d ' ')" BLOCKED/1
check 'ORCL: no dispatcher was stopped when not needed' "$(ls "$T/db/ORCL/dispstopped" 2>/dev/null | wc -l | tr -d ' ')" 0
check 'NEVER: service stayed, so rolled back' "$(r "$OUT" NEVER)" 'ROLLED-BACK(not-confirmed)'
check 'NEVER: original setting is back'  "$(cat "$T/db/NEVER/mem")|$(cat "$T/db/NEVER/spf")" '(PROTOCOL=TCP) (SERVICE=NEVERXDB)|*|(PROTOCOL=TCP) (SERVICE=NEVERXDB)'
check 'FAILAP: database refused, no change' "$(r "$OUT" FAILAP)|$(cat "$T/db/FAILAP/mem")" 'FAILED-NO-CHANGE(refused)|(PROTOCOL=TCP) (SERVICE=FAILAPXDB)'
check 'DEAD: could not restore, says so loudly' "$(r "$OUT" DEAD)" 'ROLLBACK-FAILED(not-confirmed)'
like  'DEAD: detail tells the reader to get a DBA' "$(echo "$OUT" | awk -F'|' '$1=="DEAD" {print $3}')" 'NEEDS A DBA NOW*'
check 'skipped instances were never sent a change' "$(ls "$T"/db/TWO/applied "$T"/db/RAC1/applied "$T"/db/STBY/applied "$T"/db/EXTRA/applied "$T"/db/BUSY/applied "$T"/db/PFILE/applied "$T"/db/NOLOG/applied "$T"/db/INUSE/applied "$T"/db/PAT/applied "$T"/db/SIDSP/applied "$T"/db/SNAP/applied "$T"/db/DGP/applied "$T"/db/DGU/applied "$T"/db/DGL/applied "$T"/db/DGM/applied 2>/dev/null | wc -l | tr -d ' ')" 0
OUTG=$(blk --apply --dg-cleared 'DGP[dgp_a,dgp_b]' --sid DGP)
check 'DGP: applied once its group is cleared' "$(r "$OUTG" DGP)|$(sed -n 's/^dggroup=//p' "$T/state/state/DGP.before")" 'BLOCKED|DGP[dgp_a,dgp_b]'
OUT2=$(blk --apply)
check 'second apply: ORCL already mitigated, nothing resent' "$(r "$OUT2" ORCL)/$(grep -c 'O24:APPLY' "$T/db/ORCL/applied")" 'ALREADY-MITIGATED/1'

echo 'standbys, opted in'
check 'STBYRO: the sensor holds BLOCK-NOW back (redo apply seen, spfile in ASM)' "$(sh "$T/Oracle24Shell-Check.sh" | awk -F'|' '$2=="STBYRO" {print $13"|"$14}')" 'CONFIRM-OWNER|redo-apply-running; dataguard-check-group;'
like  'STBYRO: the skip names the group from the database' "$(blk --include-standby --sid STBYRO | awk -F'|' '{print $2"|"$3}')" "SKIPPED(dataguard-group-not-cleared)|*'STBYRO\[stbyro_a,stbyro_b\]'*"
check 'apply without the flag leaves standbys alone' "$(ls "$T"/db/STBY/applied "$T"/db/STBYRO/applied 2>/dev/null | wc -l | tr -d ' ')" 0
OUT=$(blk --apply --include-standby --dg-cleared 'STBY[stby_a,stby_b]' --dg-cleared 'STBYRO[stbyro_a,stbyro_b]')
check 'STBY mounted standby: BLOCKED'   "$(r "$OUT" STBY)/$(ls "$T/svc" | grep -c '^STBY.xdb')" BLOCKED/0
check 'STBYRO read-only standby: BLOCKED' "$(r "$OUT" STBYRO)" BLOCKED

check 'record says it was a standby'    "$(sed -n 's/^kind=//p' "$T/state/state/STBY.before")" standby
check 'STBY: rollback works on a standby' "$(r "$(blk --rollback --sid STBY)" STBY)|$(cat "$T/db/STBY/mem")" 'RESTORED|(PROTOCOL=TCP) (SERVICE=STBYXDB)'

echo 'rollback mode'
OUT=$(blk --rollback --sid ORCL)
check 'ORCL: RESTORED'                  "$(r "$OUT" ORCL)|$(cat "$T/db/ORCL/mem")" 'RESTORED|(PROTOCOL=TCP) (SERVICE=ORCLXDB)'
check 'only ORCL was touched'           "$(echo "$OUT" | wc -l | tr -d ' ')" 1
check 'TWO: no record, so nothing to roll back' "$(r "$(blk --rollback --sid TWO)" TWO)" NO-RECORD
check 'rollback twice: record is gone'  "$(r "$(blk --rollback --sid ORCL)" ORCL)" NO-RECORD

echo 'guards'
check '--sid for an unknown instance'   "$(r "$(blk --sid NOPE)" NOPE)" 'SKIPPED(not-found)'
mkdir "$T/state/lock"; check 'a second run at the same time is refused' "$(blk | cut -d'|' -f2)" 'REFUSED(already-running)'; rmdir "$T/state/lock"
chmod 666 "$T/Oracle24Shell-Check.sh"; check 'a sensor others can write is refused' "$(blk | cut -d'|' -f2)" 'REFUSED(sensor-not-trusted)'; chmod 700 "$T/Oracle24Shell-Check.sh"
sed -i "s/^REV='$SREV'/REV='$SREV-other'/" "$T/Oracle24Shell-Check.sh"; check 'a different sensor revision is refused' "$(blk | cut -d'|' -f2)" 'REFUSED(sensor-revision)'
check 'unknown argument refused'        "$(blk --force | cut -d'|' -f2)" 'REFUSED(unknown-argument)'
if [ "$FAIL" -gt 0 ]; then echo "$FAIL check(s) failed"; exit 1; fi
echo 'All checks passed'
