#!/bin/sh
# shellcheck disable=SC2015  # 'check && check || refuse' is used deliberately: refuse when any check fails
# Oracle24Shell (CVE-2026-127507): remove the default XDB dispatcher entry, safely.   (MAKES CHANGES in apply mode)
#
# What it does, per database instance on this server:
#   plan (default)  logs in read-only as SYSDBA, runs every check, and reports what it would do. Changes nothing.
#   --apply         for instances that pass every check: saves the settings, runs
#                       ALTER SYSTEM SET dispatchers='' SCOPE=BOTH SID='*';  ALTER SYSTEM REGISTER;
#                   then confirms with the sensor and the database that the XDB service has gone. If it can't
#                   confirm, it puts the original setting back.
#   --rollback      puts back the setting this script removed (from its own record).
#   --sid <SID>     limit any mode to one instance.
#   --include-standby   also act on physical standbys (mounted or open read-only). Off by default: a standby is
#                   changed only after its primary, and only with its Data Guard group cleared (next option).
#   --dg-cleared '<DB_NAME>[<members>]'   (repeatable) a Data Guard group whose members have ALL been checked: run
#                   tools/merge-dataguard.py on the fleet's sensor results and pass the group (the DGGroup value
#                   before the '/') only where GroupAction is BLOCK-NOW. A database in Data Guard is never changed
#                   without it, because its own listener log can't show what the other members' users do.
#
# Design rule: act only on the plain default case; anything else is left exactly as found and reported.
# An instance is changed only when ALL of these hold:
#   - the sensor (Oracle24Shell-Check.sh, pinned revision) reports Action = BLOCK-NOW for it: unpatched, XDB service
#     registered, no XDB HTTP/FTP port on the server, a listener log of 30+ days with no XDB use, every listener
#     readable
#   - it is running, a single instance (not RAC), started from an spfile, and either an open read-write primary
#     or (with --include-standby) a physical standby that is mounted or open
#   - if it is in Data Guard (DG_CONFIG set, a standby role, or a valid standby destination), its group is named in
#     LOG_ARCHIVE_CONFIG and was passed with --dg-cleared; the sensor's group, when it could read one, matches
#   - DISPATCHERS has exactly one entry, the same in memory and in the spfile (SID '*'), and that entry is exactly
#     (PROTOCOL=TCP)(SERVICE=<name>XDB) with nothing else in it, matching the service the sensor saw
#   - no shared-server connection (circuit) exists right now
#   - sqlplus can be run safely as the instance owner (never as root) and logs in with OS authentication
# It never restarts anything, never edits listener.ora or sqlnet.ora, and never touches the XDB port settings.
#
# Output: one '|' delimited row per instance:  SID|Result|Detail|Rev
#   WOULD-BLOCK            plan mode: every check passed
#   BLOCKED                changed and confirmed closed
#   ALREADY-MITIGATED      nothing to do
#   SKIPPED(reason)        a check didn't pass; nothing was changed
#   FAILED-NO-CHANGE(..)   the change was refused or errored; the database is as it was
#   ROLLED-BACK(reason)    changed, could not confirm, original setting restored and confirmed
#   ROLLBACK-FAILED(..)    changed, could not confirm, and could not restore: NEEDS A DBA NOW
#   RESTORED / RESTORE-FAILED(..) / NO-RECORD   rollback mode
# A log of every step is kept in $STATE_DIR/log, with the saved pfile and the before-values in $STATE_DIR.
#
# SAMPLE. NOT YET RUN AGAINST A REAL ORACLE DATABASE. The control flow is tested against a mock
# (tests/run-block-tests.sh). Linux only. The sensor must sit beside this script (or be named with --sensor), owned
# by root and writable only by root. A run that is killed leaves $STATE_DIR/lock behind: remove it before the next.
# Run plan mode first, then --apply --sid on one test database, with its DBA, before any wider use.

# ---------------- settings ----------------
REV='o24b-3'
SENSOR_REV='o24-6'                    # sensor logic revision this script was written against; others are refused
SENSOR="$(dirname "$0")/Oracle24Shell-Check.sh"
STATE_DIR=/var/opt/o24block
SQL_TIMEOUT=90                        # seconds for each sqlplus call
VERIFY_TRIES=6                        # how many times to look for the XDB service to disappear
VERIFY_WAIT=10                        # seconds between looks
TESTING=0                             # the tests set this to 1 in their own copy; never set it here

PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
LC_ALL=C; export LC_ALL
umask 077
MODE=plan; ONLY_SID=''; INCLUDE_STANDBY=0; DG_CLEARED=''
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) MODE=apply ;;
    --rollback) MODE=rollback ;;
    --plan) MODE=plan ;;
    --sid) shift; ONLY_SID=${1:-} ;;
    --include-standby) INCLUDE_STANDBY=1 ;;
    --dg-cleared) shift; g=$(printf '%s' "${1:-}" | tr -d ' ' | tr '[:lower:]' '[:upper:]')
                  case "$g" in *[!A-Z0-9_\$#,\[\]]*|'') echo "-|REFUSED(bad-dg-group)|${1:-}|$REV"; exit 2 ;; esac
                  DG_CLEARED="$DG_CLEARED $g" ;;
    --sensor) shift; SENSOR=${1:-} ;;
    *) echo "-|REFUSED(unknown-argument)|$1|$REV"; exit 2 ;;
  esac
  shift
done
PROC=/proc
if [ "$TESTING" = 1 ]; then
  PROC=${O24_TEST_PROC:-/proc}; STATE_DIR=${O24_TEST_STATE:-$STATE_DIR}; VERIFY_WAIT=${O24_TEST_WAIT:-$VERIFY_WAIT}
fi

clean() { printf '%s' "$1" | tr -d '|\r' | tr '\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//'; }
res() { printf '%s|%s|%s|%s\n' "$(clean "$1")" "$(clean "$2")" "$(clean "$3")" "$REV"; log "RESULT $1 $2 $3"; }
log() { [ -n "${LOGF:-}" ] && printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOGF"; return 0; }
q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
# shellcheck disable=SC2012
owner_of() { ls -ld "$1" 2>/dev/null | awk '{print $3}'; }
# shellcheck disable=SC2012
perm_of() { ls -ld "$1" 2>/dev/null | awk '{print $1}'; }
others_write() { case "$(perm_of "$1")" in ????????w*) echo y ;; *) echo n ;; esac; }
group_write() { case "$(perm_of "$1")" in ?????w*) echo y ;; *) echo n ;; esac; }

# ---------------- whole-run preconditions: refuse, changing nothing, if any fails ----------------
refuse() { echo "-|REFUSED($1)|$2|$REV"; exit 1; }
[ "$(uname -s 2>/dev/null)" = Linux ] || refuse not-linux 'this script supports Linux only'
[ "$(id -u)" = 0 ] || refuse not-root 'run as root; Oracle programs are run as the instance owner'
command -v timeout >/dev/null 2>&1 || refuse no-timeout 'the timeout command is required'
command -v runuser >/dev/null 2>&1 || refuse no-runuser 'the runuser command is required'
case "$ONLY_SID" in *[!A-Za-z0-9_\$#]*) refuse bad-sid 'SID has unexpected characters' ;; esac
# the sensor is run as root, so it must be root's own file
[ -f "$SENSOR" ] && [ ! -L "$SENSOR" ] || refuse no-sensor "sensor script not found at $SENSOR"
[ "$(owner_of "$SENSOR")" = root ] && [ "$(others_write "$SENSOR")" = n ] && [ "$(group_write "$SENSOR")" = n ] ||
  refuse sensor-not-trusted 'the sensor script must be owned by root and writable only by root'
grep -q "^REV='$SENSOR_REV'" "$SENSOR" || refuse sensor-revision "sensor is not revision $SENSOR_REV"
grep -q "^MODE='summary'" "$SENSOR" || refuse sensor-mode 'sensor must be the summary sensor'

mkdir -p "$STATE_DIR/log" "$STATE_DIR/state" "$STATE_DIR/pfile" 2>/dev/null
[ -d "$STATE_DIR/state" ] && [ "$(owner_of "$STATE_DIR")" = root ] && [ "$(others_write "$STATE_DIR")" = n ] ||
  refuse no-state-dir "cannot use $STATE_DIR"
chmod 700 "$STATE_DIR" "$STATE_DIR/log" "$STATE_DIR/state"; chmod 711 "$STATE_DIR/pfile" 2>/dev/null
chmod 711 "$STATE_DIR"   # the instance owner must be able to reach its own pfile folder, and nothing else
LOGF="$STATE_DIR/log/o24block.log"
mkdir "$STATE_DIR/lock" 2>/dev/null || refuse already-running "another run holds $STATE_DIR/lock"
WORK=$(mktemp -d) || { rmdir "$STATE_DIR/lock"; refuse no-temp 'no private temp dir'; }
trap 'rm -rf "$WORK"; rmdir "$STATE_DIR/lock" 2>/dev/null' EXIT INT TERM
log "START mode=$MODE sid=${ONLY_SID:-all} rev=$REV sensor=$SENSOR"

# ---------------- helpers ----------------
# may this program be run as user u? (never root; program, its folder and the home owned by u or root; none
# world-writable) - the same rule as the sensor
unsafe() {
  u=$1; p=$2; d=$(dirname "$p"); h=$(dirname "$d")
  [ -n "$u" ] || { echo no-owner; return 0; }
  [ "$u" != root ] || { echo runs-as-root; return 0; }
  for f in "$p" "$d" "$h"; do
    [ -e "$f" ] || { echo "missing:$(basename "$f")"; return 0; }
    o=$(owner_of "$f"); { [ "$o" = "$u" ] || [ "$o" = root ]; } || { echo "owner-mismatch:$(basename "$f")"; return 0; }
    [ "$(others_write "$f")" = n ] || { echo "writable:$(basename "$f")"; return 0; }
  done
  return 1
}
ps_list() { if [ "$TESTING" = 1 ] && [ -n "${O24_TEST_PS:-}" ]; then cat "$O24_TEST_PS"; else ps -eo pid,args 2>/dev/null; fi; }
# the pmon process of this SID running from this home: prints its owner
pmon_owner() { # sid home
  ps_list | awk -v s="$1" '$2 == "ora_pmon_" s || $2 == "db_pmon_" s {print $1}' | while read -r pid; do
    [ "$(readlink "$PROC/$pid/exe" 2>/dev/null)" = "$2/bin/oracle" ] || continue
    # shellcheck disable=SC2012
    ls -ldL "$PROC/$pid" 2>/dev/null | awk '{print $3}'; break
  done
}
# run SQL (on stdin) as SYSDBA with OS authentication, as the instance owner, with a clean environment
sqlrun() { # owner home sid
  c="exec env -i PATH=/usr/bin:/bin ORACLE_HOME=$(q "$2") ORACLE_SID=$(q "$3") LD_LIBRARY_PATH=$(q "$2/lib") $(q "$2/bin/sqlplus") -S -L / as sysdba"
  timeout "$SQL_TIMEOUT" runuser -u "$1" -- /bin/sh -c "$c" 2>&1
}
SQLHEAD='whenever sqlerror exit 3
whenever oserror exit 4
set heading off feedback off pagesize 0 linesize 4000 trimspool on verify off echo off define off'
getf() { printf '%s\n' "$1" | awk -F'|' -v k="$2" -v n="${3:-3}" '$1 == "O24" && $2 == k {print $n; exit}'; }
getall() { printf '%s\n' "$1" | awk -F'|' -v k="$2" -v n="${3:-3}" '$1 == "O24" && $2 == k {print $n}'; }
canon() { printf '%s' "$1" | tr -d " \t'\"" | tr '[:lower:]' '[:upper:]'; }
is_default_entry() { printf '%s\n' "$(canon "$1")" | grep -Eq '^\(PROTOCOL=TCP\)\(SERVICE=[A-Z0-9_$#]+XDB\)$'; }
svc_of() { printf '%s\n' "$1" | sed -n 's/.*[Ss][Ee][Rr][Vv][Ii][Cc][Ee][ \t]*=[ \t]*\([A-Za-z0-9_$#]*\).*/\1/p'; }

# the read-only look at the database that every decision rests on
read_db() { # owner home sid  -> output in $DB, rc in $DBRC
  DB=$(printf '%s\n' "$SQLHEAD" '-- O24:PRECHECK' \
    "select 'O24|inst|'||status||'|'||instance_name from v\$instance;" \
    "select 'O24|db|'||database_role||'|'||open_mode from v\$database;" \
    "select 'O24|par|'||name||'|'||nvl(value,'-') from v\$parameter where name in ('cluster_database','spfile','db_name','db_unique_name','log_archive_config');" \
    "select 'O24|sbdest|'||count(*) from v\$archive_dest where target='STANDBY' and status='VALID';" \
    "select 'O24|mem|'||count(*) from v\$parameter2 where name='dispatchers' and value is not null;" \
    "select 'O24|memv|'||value from v\$parameter2 where name='dispatchers' and value is not null;" \
    "select 'O24|spf|'||count(*) from v\$spparameter where name='dispatchers' and isspecified='TRUE' and value is not null;" \
    "select 'O24|spfv|'||sid||'|'||value from v\$spparameter where name='dispatchers' and isspecified='TRUE' and value is not null;" \
    "select 'O24|circ|'||count(*) from v\$circuit;" \
    "select 'O24|end|ok' from dual;" 'exit' | sqlrun "$1" "$2" "$3"); DBRC=$?
  [ "$(getf "$DB" end)" = ok ] || DBRC=9
}
parv() { printf '%s\n' "$DB" | awk -F'|' -v k="$1" '$1 == "O24" && $2 == "par" && $3 == k {print $4; exit}'; }
# is the dispatcher setting exactly as it was before the change? / is it empty everywhere?
db_unchanged() { [ "$(getf "$DB" mem)" = 1 ] && [ "$(getf "$DB" spf)" = 1 ] && [ "$(canon "$(getf "$DB" memv)")" = "$1" ] && [ "$(canon "$(getf "$DB" spfv 4)")" = "$1" ]; }
db_empty() { [ "$(getf "$DB" mem)" = 0 ] && [ "$(getf "$DB" spf)" = 0 ]; }

sensor_rows() { sh "$SENSOR" < /dev/null 2>/dev/null; }
sensor_state() { sensor_rows | awk -F'|' -v s="$1" 'NF == 16 && $2 == s {print $11; exit}'; }
# this database's Data Guard group as the sensor writes it, <DB_NAME>[<DG_CONFIG members, sorted>], from the database
db_group() {
  m=$(parv log_archive_config | tr '[:upper:]' '[:lower:]' | sed -n 's/.*dg_config *= *(\([^)]*\)).*/\1/p' | tr ',' '\n' | tr -d " '\"\t" | grep -v '^$' | sort -u | tr '\n' ',' | sed 's/,$//')
  case "$m" in *,*) printf '%s[%s]' "$(parv db_name | tr -d " '\"\t" | tr '[:lower:]' '[:upper:]')" "$m" ;; esac
}
cleared() { for g in $DG_CLEARED; do [ "$g" = "$(printf '%s' "$1" | tr '[:lower:]' '[:upper:]')" ] && return 0; done; return 1; }

put_back() { # owner home sid service  -> 0 when the original setting is confirmed back
  log "ROLLBACK $3: restoring (PROTOCOL=TCP) (SERVICE=$4)"
  o=$(printf '%s\n' "$SQLHEAD" '-- O24:ROLLBACK' "alter system set dispatchers='(PROTOCOL=TCP) (SERVICE=$4)' scope=both sid='*';" \
      'alter system register;' "select 'O24|end|ok' from dual;" 'exit' | sqlrun "$1" "$2" "$3")
  log "ROLLBACK $3 output: $(clean "$o")"
  read_db "$1" "$2" "$3"
  db_unchanged "(PROTOCOL=TCP)(SERVICE=$(canon "$4"))"
}

# ---------------- one instance ----------------
handle() { # the sensor's 16 columns
  oh=$1; sid=$2; running=$3; xdb=$6; http=$8; state=${11}; use=${12}; action=${13}; notes=${14}; rev=${15}; sdg=${16}
  [ -n "$ONLY_SID" ] && [ "$sid" != "$ONLY_SID" ] && return 0
  [ "$sid" = - ] && return 0
  case "$sid" in *[!A-Za-z0-9_\$#]*|'') res "$sid" 'SKIPPED(odd-sid)' 'SID has unexpected characters'; return 0 ;; esac
  case "$rev" in "$SENSOR_REV"|"$SENSOR_REV"+s*) ;; *) res "$sid" 'SKIPPED(sensor-revision)' "sensor row is $rev"; return 0 ;; esac
  rec="$STATE_DIR/state/$sid.before"

  # ---- rollback mode ----
  if [ "$MODE" = rollback ]; then
    [ -f "$rec" ] || { res "$sid" NO-RECORD 'this script has no record of changing this instance'; return 0; }
    svc=$(sed -n 's/^service=//p' "$rec"); rhome=$(sed -n 's/^home=//p' "$rec")
    case "$svc" in *[!A-Za-z0-9_\$#]*|'') res "$sid" 'RESTORE-FAILED(bad-record)' "unusable record $rec"; return 0 ;; esac
    [ "$running" = Y ] && [ "$rhome" = "$oh" ] || { res "$sid" 'RESTORE-FAILED(not-as-recorded)' 'instance is down or runs from another home'; return 0; }
    owner=$(pmon_owner "$sid" "$oh"); why=$(unsafe "$owner" "$oh/bin/sqlplus") && { res "$sid" "RESTORE-FAILED(not-run:$why)" 'sqlplus not run'; return 0; }
    read_db "$owner" "$oh" "$sid"
    [ "$DBRC" = 0 ] || { res "$sid" 'RESTORE-FAILED(no-login)' 'could not read the database'; return 0; }
    db_empty || { res "$sid" 'RESTORE-FAILED(not-empty)' 'DISPATCHERS is not empty now, so it was changed since; left alone'; return 0; }
    if put_back "$owner" "$oh" "$sid" "$svc"; then mv "$rec" "$rec.restored.$(date +%Y%m%d%H%M%S)"; res "$sid" RESTORED "dispatchers back to (PROTOCOL=TCP) (SERVICE=$svc)"
    else res "$sid" 'RESTORE-FAILED(not-confirmed)' "NEEDS A DBA: see $LOGF"; fi
    return 0
  fi

  # ---- checks from the sensor ----
  case "$state" in
    MITIGATED|PATCHED) res "$sid" ALREADY-MITIGATED "sensor state $state"; return 0 ;;
    MITIGATED-UNTIL-RESTART) res "$sid" 'SKIPPED(fix-spfile)' 'closed now but the spfile still has the entry: for the DBA'; return 0 ;;
    PATCHED-RESTART-PENDING) res "$sid" 'SKIPPED(restart-pending)' 'patched on disk, old binary still running: restart the instance'; return 0 ;;
  esac
  # BLOCK-NOW, or a Data Guard member whose own log is clean and whose sensor held BLOCK-NOW back for its group
  dgmember=n
  case "$action|$use|$notes" in
    BLOCK-NOW\|*) ;;
    CONFIRM-OWNER\|DEFAULT-ONLY\|*dataguard-check-group*) dgmember=y
      [ -n "$DG_CLEARED" ] || { res "$sid" 'SKIPPED(dataguard-group-not-cleared)' "Data Guard group ${sdg%/*}: run tools/merge-dataguard.py on all members' results; if GroupAction is BLOCK-NOW, rerun with --dg-cleared '${sdg%/*}'"; return 0; } ;;
    *) res "$sid" "SKIPPED(sensor:$action)" "sensor state $state, action $action: not the plain default case"; return 0 ;;
  esac
  [ "$running" = Y ] && [ "$state" = EXPOSED ] && [ "$http" = none ] || { res "$sid" 'SKIPPED(sensor-row)' 'sensor row is not a running, exposed instance without XDB ports'; return 0; }
  case "$notes" in *binary-replaced*|*containerised*|*unregistered*|*oratab-differs*|*dispatcher-on*)
    res "$sid" 'SKIPPED(sensor-note)' "sensor notes: $notes"; return 0 ;; esac
  case "$xdb" in *' '*) res "$sid" 'SKIPPED(several-xdb-services)' "$xdb"; return 0 ;; esac
  sxdb=$(canon "${xdb%%.*}")

  # ---- may we talk to it? ----
  owner=$(pmon_owner "$sid" "$oh")
  [ -n "$owner" ] || { res "$sid" 'SKIPPED(no-pmon)' 'no pmon process running from the home the sensor reported'; return 0; }
  why=$(unsafe "$owner" "$oh/bin/sqlplus") && { res "$sid" "SKIPPED(not-run:$why)" 'sqlplus not run, for safety'; return 0; }
  read_db "$owner" "$oh" "$sid"
  [ "$DBRC" = 0 ] || { log "PRECHECK $sid failed rc=$DBRC: $(clean "$DB")"; res "$sid" 'SKIPPED(no-login)' 'could not log in as SYSDBA with OS authentication, or a query failed'; return 0; }

  # ---- checks from the database ----
  ist=$(getf "$DB" inst); role=$(getf "$DB" db); om=$(getf "$DB" db 4); kind=primary
  case "$role" in
    PRIMARY) [ "$ist" = OPEN ] && [ "$om" = 'READ WRITE' ] || { res "$sid" 'SKIPPED(primary-not-open)' "instance $ist, database $om"; return 0; } ;;
    'PHYSICAL STANDBY')
      [ "$INCLUDE_STANDBY" = 1 ] || { res "$sid" 'SKIPPED(standby)' 'physical standby: its log cannot show what the primary uses; run with --include-standby once the primary is blocked'; return 0; }
      case "$ist" in MOUNTED|OPEN) kind=standby ;; *) res "$sid" 'SKIPPED(standby-state)' "instance $ist"; return 0 ;; esac ;;
    *) res "$sid" 'SKIPPED(role)' "database role $role, $om: for the DBA"; return 0 ;;
  esac
  [ "$(parv cluster_database)" = FALSE ] || { res "$sid" 'SKIPPED(rac)' 'cluster database: change it once, deliberately, for all instances'; return 0; }
  # Data Guard, judged from the database itself (the sensor can't read an spfile kept in ASM)
  grp=$(db_group); dgnote=''
  if [ -n "$grp" ] || [ "$kind" = standby ] || [ "$(getf "$DB" sbdest)" != 0 ] || [ "$dgmember" = y ]; then
    [ -n "$grp" ] || { res "$sid" 'SKIPPED(dataguard-unpaired)' 'in Data Guard, but LOG_ARCHIVE_CONFIG has no DG_CONFIG, so its group cannot be checked: for the DBA'; return 0; }
    case "$sdg" in -|'?'|'') ;; *) [ "$(printf '%s' "${sdg%/*}" | tr '[:lower:]' '[:upper:]')" = "$(printf '%s' "$grp" | tr '[:lower:]' '[:upper:]')" ] ||
      { res "$sid" 'SKIPPED(dataguard-mismatch)' "sensor group ${sdg%/*}, database group $grp"; return 0; } ;; esac
    cleared "$grp" || { res "$sid" 'SKIPPED(dataguard-group-not-cleared)' "Data Guard group $grp: run tools/merge-dataguard.py on all members' results; if GroupAction is BLOCK-NOW, rerun with --dg-cleared '$grp'"; return 0; }
    dgnote="; Data Guard group $grp cleared"
  fi
  sp=$(parv spfile); [ -n "$sp" ] && [ "$sp" != - ] || { res "$sid" 'SKIPPED(no-spfile)' 'started from a pfile: the change could not be made to last'; return 0; }
  [ "$(getf "$DB" mem)" = 1 ] && [ "$(getf "$DB" spf)" = 1 ] || { res "$sid" 'SKIPPED(dispatchers-not-single)' "entries in memory: $(getf "$DB" mem), in spfile: $(getf "$DB" spf)"; return 0; }
  memv=$(getf "$DB" memv); spsid=$(getf "$DB" spfv); spfv=$(getf "$DB" spfv 4)
  [ "$spsid" = '*' ] || { res "$sid" 'SKIPPED(sid-specific)' "spfile entry is for SID $spsid"; return 0; }
  is_default_entry "$memv" && is_default_entry "$spfv" || { res "$sid" 'SKIPPED(dispatchers-not-default)' "memory: $memv; spfile: $spfv"; return 0; }
  before=$(canon "$memv")
  [ "$(canon "$spfv")" = "$before" ] || { res "$sid" 'SKIPPED(memory-spfile-differ)' "memory: $memv; spfile: $spfv"; return 0; }
  svc=$(svc_of "$spfv")
  [ "$(canon "$svc")" = "$sxdb" ] || { res "$sid" 'SKIPPED(service-mismatch)' "DISPATCHERS names $svc, the listener has $xdb"; return 0; }
  [ "$(getf "$DB" circ)" = 0 ] || { res "$sid" 'SKIPPED(shared-connections)' "$(getf "$DB" circ) shared-server connection(s) open right now"; return 0; }

  if [ "$MODE" = plan ]; then res "$sid" WOULD-BLOCK "would remove (PROTOCOL=TCP) (SERVICE=$svc); $kind$dgnote; owner $owner"; return 0; fi

  # ---- apply ----
  ts=$(date +%Y%m%d%H%M%S); pd="$STATE_DIR/pfile/$sid"
  mkdir -p "$pd" && chown "$owner" "$pd" && chmod 700 "$pd" || { res "$sid" 'FAILED-NO-CHANGE(no-backup-dir)' "$pd"; return 0; }
  pf="$pd/init_${sid}_before_$ts.ora"
  o=$(printf '%s\n' "$SQLHEAD" '-- O24:BACKUP' "create pfile='$pf' from spfile;" "select 'O24|end|ok' from dual;" 'exit' | sqlrun "$owner" "$oh" "$sid")
  [ "$(getf "$o" end)" = ok ] && [ -s "$pf" ] || { log "BACKUP $sid failed: $(clean "$o")"; res "$sid" 'FAILED-NO-CHANGE(backup)' 'could not save a pfile copy of the spfile'; return 0; }
  printf 'time=%s\nhome=%s\nowner=%s\nkind=%s\ndggroup=%s\nservice=%s\nmemory=%s\nspfile=%s\npfile=%s\n' "$ts" "$oh" "$owner" "$kind" "${grp:--}" "$svc" "$memv" "$spfv" "$pf" > "$rec.new" && mv "$rec.new" "$rec" ||
    { res "$sid" 'FAILED-NO-CHANGE(no-record)' 'could not write the before-record'; return 0; }
  log "APPLY $sid: removing $spfv (pfile copy $pf)"
  o=$(printf '%s\n' "$SQLHEAD" '-- O24:APPLY' "alter system set dispatchers='' scope=both sid='*';" 'alter system register;' "select 'O24|end|ok' from dual;" 'exit' | sqlrun "$owner" "$oh" "$sid")
  log "APPLY $sid output: $(clean "$o")"
  read_db "$owner" "$oh" "$sid"
  if [ "$DBRC" = 0 ] && db_unchanged "$before"; then rm -f "$rec"; res "$sid" 'FAILED-NO-CHANGE(refused)' "the database did not accept the change: $(clean "$o" | cut -c1-120)"; return 0; fi

  # ---- confirm: the database says empty, and the sensor says the service has gone ----
  try=0; ok=n; sst=''; kicked=n
  while [ "$try" -lt "$VERIFY_TRIES" ]; do
    try=$((try + 1))
    read_db "$owner" "$oh" "$sid"
    if [ "$DBRC" = 0 ] && db_empty; then
      sst=$(sensor_state "$sid")
      case "$sst" in MITIGATED|MITIGATED-UNTIL-RESTART) ok=y; break ;; esac
    fi
    # half way: the old dispatcher process may still hold the registration; stop it (nothing else uses one here)
    if [ "$kicked" = n ] && [ "$try" -ge $((VERIFY_TRIES / 2)) ] && [ "$DBRC" = 0 ] && db_empty; then
      kicked=y
      d=$(printf '%s\n' "$SQLHEAD" '-- O24:DISPLIST' "select 'O24|disp|'||name from v\$dispatcher;" "select 'O24|end|ok' from dual;" 'exit' | sqlrun "$owner" "$oh" "$sid")
      for dn in $(getall "$d" disp); do
        case "$dn" in D[0-9][0-9][0-9]) ;; *) continue ;; esac
        log "APPLY $sid: stopping leftover dispatcher $dn"
        printf '%s\n' "$SQLHEAD" '-- O24:DISPSTOP' "alter system shutdown immediate '$dn';" 'alter system register;' 'exit' | sqlrun "$owner" "$oh" "$sid" >/dev/null
      done
    fi
    sleep "$VERIFY_WAIT"
  done
  if [ "$ok" = y ]; then
    det="removed (PROTOCOL=TCP) (SERVICE=$svc); $kind$dgnote; pfile copy $pf"
    [ "$sst" = MITIGATED-UNTIL-RESTART ] && det="$det; the sensor still reads an old spfile file in the home, the database's own spfile is clean"
    [ "$kicked" = y ] && det="$det; stopped the leftover dispatcher"
    res "$sid" BLOCKED "$det"; return 0
  fi
  # ---- could not confirm: put it back ----
  if put_back "$owner" "$oh" "$sid" "$svc"; then rm -f "$rec"; res "$sid" 'ROLLED-BACK(not-confirmed)' "the XDB service did not go away (sensor state ${sst:-unknown}); original setting restored"
  else res "$sid" 'ROLLBACK-FAILED(not-confirmed)' "NEEDS A DBA NOW: change made, not confirmed, and not restored. Before-values in $rec, log $LOGF"; fi
  return 0
}

# ---------------- main ----------------
sensor_rows > "$WORK/rows"
[ -s "$WORK/rows" ] || { res - 'REFUSED(sensor-no-output)' 'the sensor returned nothing'; exit 1; }
found=n
while IFS='|' read -r c1 c2 c3 c4 c5 c6 c7 c8 c9 c10 c11 c12 c13 c14 c15 c16 extra <&3; do
  [ -n "$c16" ] && [ -z "$extra" ] || { res "${c2:--}" 'SKIPPED(sensor-row-format)' 'sensor row does not have 16 columns'; continue; }
  [ -z "$ONLY_SID" ] || [ "$c2" = "$ONLY_SID" ] && found=y
  handle "$c1" "$c2" "$c3" "$c4" "$c5" "$c6" "$c7" "$c8" "$c9" "$c10" "$c11" "$c12" "$c13" "$c14" "$c15" "$c16"
done 3< "$WORK/rows"
[ -n "$ONLY_SID" ] && [ "$found" = n ] && res "$ONLY_SID" 'SKIPPED(not-found)' 'the sensor reports no such instance on this server'
log "END"
exit 0
