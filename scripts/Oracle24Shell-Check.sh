#!/bin/sh
# Oracle24Shell (CVE-2026-127507) exposure check for Linux/Unix database servers  (READ-ONLY)
# Tanium sensor (Unix script). No database login is used. Runs as root, but never runs an Oracle program as root:
# oraversion, sqlplus, orabasehome and lsnrctl are run as the user that owns them, and only when that user owns the
# program, its directory and the home, none of them is world-writable, and the owner isn't root. Running as the owner
# means a planted program can't gain anything it didn't already have.
#
# Output (MODE=summary): one '|' delimited row per database instance (or one NoOracle row), 16 columns:
#   OracleHome|SID|Running|Version|PatchStatus|XDBService|Dispatchers|XDBHttpPorts|ListenerEndpoints|
#   Verdict|State|XDBUse|Action|Notes|Rev|DGGroup
# DGGroup pairs Data Guard primaries and standbys (same value before the '/' on every member), so
# tools/merge-dataguard.py can give each member the most cautious XDB use of its group.
# Tanium adds the computer name, so there is no host column. Every value is stable between runs unless something
# changed on the server, so rows aggregate across the fleet and a rerun shows only real changes.
# Output (MODE=detail, for a second sensor): counts and times from the listener log, which change on every run:
#   SID|XDBServices|ConnectsBeforeDisclosure|ConnectsSince|DistinctSources|LastConnect|
#   HostHttpHandoffsBefore|HostHttpHandoffsSince|LastHandoff|LogOldest|LogNewest|Rev
#
# Full reference: docs/COLUMNS.md in https://github.com/funwithscience-org/oracle24shell-checks
# Thresholds come from public reporting of Oracle's December 2026 CSPU (15 Dec 2026); verify against Oracle's advisory.
# Tested on Linux; AIX and Solaris are best effort (no /proc/<pid>/exe, so homes come from oratab, and no 'timeout').

# ---------------- settings ----------------
REV='o24-7'                 # logic revision, reported in the Rev column (a +s<number> suffix = settings changed)
MODE='summary'              # 'detail' for the second (listener-log detail) sensor
# Patch numbers or bug numbers that fix CVE-2026-127507 without changing the version: the 21c CSPU, a December
# patch on top of 19.33 / 23.26.4, or a fix supplied for 11g/12c/18c under extended support. Space-separated.
# A patch counts when $ORACLE_HOME/inventory/oneoffs/<patch> exists; a bug counts when any oneoffs/*/etc/config/
# inventory.xml lists it (this survives composite and superseding patches).
FIX_PATCHES=''
FIX_BUGS=''
# 1 = a version at or above the threshold is not enough; a FIX_PATCHES or FIX_BUGS match is required.
# Set it once Oracle's patch document (MOS CPU465) shows the fix is a patch applied on top of the release update.
REQUIRE_PATCH_EVIDENCE=0
# Versions that count as fixed by version alone, even with REQUIRE_PATCH_EVIDENCE=1, once Oracle's document makes
# that clear, e.g. '19.34 23.26.5' (or a later 21c RU, e.g. '21.25'). Each applies to its own major release.
TRUST_FROM=''
DISCLOSURE='2026-12-15'     # XDB use first seen after this date may be scanning or attack traffic
LOG_MAX_BYTES=1073741824    # read at most the last 1 GB of each listener log (only XDB/handoff lines are parsed)
LOG_TIME_LIMIT=60           # seconds for reading all listener logs together; past this the row says log-read-incomplete
STALE_DAYS=2                # newest log entry older than this = log not being written
MIN_WINDOW_DAYS=30          # a log covering less than this can miss monthly jobs
TESTING=0                   # tests/run-tests.sh sets this to 1 in its own copy; never set it here

PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 077
ME=$(id -un 2>/dev/null)
CALL_DEADLINE=''
PROC=/proc; ORATABS='/etc/oratab /var/opt/oracle/oratab'; TODAY=$(date +%Y-%m-%d)
if [ "$TESTING" = 1 ]; then
  PROC=${O24_TEST_PROC:-/proc}; ORATABS=${O24_TEST_ORATAB:-$ORATABS}; TODAY=${O24_TEST_TODAY:-$TODAY}
  FIX_PATCHES=${O24_FIX_PATCHES:-$FIX_PATCHES}; FIX_BUGS=${O24_FIX_BUGS:-$FIX_BUGS}
  REQUIRE_PATCH_EVIDENCE=${O24_REQUIRE:-$REQUIRE_PATCH_EVIDENCE}; MODE=${O24_MODE:-$MODE}
  TRUST_FROM=${O24_TRUST:-$TRUST_FROM}; LOG_MAX_BYTES=${O24_LOG_MAX:-$LOG_MAX_BYTES}
  CALL_DEADLINE=${O24_DEADLINE:-}
fi
# settings marker: if any setting differs from the shipped default, Rev gets +s<checksum> (the same on Windows)
SETTINGS="$FIX_PATCHES;$FIX_BUGS;$REQUIRE_PATCH_EVIDENCE;$TRUST_FROM;$DISCLOSURE;$LOG_MAX_BYTES;$STALE_DAYS;$MIN_WINDOW_DAYS;$LOG_TIME_LIMIT"
if [ "$SETTINGS" != ';;0;;2026-12-15;1073741824;2;30;60' ]; then
  REV="$REV+s$(printf '%s\n' "$SETTINGS" | awk '{ for (i = 1; i <= length($0); i++) { c = index("0123456789", substr($0, i, 1)); h = (h * 31 + (c ? c - 1 : 10)) % 9973 } } END { printf "%04d", h }')"
fi
LC_ALL=C; export LC_ALL

clean() { printf '%s' "$1" | tr -d '|\r' | tr '\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//'; }
out() { n=0; line=''; for v in "$@"; do n=$((n + 1)); if [ $n -eq 1 ]; then line=$(clean "$v"); else line="$line|$(clean "$v")"; fi; done; printf '%s\n' "$line"; }
q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }          # single-quote for sh -c
tl() { if command -v timeout >/dev/null 2>&1; then timeout 30 "$@"; else "$@"; fi; }
tll() { if command -v timeout >/dev/null 2>&1; then timeout "$LOG_EACH" "$@"; else "$@"; fi; }   # log reads
# Time budget, so the sensor always reports before a 300 s Tanium timeout: no new Oracle command starts after
# 150 s (each is limited to 30 s), and log reading gets LOG_TIME_LIMIT in total. Worst case is about 240 s.
now() { awk 'BEGIN { srand(); print srand() }'; }      # epoch seconds, portable
T0=$(now); CALL_DEADLINE=${CALL_DEADLINE:-150}

# owner of a file or directory, and whether everyone can write it
# shellcheck disable=SC2012  # ls -ld is the portable way to read an owner (no stat -c on AIX/Solaris)
owner_of() { ls -ld "$1" 2>/dev/null | awk '{print $3}'; }
# shellcheck disable=SC2012
others_write() { ls -ld "$1" 2>/dev/null | awk '{print (substr($1,9,1)=="w" ? "y" : "n")}'; }

# A program may be run only as a real user (never root, never empty), and only if it, its directory and the home
# are each owned by that user or by root (Grid Infrastructure homes are root-owned) and none is world-writable.
# Prints the reason when refused.
unsafe() { # user program
  u=$1; p=$2; d=$(dirname "$p"); h=$(dirname "$d")
  [ -n "$u" ] || { echo 'no-owner'; return 0; }
  [ "$u" != root ] || { echo 'runs-as-root'; return 0; }
  for f in "$p" "$d" "$h"; do
    [ -e "$f" ] || { echo "missing:$(basename "$f")"; return 0; }
    o=$(owner_of "$f"); { [ "$o" = "$u" ] || [ "$o" = root ]; } || { echo "owner-mismatch:$(basename "$f")"; return 0; }
    [ "$(others_write "$f")" = n ] || { echo "writable:$(basename "$f")"; return 0; }
  done
  return 1
}
if command -v runuser >/dev/null 2>&1 && runuser --help 2>&1 | grep -q -- '-u'; then RUNUSER=y; else RUNUSER=n; fi
# run an Oracle program as its owner with a clean environment: run_as user home program [args...] (args are quoted)
run_as() {
  u=$1; h=$2; shift 2; p=$1; shift
  why=$(unsafe "$u" "$p") && { echo "REFUSED:$why"; return 1; }
  [ $(( $(now) - T0 )) -lt "$CALL_DEADLINE" ] || { echo 'REFUSED:time-budget'; return 1; }
  c="ORACLE_HOME=$(q "$h"); LD_LIBRARY_PATH=$(q "$h/lib"); LIBPATH=$(q "$h/lib"); export ORACLE_HOME LD_LIBRARY_PATH LIBPATH;"
  [ -n "${TNSA:-}" ] && c="$c TNS_ADMIN=$(q "$TNSA"); export TNS_ADMIN;"
  c="$c exec $(q "$p")"; for a in "$@"; do c="$c $(q "$a")"; done
  if [ "$ME" = root ]; then
    if [ "$RUNUSER" = y ]; then tl runuser -u "$u" -- /bin/sh -c "$c" 2>/dev/null; else tl su -s /bin/sh "$u" -c "$c" 2>/dev/null; fi
  elif [ "$ME" = "$u" ]; then tl /bin/sh -c "$c" 2>/dev/null
  else echo 'REFUSED:not-owner'; return 1; fi
}

# owner of a process (long names are cut by 'ps -o user', so ask /proc first)
# shellcheck disable=SC2012
proc_user() { u=$(ls -ldL "$PROC/$1" 2>/dev/null | awk '{print $3}'); [ -n "$u" ] && { echo "$u"; return; }; ps -o user= -p "$1" 2>/dev/null | tr -d ' '; }
proc_exe() { readlink "$PROC/$1/exe" 2>/dev/null | sed 's/ (deleted)$//'; }          # path of the running binary
exe_deleted() { case "$(readlink "$PROC/$1/exe" 2>/dev/null)" in *' (deleted)') return 0 ;; esac; return 1; }
# device:inode of a file (follows links, including /proc/<pid>/exe into another mount namespace)
# shellcheck disable=SC2012
fid() { stat -L -c '%d:%i' "$1" 2>/dev/null || ls -Ldi "$1" 2>/dev/null | awk '{print $1}'; }
# the running binary is not the file at the same path on the host: the process lives in a container (or chroot)
in_container() { # pid exe
  r=$(readlink "$PROC/$1/root" 2>/dev/null); [ -n "$r" ] && [ "$r" != / ] && return 0
  a=$(fid "$PROC/$1/exe"); [ -n "$a" ] || return 1
  [ "$a" != "$(fid "$2")" ]
}

# working directory: private, created fresh, never reused
WORK=$(mktemp -d 2>/dev/null) || { WORK="/tmp/o24chk.$$"; mkdir "$WORK" 2>/dev/null || WORK=''; }
if [ -z "$WORK" ] || [ ! -d "$WORK" ] || [ "$(owner_of "$WORK")" != "$ME" ]; then
  out '-' '-' '-' '-' '-' '-' '-' '-' '-' 'REVIEW(no private temp dir)' 'REVIEW' '-' 'REVIEW' '' "$REV" '-'; exit 0
fi
trap 'rm -rf "$WORK"' EXIT INT TERM

if [ "$TESTING" = 1 ] && [ -n "${O24_TEST_PS:-}" ]; then cat "$O24_TEST_PS"; else ps -eo pid,args 2>/dev/null; fi > "$WORK/ps"
: > "$WORK/oratab"
for t in $ORATABS; do
  [ -r "$t" ] && grep -v '^[[:space:]]*#' "$t" | awk -F: 'NF>=2 && $1!="" && $1!="*" && $1!~/^[+-]/ {print $1"|"$2}' >> "$WORK/oratab"
done

# ---------------- instances ----------------
# running: ora_pmon_<SID> (up to 21c) or db_pmon_<SID> (23ai); home from /proc/<pid>/exe = <home>/bin/oracle
: > "$WORK/inst"   # sid|home|running|owner|notes
awk '{ if ($2 ~ /^(ora|db)_pmon_/) { s=$2; sub(/^(ora|db)_pmon_/, "", s); if (s !~ /^[+-]/ && s != "") print $1"|"s } }' "$WORK/ps" |
while IFS='|' read -r pid sid; do
  notes=''; home='?'
  exe=$(proc_exe "$pid")
  ot=$(awk -F'|' -v s="$sid" '$1==s {print $2; exit}' "$WORK/oratab")
  if [ -n "$exe" ]; then
    case "$exe" in */bin/oracle) home=${exe%/bin/oracle} ;; *) continue ;; esac   # not an Oracle instance: ignore
    if exe_deleted "$pid"; then notes='binary-replaced;'                           # running code is the old binary
    elif in_container "$pid" "$exe"; then notes='containerised;'; fi
    [ -n "$ot" ] && [ "$(readlink -f "$ot" 2>/dev/null || echo "$ot")" != "$home" ] && notes="$notes oratab-differs;"
  elif [ -n "$ot" ]; then home=$ot; notes='home-from-oratab;'
  fi
  printf '%s|%s|Y|%s|%s\n' "$sid" "$home" "$(proc_user "$pid")" "$notes" >> "$WORK/inst"
done
# not running: oratab entries with a real home
while IFS='|' read -r sid home; do
  awk -F'|' -v s="$sid" '$1==s {f=1} END {exit !f}' "$WORK/inst" && continue
  [ -e "$home/bin/oracle" ] || continue                                    # stale entry (agent home, removed DB)
  printf '%s|%s|N|%s|\n' "$sid" "$home" "$(owner_of "$home/bin/oracle")" >> "$WORK/inst"
done < "$WORK/oratab"

# ---------------- listeners ----------------
: > "$WORK/svc"; : > "$WORK/seen"; : > "$WORK/dsvc"; : > "$WORK/eps"; : > "$WORK/http"; : > "$WORK/ftp"; : > "$WORK/logs"
LSN_TRIED=0; LSN_BAD=0; LSN_WHY=''
lsn_bad() { LSN_BAD=1; [ -n "$LSN_WHY" ] || LSN_WHY=$1; }
awk '{ for (i=2;i<=NF;i++) if ($i ~ /\/tnslsnr$/) { n=$(i+1); if (n=="" || n ~ /^-/) n="LISTENER"; print $1"|"$i"|"n; break } }' "$WORK/ps" > "$WORK/lsn"
while IFS='|' read -r pid bin name; do
  LSN_TRIED=1
  exe=$(proc_exe "$pid"); [ -n "$exe" ] && [ "$exe" != "$(readlink -f "$bin" 2>/dev/null || echo "$bin")" ] && { lsn_bad exe-mismatch; continue; }
  u=$(proc_user "$pid"); lh=$(dirname "$(dirname "$bin")")
  TNSA=$(tr '\0' '\n' < "$PROC/$pid/environ" 2>/dev/null | sed -n 's/^TNS_ADMIN=//p' | head -1)
  so=$(run_as "$u" "$lh" "$lh/bin/lsnrctl" services "$name")
  if ! printf '%s' "$so" | grep -q 'Service "'; then
    case "$so" in REFUSED:*) lsn_bad "${so#REFUSED:}" ;; *) lsn_bad no-output ;; esac; continue
  fi
  printf '%s\n' "$so" | awk -v F="$WORK" '
    /^Service "/ { s=$0; sub(/^Service "/, "", s); sub(/".*/, "", s); next }
    /Instance "/ { i=$0; sub(/.*Instance "/, "", i); sub(/".*/, "", i); print i >> (F"/seen")
                   if (toupper(s) ~ /XDB(\.|$)/) print i"|"s >> (F"/svc"); next }
    /DISPATCHER/ { if (i != "" && toupper(s) !~ /XDB(\.|$)/) print i"|"s >> (F"/dsvc") }'
  st=$(run_as "$u" "$lh" "$lh/bin/lsnrctl" status "$name")
  printf '%s\n' "$st" | grep -i 'Presentation=HTTP' | sed -n 's/.*[Pp][Oo][Rr][Tt]=\([0-9]*\).*/\1/p' >> "$WORK/http"
  printf '%s\n' "$st" | grep -i 'Presentation=FTP' | sed -n 's/.*[Pp][Oo][Rr][Tt]=\([0-9]*\).*/\1/p' >> "$WORK/ftp"
  printf '%s\n' "$st" | grep -i '(PROTOCOL=tcp' | grep -iv 'Presentation=' |
    sed -n 's/.*[Hh][Oo][Ss][Tt]=\([^)]*\)).*[Pp][Oo][Rr][Tt]=\([0-9]*\).*/\1:\2/p' >> "$WORK/eps"
  logf=$(printf '%s\n' "$st" | sed -n 's/^Listener Log File *//p' | head -1 | tr -d '\r')
  case "$logf" in
    */alert/log.xml) t="$(dirname "$(dirname "$logf")")/trace/$(echo "$name" | tr '[:upper:]' '[:lower:]').log"
                     [ -r "$t" ] && logf=$t ;;
  esac
  # read only a regular file (not a link, FIFO or device) owned by the listener's user or root
  if [ -n "$logf" ] && [ -f "$logf" ] && [ ! -L "$logf" ]; then
    lo_=$(owner_of "$logf"); { [ "$lo_" = "$u" ] || [ "$lo_" = root ]; } && echo "$logf" >> "$WORK/logs"
  fi
done < "$WORK/lsn"
TNSA=''
lst() { [ -s "$1" ] && sort -u "$1" | tr '\n' ' ' | sed 's/ *$//'; }
HTTP_PORTS=$(lst "$WORK/http"); [ -z "$HTTP_PORTS" ] && HTTP_PORTS=none
FTP_PORTS=$(lst "$WORK/ftp")
EPS=$(lst "$WORK/eps"); [ -z "$EPS" ] && { [ "$LSN_TRIED" = 1 ] && EPS=unknown || EPS=no-listener-running; }

# ---------------- listener log ----------------
# For each log: the first and last timestamped lines of the window (the last LOG_MAX_BYTES), plus only the lines
# that mention XDB or a handoff (grep is far faster than parsing every line). Window lines are tagged '#W '.
XDBNAMES=$(cut -d'|' -f2 "$WORK/svc" | awk '{print toupper($0); s=toupper($0); sub(/\..*/, "", s); print s}' | sort -u | tr '\n' ' ')
TSRE='^[ \t]*(<txt>)?([0-9][0-9]-[A-Za-z][A-Za-z][A-Za-z]-[0-9][0-9][0-9][0-9] |[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ])'
GA=-a; echo x | grep -a x >/dev/null 2>&1 || GA=''
CAPPED=0
: > "$WORK/logscan"
if [ -s "$WORK/logs" ]; then
  sort -u "$WORK/logs" > "$WORK/logs.u"
  LOG_EACH=$(( LOG_TIME_LIMIT / $(wc -l < "$WORK/logs.u") )); [ "$LOG_EACH" -ge 5 ] || LOG_EACH=5
  : > "$WORK/capped"; : > "$WORK/logfail"
  while read -r lf; do sz=$(wc -c < "$lf" 2>/dev/null | tr -d ' '); [ "${sz:-0}" -gt "$LOG_MAX_BYTES" ] && { CAPPED=1; echo "$lf" >> "$WORK/capped"; }; done < "$WORK/logs.u"
  while read -r lf; do
    # a log longer than the cap starts mid-line: drop that first, cut-off line
    cut1() { if grep -qxF "$lf" "$WORK/capped"; then { IFS= read -r _; cat; }; else cat; fi; }
    tl tail -c "$LOG_MAX_BYTES" "$lf" 2>/dev/null | cut1 | awk -v re="$TSRE" '$0 ~ re { print "#W " $0; exit }'
    # shellcheck disable=SC2086  # GA is '-a' or empty
    { tll tail -c "$LOG_MAX_BYTES" "$lf" 2>/dev/null || echo "$lf" >> "$WORK/logfail"; } | cut1 | grep $GA -i -E 'xdb|handoff'
    tl tail -c 1048576 "$lf" 2>/dev/null | awk -v re="$TSRE" '$0 ~ re { l = $0 } END { if (l != "") print "#W " l }'
  done < "$WORK/logs.u" |
  awk -v names="$XDBNAMES" -v today="$TODAY" -v disc="$DISCLOSURE" '
    function dn(y, m, d) { if (m <= 2) { y--; m += 12 }; return int(365.25*(y+4716)) + int(30.6001*(m+1)) + d }
    function iso(s,   a) { split(s, a, "-"); return dn(a[1]+0, a[2]+0, a[3]+0) }
    BEGIN { split("JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC", M, " "); for (k in M) MI[M[k]] = k
            n = split(names, N, " "); D = iso(disc); T = iso(today); lo = 0; hi = 0 }
    { win = sub(/^#W /, ""); d = 0; stamp = ""; sub(/^[ \t]*<txt>/, "")          # log.xml keeps each entry on a <txt> line
      if (match($0, /^[0-9][0-9]-[A-Za-z][A-Za-z][A-Za-z]-[0-9][0-9][0-9][0-9] [0-9:]+/)) {
        stamp = substr($0, 1, RLENGTH); mo = MI[toupper(substr($0, 4, 3))]
        if (mo) d = dn(substr($0, 8, 4)+0, mo+0, substr($0, 1, 2)+0) }
      else if (match($0, /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][T ][0-9:]+/)) {
        stamp = substr($0, 1, RLENGTH); d = iso(substr($0, 1, 10)) }
      if (d) { if (!lo || d < lo) { lo = d; los = stamp }; if (d >= hi) { hi = d; his = stamp } }
      if (win) next
      u = toupper($0)
      if (index(u, "HANDOFF * HTTP")) { if (d && d < D) hb++; else ha++; if (stamp != "") hl = stamp; next }
      if (!index(u, "XDB")) next
      for (k = 1; k <= n; k++) if (index(u, "SERVICE_NAME=" N[k] ")")) {
        if (d && d < D) cb[N[k]]++; else ca[N[k]]++
        if (d && d >= ld[N[k]]) { ld[N[k]] = d; last[N[k]] = stamp }
        src = u; if (match(src, /\(ADDRESS=\(PROTOCOL=TCPS?\)\(HOST=[^)]*\)/)) { src = substr(src, RSTART, RLENGTH); sub(/.*HOST=/, "", src); sub(/\)$/, "", src); if (!seen[N[k]"|"src]++) ns[N[k]]++ }
      } }
    END { printf "LOG|%d|%d|%d|%d|%d|%s|%s|%s|%d\n", lo, hi, T, hb+0, ha+0, hl, los, his, D
          for (k = 1; k <= n; k++) printf "SVC|%s|%d|%d|%d|%s|%d\n", N[k], cb[N[k]]+0, ca[N[k]]+0, ns[N[k]]+0, last[N[k]], ld[N[k]]+0 }' > "$WORK/logscan"
fi
LOG_OK=0; [ -s "$WORK/logscan" ] && LOG_OK=1
[ -s "$WORK/logfail" ] && LOG_OK=2   # a log read failed or ran past 120 s: the counts are incomplete
read_log() { awk -F'|' '$1=="LOG" {print $'"$1"'}' "$WORK/logscan"; }
LOG_LO=$(read_log 2); LOG_HI=$(read_log 3); LOG_T=$(read_log 4); HAND_B=$(read_log 5); HAND_A=$(read_log 6); HAND_L=$(read_log 7)
LOG_LOS=$(read_log 8); LOG_HIS=$(read_log 9); DISC_DN=$(read_log 10)

# ---------------- no Oracle ----------------
if [ ! -s "$WORK/inst" ]; then
  if [ "$MODE" = detail ]; then out '-' '-' '-' '-' '-' '-' '-' '-' '-' '-' '-' "$REV"
  else out '-' '-' '-' '-' '-' '-' '-' '-' '-' 'NoOracle' 'NO-ORACLE' '-' '-' '' "$REV" '-'; fi
  exit 0
fi

# ---------------- per instance ----------------
: > "$WORK/vcache"
while IFS='|' read -r sid oh running owner notes; do
  bin="$oh/bin"; contained=n; case "$notes" in *containerised*) contained=y ;; esac

  # version (cached per home), never as root
  ver=$(awk -F'|' -v h="$oh" '$1==h {print $2; exit}' "$WORK/vcache")
  if [ -z "$ver" ] && [ "$contained" = n ] && [ -d "$oh" ]; then
    u=$owner      # the pmon process's user (running) or the owner of bin/oracle (not running)
    why=''
    if [ -x "$bin/oraversion" ]; then
      sv=$(run_as "$u" "$oh" "$bin/oraversion" -compositeVersion)
      case "$sv" in REFUSED:*) why=${sv#REFUSED:} ;; esac
      ver=$(printf '%s\n' "$sv" | grep -E '^[0-9]+(\.[0-9]+)+$' | head -1)
    fi
    if [ -z "$ver" ] && [ -x "$bin/sqlplus" ]; then
      sv=$(run_as "$u" "$oh" "$bin/sqlplus" -V)
      case "$sv" in REFUSED:*) why=${sv#REFUSED:} ;; esac
      ver=$(printf '%s\n' "$sv" | sed -n 's/^Version \([0-9][0-9.]*\).*/\1/p' | head -1)          # 18c+: full RU
      [ -z "$ver" ] && { ver=$(printf '%s\n' "$sv" | sed -n 's/.*Release \([0-9][0-9.]*\).*/\1/p' | head -1); [ -n "$ver" ] && notes="$notes base-release-only;"; }
    fi
    [ -z "$ver" ] && [ -n "$why" ] && notes="$notes not-run($why);"
    [ -n "$ver" ] && echo "$oh|$ver" >> "$WORK/vcache"
  fi
  [ -z "$ver" ] && ver=unknown

  # patch status
  maj=$(echo "$ver" | cut -d. -f1); mn=$(echo "$ver" | cut -d. -f2); pt=$(echo "$ver" | cut -d. -f3)
  isnum() { case "$1" in ''|*[!0-9]*) return 1 ;; *) return 0 ;; esac; }
  isnum "$mn" || mn=0; isnum "$pt" || pt=0
  case "$maj" in
    19) if [ "$mn" -lt 3 ]; then ps_=UNKNOWN; elif [ "$mn" -ge 33 ]; then ps_='patched(version)'; else ps_=UNPATCHED; fi ;;
    21) ps_=CHECK-CSPU ;;
    23) if [ "$mn" -gt 26 ] || { [ "$mn" -eq 26 ] && [ "$pt" -ge 4 ]; }; then ps_='patched(version)'; else ps_=UNPATCHED; fi ;;
    9|10|11|12|18) ps_=NO-FIX ;;
    *) ps_=UNKNOWN ;;
  esac
  trusted=n
  for tf in $TRUST_FROM; do
    printf '%s %s\n' "$ver" "$tf" | awk '{ n = split($1, a, "."); m = split($2, b, "."); if (a[1] != b[1]) exit 1
      for (i = 2; i <= m; i++) { x = (i <= n ? a[i] + 0 : 0); if (x > b[i] + 0) exit 0; if (x < b[i] + 0) exit 1 }; exit 0 }' &&
      { trusted=y; ps_='patched(version)'; break; }
  done
  fixed=''
  for fp in $FIX_PATCHES; do [ -d "$oh/inventory/oneoffs/$fp" ] && { fixed="patch $fp"; break; }; done
  if [ -z "$fixed" ] && [ -n "$FIX_BUGS" ] && [ -d "$oh/inventory/oneoffs" ]; then
    for fb in $FIX_BUGS; do grep -l "bug number=\"$fb\"" "$oh"/inventory/oneoffs/*/etc/config/inventory.xml >/dev/null 2>&1 && { fixed="bug $fb"; break; }; done
  fi
  if [ -n "$fixed" ]; then ps_="patched($fixed)"
  elif [ "$ps_" = 'patched(version)' ] && [ "$REQUIRE_PATCH_EVIDENCE" = 1 ] && [ "$trusted" = n ]; then ps_='UNCONFIRMED(version-only)'; fi

  # DISPATCHERS from the spfile/pfile: <SID>.dispatchers wins over *.dispatchers or a plain dispatchers (pfile);
  # spaces round '=' and any case are allowed; max_dispatchers and commented lines are ignored; '' means none
  dbs="$oh/dbs"
  if [ -x "$bin/orabasehome" ] && [ "$contained" = n ]; then
    obh=$(run_as "$owner" "$oh" "$bin/orabasehome" | head -1)
    case "$obh" in /*) [ "$obh" != "$oh" ] && dbs="$obh/dbs $oh/dbs" ;; esac
  fi
  disp=unknown; dbn=''; dun=''; lac=''; pread=n
  for dd in $dbs; do
    for f in "$dd/spfile$sid.ora" "$dd/init$sid.ora"; do
      [ -r "$f" ] || continue
      # the spfile is binary: split it into printable runs first; read DISPATCHERS, and for Data Guard pairing
      # DB_NAME, DB_UNIQUE_NAME and LOG_ARCHIVE_CONFIG (<SID>.x wins over *.x or a plain x)
      r=$(tr -c '[:print:]' '\n' < "$f" 2>/dev/null | awk -v s="$sid" '
            BEGIN { np = split("dispatchers db_name db_unique_name log_archive_config", P, " ") }
            { l = tolower($0); if (l ~ /^[ \t]*#/) next
              for (j = 1; j <= np; j++) {
                if (!match(l, "(^|[^a-z0-9_$#])(([a-z0-9_$#]+|\\*)\\.)?" P[j] "[ \t]*=")) continue
                k = substr(l, RSTART, RLENGTH); sub(P[j] "[ \t]*=$", "", k); sub(/\.$/, "", k); sub(/^[^a-z0-9_$#*]/, "", k)
                v = substr($0, RSTART + RLENGTH); gsub(/^[ \t]+|[ \t]+$/, "", v)
                if (k == tolower(s)) { M[j] = (MF[j]++ ? M[j] " " : "") v } else if (k == "" || k == "*") { S[j] = (SF[j]++ ? S[j] " " : "") v } } }
            END { for (j = 1; j <= np; j++) { if (MF[j]) print P[j] "|V|" M[j]; else if (SF[j]) print P[j] "|V|" S[j]; else print P[j] "|N|" } }')
      pv() { printf '%s\n' "$r" | sed -n "s/^$1|V|//p"; }
      if printf '%s\n' "$r" | grep -q '^dispatchers|V|'; then
        disp=$(pv dispatchers); [ -z "$(printf '%s' "$disp" | tr -d "'\" \t")" ] && disp=none
      elif grep -a -i 'spfile *=' "$f" >/dev/null 2>&1; then disp='spfile-elsewhere(ASM?)'; continue
      else disp=none; fi
      dbn=$(pv db_name); dun=$(pv db_unique_name); lac=$(pv log_archive_config); pread=y
      break 2
    done
  done

  # Data Guard group: <DB_NAME>[<db_unique_names in DG_CONFIG, sorted>]/<this database's db_unique_name>
  dg='-'
  if [ "$pread" = n ]; then dg='?'
  else
    dgn=$(printf '%s' "$lac" | tr '[:upper:]' '[:lower:]' | sed -n 's/.*dg_config *= *(\([^)]*\)).*/\1/p' | tr ',' '\n' | tr -d " '\"\t" | grep -v '^$' | sort -u | tr '\n' ',' | sed 's/,$//')
    case "$dgn" in *,*)
      dbu=$(printf '%s' "$dbn" | tr -d " '\"\t" | tr '[:lower:]' '[:upper:]')
      self=$(printf '%s' "$dun" | tr -d " '\"\t" | tr '[:upper:]' '[:lower:]'); [ -n "$self" ] || self=$(printf '%s' "$dbu" | tr '[:upper:]' '[:lower:]')
      dg="${dbu}[$dgn]/$self" ;;
    esac
  fi

  # XDB path
  xdb=$(awk -F'|' -v s="$sid" 'toupper($1)==toupper(s) {print $2}' "$WORK/svc" | sort -u | tr '\n' ' ' | sed 's/ *$//')
  inlsn=n; awk -v s="$sid" 'toupper($0)==toupper(s) {f=1} END {exit !f}' "$WORK/seen" && inlsn=y
  dsv=$(awk -F'|' -v s="$sid" 'toupper($1)==toupper(s) {print $2}' "$WORK/dsvc" | sort -u | tr '\n' ' ' | sed 's/ *$//')
  [ -n "$dsv" ] && notes="$notes dispatcher-on:$dsv;"
  dxdb=n; case "$(echo "$disp" | tr '[:lower:]' '[:upper:]')" in *XDB*) dxdb=y ;; esac
  if [ "$contained" = y ]; then path=unknown
  elif [ -n "$xdb" ]; then path=open
    [ "$disp" = none ] && notes="$notes spfile-fixed-restart-pending;"
  elif [ "$running" = Y ] && [ "$inlsn" = y ] && [ "$LSN_BAD" = 0 ]; then path=closed; xdb=none
    [ "$dxdb" = y ] && notes="$notes reverts-on-restart;"
    case "$disp|$ps_" in *'|patched'*) ;; 'spfile-elsewhere(ASM?)|'*|'unknown|'*) notes="$notes spfile-not-checked;" ;; esac
  else
    if [ "$dxdb" = y ]; then xdb='configured(not-confirmed)'; path=open
    elif [ "$disp" = none ]; then xdb='not-configured'; path=closed
    else xdb=unknown; path=unknown; fi
    [ "$running" = N ] && notes="$notes instance-down;"
    [ "$LSN_BAD" = 1 ] && notes="$notes lsnrctl-unreadable($LSN_WHY);"
    [ "$running" = Y ] && [ "$inlsn" = n ] && [ "$LSN_TRIED" = 1 ] && notes="$notes not-in-listener;"
  fi
  # a running instance that is in neither oratab nor any listener (all readable, or none running): could be a
  # stray process dressed up as pmon, so it isn't counted as PATCHED or MITIGATED
  unreg=n
  if [ "$running" = Y ] && [ "$contained" = n ] && [ "$inlsn" = n ] && [ "$LSN_BAD" = 0 ] &&
     ! awk -F'|' -v s="$sid" '$1==s {f=1} END {exit !f}' "$WORK/oratab"; then unreg=y; notes="$notes unregistered;"; fi
  # an XDB HTTP/FTP endpoint on the host leads to the same protocol server: no unpatched instance is "closed"
  if [ "$path" = closed ] && { [ "$HTTP_PORTS" != none ] || [ -n "$FTP_PORTS" ]; }; then path=open-http; fi

  case "$ps_" in
    patched*) verdict=patched ;;
    UNPATCHED|NO-FIX|CHECK-CSPU|UNCONFIRMED*)
      case "$ps_" in UNPATCHED) e=EXPOSED ;; NO-FIX) e=EXPOSED-NO-FIX ;; CHECK-CSPU) e='EXPOSED?-CHECK-CSPU' ;; *) e='EXPOSED?-UNCONFIRMED' ;; esac
      case "$path" in
        open) verdict=$e ;;
        open-http) verdict="$e(http-port)" ;;
        closed) verdict="XDB-path-closed($ps_)" ;;
        *) verdict="REVIEW($ps_; XDB path unknown)" ;;
      esac ;;
    *) verdict='REVIEW(version unknown)' ;;
  esac
  [ "$contained" = y ] && verdict='REVIEW(containerised)'
  [ "$HTTP_PORTS" != none ] && [ "$verdict" != patched ] && notes="$notes xdb-http-port-open;"
  [ -n "$FTP_PORTS" ] && [ "$verdict" != patched ] && notes="$notes xdb-ftp-port-open($FTP_PORTS);"
  [ -n "$fixed" ] && notes="$notes fix-$(echo "$fixed" | tr ' ' '-');"

  # XDB use, from the listener log
  cb=0; ca=0; ns=0; xl=''; xld=0
  names=$xdb
  [ "$dxdb" = y ] && case "$xdb" in *XDB*|*xdb*) ;; *) names=$(printf '%s' "$disp" | sed -n 's/.*[Ss][Ee][Rr][Vv][Ii][Cc][Ee]=\([^)]*\).*/\1/p') ;; esac
  for sv in $names; do
    case "$(echo "$sv" | tr '[:lower:]' '[:upper:]')" in *XDB*) ;; *) continue ;; esac
    full=$(echo "$sv" | tr '[:lower:]' '[:upper:]'); short=${full%%.*}
    for nm in $full $short; do
      r=$(awk -F'|' -v n="$nm" '$1=="SVC" && $2==n' "$WORK/logscan")
      [ -z "$r" ] && continue
      cb=$((cb + $(echo "$r" | cut -d'|' -f3))); ca=$((ca + $(echo "$r" | cut -d'|' -f4))); ns=$((ns + $(echo "$r" | cut -d'|' -f5)))
      l=$(echo "$r" | cut -d'|' -f6); ld=$(echo "$r" | cut -d'|' -f7)
      [ -n "$l" ] && [ "$ld" -ge "$xld" ] && { xl=$l; xld=$ld; }
      [ "$full" = "$short" ] && break
    done
  done
  if [ "$LOG_OK" = 0 ]; then use='UNKNOWN(log-unreadable)'
  elif [ "$LOG_OK" = 2 ]; then use='UNKNOWN(log-read-incomplete)'
  elif [ "${LOG_HI:-0}" -eq 0 ] || [ $((LOG_T - LOG_HI)) -gt "$STALE_DAYS" ]; then use='UNKNOWN(log-stale)'
  elif [ "$cb" -gt 0 ] || [ "${HAND_B:-0}" -gt 0 ]; then use='IN-USE'
  elif [ "$ca" -gt 0 ] || [ "${HAND_A:-0}" -gt 0 ]; then
    # "new" only if the log reaches far enough back before the disclosure to have shown earlier use
    if [ $((DISC_DN - LOG_LO)) -ge "$MIN_WINDOW_DAYS" ]; then use='NEW-SINCE-DISCLOSURE'; else use='IN-USE(history-unknown)'; fi
  elif [ $((LOG_HI - LOG_LO)) -lt "$MIN_WINDOW_DAYS" ]; then use='NO-USE-SHORT-LOG'
  elif [ "$HTTP_PORTS" != none ]; then use='PORT-SET-NO-RECENT-USE'
  else use='DEFAULT-ONLY'; fi
  case "$use" in NO-USE-SHORT-LOG|'IN-USE(history-unknown)') [ "$CAPPED" = 1 ] && notes="$notes log-capped;" ;; esac

  case "$verdict" in
    patched) case "$notes" in *binary-replaced*) state=PATCHED-RESTART-PENDING; action=RESTART ;; *) state=PATCHED; action='-' ;; esac ;;
    XDB-path-closed*) case "$notes" in *reverts-on-restart*) state=MITIGATED-UNTIL-RESTART; action=FIX-SPFILE ;; *) state=MITIGATED; action=PATCH ;; esac ;;
    EXPOSED*) state=EXPOSED
      case "$use" in
        DEFAULT-ONLY) action=BLOCK-NOW ;;
        NO-USE-SHORT-LOG|PORT-SET-NO-RECENT-USE|'IN-USE(history-unknown)') action=CONFIRM-OWNER ;;
        IN-USE) action=COORDINATE ;;
        NEW-SINCE-DISCLOSURE) action=INVESTIGATE ;;
        *) action=REVIEW ;;
      esac ;;
    *) state=REVIEW; action=REVIEW ;;
  esac
  [ "$unreg" = y ] && { state=REVIEW; action=REVIEW; }
  # a Data Guard member's own log says nothing about the other members: don't advise blocking on it alone
  # a standby applying redo (its MRP0 process runs) is in Data Guard even when its spfile can't be read (in ASM)
  if [ "$running" = Y ] && awk -v s="$sid" '$2 == "ora_mrp0_" s || $2 == "db_mrp0_" s {f = 1} END {exit !f}' "$WORK/ps"; then
    notes="$notes redo-apply-running;"
    case "$dg" in -|'?') [ "$action" = BLOCK-NOW ] && { action=CONFIRM-OWNER; notes="$notes dataguard-check-group;"; } ;; esac
  fi
  case "$dg" in -|'?') ;; *) [ "$action" = BLOCK-NOW ] && { action=CONFIRM-OWNER; notes="$notes dataguard-check-group;"; } ;; esac

  if [ "$MODE" = detail ]; then
    out "$sid" "$xdb" "$cb" "$ca" "$ns" "$xl" "${HAND_B:-0}" "${HAND_A:-0}" "$HAND_L" "$LOG_LOS" "$LOG_HIS" "$REV"
  else
    out "$oh" "$sid" "$running" "$ver" "$ps_" "${xdb:-none}" "$disp" "$HTTP_PORTS" "$EPS" "$verdict" "$state" "$use" "$action" "$notes" "$REV" "$dg"
  fi
done < "$WORK/inst"
exit 0
