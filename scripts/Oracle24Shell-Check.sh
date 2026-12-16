#!/bin/sh
# Oracle24Shell (CVE-2026-127507) exposure check for Linux/Unix database servers  (READ-ONLY)
# Tanium sensor (Unix script). No database login is used; runs as root.
#
# Output: one '|' delimited row per database instance (or one NoOracle row), 14 columns:
#   Host|OracleHome|SID|Running|Version|PatchStatus|XDBService|Dispatchers|XDBHttpPorts|ListenerEndpoints|
#   Verdict|XDBUse|Action|Notes
#
# How it decides:
#   Version     $ORACLE_HOME/bin/oraversion -compositeVersion (18c+), else 'sqlplus -V' (base release only)
#   PatchStatus 19c >= 19.33 and 23ai/26ai >= 23.26.4 = patched; 19.3-19.32 and 23.4-23.26.3 = UNPATCHED;
#               21c = CHECK-CSPU (fixed by the December 2026 CSPU, MOS CPU465, which the version can't show);
#               11g / 12c / 18c = NO-FIX (out of support; the flaw dates from 2002, so assume vulnerable)
#               Any release counts as patched when a patch number listed in FIX_PATCHES (below) is applied.
#               11g / 12c have no oraversion, so 'sqlplus -V' gives the base release; that's enough to say NO-FIX.
#   XDBService  the listener's '<DBNAME>XDB' service for this instance (lsnrctl services, run as the listener owner);
#               if lsnrctl can't be read, the DISPATCHERS setting in the instance's spfile/pfile is used instead
#   Verdict     EXPOSED / EXPOSED-NO-FIX / EXPOSED?-CHECK-CSPU   unpatched and the XDB path is open
#               XDB-path-closed(...)                              unpatched, but no XDB service: still patch
#               REVIEW(...)                                       could not tell; patched; NoOracle
#   XDBUse      whether anything has used XDB lately, from the listener log (last 50 MB of each listener's log):
#                 IN-USE(...)                connections to this instance's XDB service, or HTTP handoffs on the host
#                 PORT-SET-NO-RECENT-USE(..) an XDB HTTP/HTTPS port is set (often EM Express) but no use is logged
#                 DEFAULT-ONLY               no XDB ports and no XDB use logged: the default registration, unused
#                 UNKNOWN(...)               log not found or unreadable
#               Absence covers only the log's window (monthly jobs can be missed). An attack attempt also logs as use,
#               so XDB connections on a server that shouldn't have any are worth a look.
#   Action      BLOCK-NOW (unpatched, path open, nothing seen using it: remove the XDB dispatcher entry)
#               CONFIRM-OWNER (a port is set but no use seen) / COORDINATE (in use: restrict the listener and patch;
#               don't just remove it) / PATCH (path closed, still unpatched) / - (patched)
#   A registered service doesn't prove an attacker can reach the listener: check ListenerEndpoints and firewalls.
#
# Changes nothing. Thresholds come from public reporting of Oracle's December 2026 CSPU (15 Dec 2026);
# verify against Oracle's advisory. Tested on Linux; AIX/Solaris are best effort (no /proc environ, no 'su -s').

PATH=/usr/bin:/bin:/usr/sbin:/sbin:$PATH
export PATH

# Patch numbers that fix CVE-2026-127507 without changing the version number: the 21c CSPU, or a fix Oracle
# supplies for 11g / 12c / 18c under extended or market-driven support. Space-separated, from Oracle's advisory
# or your support contract, e.g. FIX_PATCHES="12345678 23456789". A home counts as patched when
# $ORACLE_HOME/inventory/oneoffs/<number> exists (where OPatch records each applied patch).
FIX_PATCHES="${O24_FIX_PATCHES:-}"
HOST=$(hostname 2>/dev/null | cut -d. -f1)
ME=$(id -u 2>/dev/null)

clean() { printf '%s' "$1" | tr -d '|\r' | tr '\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//'; }
row() { printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$HOST" "$(clean "$1")" "$(clean "$2")" "$3" "$(clean "$4")" "$5" \
        "$(clean "$6")" "$(clean "$7")" "$(clean "$8")" "$(clean "$9")" "$(clean "${10}")" "$(clean "${11}")" \
        "$(clean "${12}")" "$(clean "${13}")"; }

# run a command with a time limit when 'timeout' exists
tl() { if command -v timeout >/dev/null 2>&1; then timeout 30 "$@"; else "$@"; fi; }

# run as a given user (root only); otherwise as ourselves
as_user() {
  u=$1; shift
  if [ "$ME" = "0" ] && [ -n "$u" ] && [ "$u" != "root" ] && [ -z "$O24_TEST_NOSU" ]; then
    tl su -s /bin/sh "$u" -c "$*" 2>/dev/null
  else
    tl sh -c "$*" 2>/dev/null
  fi
}

ps_list() { if [ -n "$O24_TEST_PS" ]; then cat "$O24_TEST_PS"; else ps -eo pid,user,args 2>/dev/null; fi; }

# value of NAME in a process's environment (Linux /proc only)
proc_env() { [ -r "/proc/$1/environ" ] && tr '\0' '\n' < "/proc/$1/environ" 2>/dev/null | sed -n "s/^$2=//p" | head -1; }

WORK=$(mktemp -d 2>/dev/null || echo "/tmp/o24chk.$$")
mkdir -p "$WORK" 2>/dev/null
trap 'rm -rf "$WORK"' EXIT INT TERM
PS_OUT="$WORK/ps"; ps_list > "$PS_OUT"

# ---------- instances: oratab + running pmon processes ----------
: > "$WORK/inst"            # SID:HOME
for t in ${O24_TEST_ORATAB:-/etc/oratab /var/opt/oracle/oratab}; do
  [ -r "$t" ] || continue
  grep -v '^[[:space:]]*#' "$t" | awk -F: 'NF>=2 && $1!="" && $1!="*" && $1 !~ /^[+-]/ {print $1":"$2}' >> "$WORK/inst"
done
# running instances (ora_pmon_SID); home from the process environment when oratab lacks it
awk '$3 ~ /^ora_pmon_/ {sub(/^ora_pmon_/, "", $3); print $1":"$2":"$3}' "$PS_OUT" | while IFS=: read pid user sid; do
  case "$sid" in +*|-*) continue ;; esac
  if ! grep -q "^$sid:" "$WORK/inst"; then
    h=$(proc_env "$pid" ORACLE_HOME); echo "$sid:${h:-?}" >> "$WORK/inst"
  fi
done
sort -u "$WORK/inst" -o "$WORK/inst"

if [ ! -s "$WORK/inst" ]; then
  row '-' '-' '-' '-' '-' '-' '-' '-' '-' 'NoOracle' '-' '-' ''
  exit 0
fi

# ---------- listeners: running tnslsnr processes ----------
: > "$WORK/svc"; : > "$WORK/eps"; : > "$WORK/xdbcnt"; : > "$WORK/hand"; LSN_OK=0; LSN_TRIED=0
awk '{ for (i=3;i<=NF;i++) if ($i ~ /tnslsnr$/) { name=$(i+1); if (name=="" || name ~ /^-/) name="LISTENER"; print $1" "$2" "$i" "name; break } }' "$PS_OUT" |
while read pid user bin name; do
  lh=$(dirname "$(dirname "$bin")")
  ta=$(proc_env "$pid" TNS_ADMIN)
  envs="ORACLE_HOME=$lh; LD_LIBRARY_PATH=$lh/lib; LIBPATH=$lh/lib; export ORACLE_HOME LD_LIBRARY_PATH LIBPATH;"
  [ -n "$ta" ] && envs="$envs TNS_ADMIN=$ta; export TNS_ADMIN;"
  echo try >> "$WORK/lsn_tried"
  out=$(as_user "$user" "$envs $lh/bin/lsnrctl services $name")
  if printf '%s' "$out" | grep -q 'Service "'; then
    echo ok >> "$WORK/lsn_ok"
    # Service "ORCLXDB" has 1 instance(s).  /  Instance "ORCL", status READY ...
    printf '%s\n' "$out" | awk '
      /^Service "/ { s=$0; sub(/^Service "/, "", s); sub(/".*/, "", s); next }
      /Instance "/ { i=$0; sub(/.*Instance "/, "", i); sub(/".*/, "", i); if (s ~ /XDB$/) print i":"s }' >> "$WORK/svc"
  fi
  st=$(as_user "$user" "$envs $lh/bin/lsnrctl status $name")
  printf '%s\n' "$st" | grep -i 'Presentation=HTTP' | sed -n 's/.*[Pp][Oo][Rr][Tt]=\([0-9]*\).*/\1/p' >> "$WORK/http"
  printf '%s\n' "$st" | grep -i 'Presentation=FTP' | sed -n 's/.*[Pp][Oo][Rr][Tt]=\([0-9]*\).*/\1/p' >> "$WORK/ftp"
  printf '%s\n' "$st" | grep -i '(PROTOCOL=tcp' | grep -iv 'Presentation=' |
    sed -n 's/.*[Hh][Oo][Ss][Tt]=\([^)]*\)).*[Pp][Oo][Rr][Tt]=\([0-9]*\).*/\1:\2/p' >> "$WORK/eps"
  # listener log: XDB service connections and HTTP handoffs (last 50 MB)
  logf=$(printf '%s\n' "$st" | sed -n 's/^Listener Log File *//p' | head -1 | tr -d '\r')
  case "$logf" in
    */alert/log.xml) t="$(dirname "$(dirname "$logf")")/trace/$(echo "$name" | tr '[:upper:]' '[:lower:]').log"
                     [ -r "$t" ] && logf=$t ;;
  esac
  if [ -n "$logf" ] && [ -r "$logf" ]; then
    echo ok >> "$WORK/log_ok"
    tail -c 52428800 "$logf" > "$WORK/lt" 2>/dev/null
    printf '%s\n' "$out" | sed -n 's/^Service "\(.*XDB\)".*/\1/p' | sort -u | while read svc; do
      n=$(grep -ci "SERVICE_NAME=$svc)" "$WORK/lt")
      last=$(grep -i "SERVICE_NAME=$svc)" "$WORK/lt" | tail -1 | cut -c1-20 | grep '^[0-9]')
      echo "$svc|$n|$last" >> "$WORK/xdbcnt"
    done
    h=$(grep -ci 'handoff \* http' "$WORK/lt")
    hl=$(grep -i 'handoff \* http' "$WORK/lt" | tail -1 | cut -c1-20 | grep '^[0-9]')
    echo "$h|$hl" >> "$WORK/hand"
  fi
done
[ -s "$WORK/lsn_tried" ] && LSN_TRIED=1
[ -s "$WORK/lsn_ok" ] && LSN_OK=1
LOG_OK=0; [ -s "$WORK/log_ok" ] && LOG_OK=1
HAND=$(awk -F'|' '{n+=$1} END {print n+0}' "$WORK/hand")
HAND_LAST=$(awk -F'|' '$2!="" {l=$2} END {print l}' "$WORK/hand")
HTTP_PORTS=$( [ -s "$WORK/http" ] && sort -u "$WORK/http" | tr '\n' ' ' | sed 's/ *$//' )
[ -z "$HTTP_PORTS" ] && HTTP_PORTS=none
FTP_PORTS=$( [ -s "$WORK/ftp" ] && sort -u "$WORK/ftp" | tr '\n' ' ' | sed 's/ *$//' )
EPS=$( [ -s "$WORK/eps" ] && sort -u "$WORK/eps" | tr '\n' ' ' | sed 's/ *$//' )
[ -z "$EPS" ] && EPS=$( [ "$LSN_TRIED" = 1 ] && echo unknown || echo no-listener-running )

# ---------- per instance ----------
while IFS=: read sid oh; do
  notes=''
  running=N; grep -q "ora_pmon_$sid\$" "$PS_OUT" && running=Y
  owner=''; [ -d "$oh" ] && owner=$(ls -ld "$oh/bin/oracle" 2>/dev/null | awk '{print $3}')

  # version
  ver=''
  if [ -x "$oh/bin/oraversion" ]; then
    ver=$(as_user "$owner" "ORACLE_HOME=$oh; LD_LIBRARY_PATH=$oh/lib; LIBPATH=$oh/lib; export ORACLE_HOME LD_LIBRARY_PATH LIBPATH; $oh/bin/oraversion -compositeVersion" | grep -E '^[0-9]+(\.[0-9]+)+' | head -1)
  fi
  if [ -z "$ver" ] && [ -x "$oh/bin/sqlplus" ]; then
    ver=$(as_user "$owner" "ORACLE_HOME=$oh; LD_LIBRARY_PATH=$oh/lib; LIBPATH=$oh/lib; export ORACLE_HOME LD_LIBRARY_PATH LIBPATH; $oh/bin/sqlplus -V" | sed -n 's/.*Release \([0-9][0-9.]*\).*/\1/p' | head -1)
    [ -n "$ver" ] && notes="$notes base-release-only;"
  fi
  [ -z "$ver" ] && ver=unknown

  # patch status
  maj=$(echo "$ver" | cut -d. -f1); mn=$(echo "$ver" | cut -d. -f2); pt=$(echo "$ver" | cut -d. -f3)
  case "$maj" in
    19) if [ "${mn:-0}" -ge 33 ] 2>/dev/null; then ps_='patched'; else ps_='UNPATCHED'; fi ;;
    21) ps_='CHECK-CSPU' ;;
    23) if [ "${mn:-0}" -gt 26 ] 2>/dev/null || { [ "${mn:-0}" -eq 26 ] && [ "${pt:-0}" -ge 4 ]; } 2>/dev/null; then ps_='patched'; else ps_='UNPATCHED'; fi ;;
    9|10|11|12|18) ps_='NO-FIX' ;;
    *) ps_='UNKNOWN' ;;
  esac
  if [ "$maj" = 19 ] && [ "${mn:-0}" -lt 3 ] 2>/dev/null; then ps_='UNKNOWN'; fi
  if [ "$ps_" != patched ]; then
    for fp in $FIX_PATCHES; do
      if [ -d "$oh/inventory/oneoffs/$fp" ]; then ps_='patched'; notes="$notes fix-patch-$fp;"; break; fi
    done
  fi

  # dispatchers from spfile / pfile (text inside the binary spfile)
  disp=unknown
  for f in "$oh/dbs/spfile$sid.ora" "$oh/dbs/init$sid.ora"; do
    [ -r "$f" ] || continue
    if grep -a -i 'spfile *=' "$f" >/dev/null 2>&1 && ! grep -a -i 'dispatchers' "$f" >/dev/null 2>&1; then
      disp='spfile-elsewhere(ASM?)'; continue
    fi
    v=$(grep -a -i 'dispatchers' "$f" 2>/dev/null | sed -n "s/.*[Dd][Ii][Ss][Pp][Aa][Tt][Cc][Hh][Ee][Rr][Ss] *= *//p" | tr -cd '[:print:]' | head -c 200)
    if [ -n "$v" ]; then disp=$v; else disp=none; fi
    break
  done

  # XDB service from the listener, else from DISPATCHERS
  xdb=$(grep -i "^$sid:" "$WORK/svc" | cut -d: -f2 | sort -u | tr '\n' ' ')
  if [ -n "$xdb" ]; then path=open
  elif [ "$LSN_OK" = 1 ] && [ "$running" = Y ]; then xdb=none; path=closed
  else
    case "$disp" in
      *[Xx][Dd][Bb]*) xdb="configured(not-confirmed)"; path=open ;;
      none) xdb="not-configured"; path=closed ;;
      *) xdb=unknown; path=unknown ;;
    esac
    [ "$running" = N ] && notes="$notes instance-down;"
    [ "$LSN_TRIED" = 1 ] && [ "$LSN_OK" = 0 ] && notes="$notes lsnrctl-unreadable;"
  fi

  case "$ps_" in
    patched) verdict=patched ;;
    UNPATCHED|NO-FIX|CHECK-CSPU)
      case "$path" in
        open)   case "$ps_" in UNPATCHED) verdict=EXPOSED ;; NO-FIX) verdict=EXPOSED-NO-FIX ;; *) verdict='EXPOSED?-CHECK-CSPU' ;; esac ;;
        closed) verdict="XDB-path-closed($ps_)" ;;
        *)      verdict="REVIEW($ps_; XDB path unknown)" ;;
      esac ;;
    *) verdict='REVIEW(version unknown)' ;;
  esac
  [ "$HTTP_PORTS" != none ] && [ "$verdict" != patched ] && notes="$notes xdb-http-port-open;"
  [ -n "$FTP_PORTS" ] && [ "$verdict" != patched ] && notes="$notes xdb-ftp-port-open($FTP_PORTS);"

  # is XDB actually used? (listener log)
  svcs=$(echo "$xdb" | tr ' ' '\n' | grep -i 'XDB$')
  [ -z "$svcs" ] && svcs=$(printf '%s' "$disp" | sed -n 's/.*[Ss][Ee][Rr][Vv][Ii][Cc][Ee]=\([A-Za-z0-9_$#.]*\).*/\1/p')
  xc=0; xl=''
  for sv in $svcs; do
    c=$(grep -i "^$sv|" "$WORK/xdbcnt" | awk -F'|' '{n+=$2} END {print n+0}')
    l=$(grep -i "^$sv|" "$WORK/xdbcnt" | awk -F'|' '$3!="" {l=$3} END {print l}')
    xc=$((xc + c)); [ -n "$l" ] && xl=$l
  done
  if [ "$LOG_OK" = 0 ]; then use='UNKNOWN(listener log not readable)'
  elif [ "$xc" -gt 0 ] || [ "${HAND:-0}" -gt 0 ]; then
    use="IN-USE(xdb-connects:$xc${xl:+ last $xl}; host-http-handoffs:$HAND${HAND_LAST:+ last $HAND_LAST})"
  elif [ "$HTTP_PORTS" != none ]; then use="PORT-SET-NO-RECENT-USE($HTTP_PORTS)"
  else use='DEFAULT-ONLY'
  fi

  case "$verdict" in
    patched) action='-' ;;
    XDB-path-closed*) action='PATCH' ;;
    EXPOSED*)
      case "$use" in
        DEFAULT-ONLY*) action='BLOCK-NOW' ;;
        PORT-SET*)     action='CONFIRM-OWNER' ;;
        IN-USE*)       action='COORDINATE' ;;
        *)             action='REVIEW' ;;
      esac ;;
    *) action='REVIEW' ;;
  esac

  row "$oh" "$sid" "$running" "$ver" "$ps_" "${xdb:-none}" "$disp" "$HTTP_PORTS" "$EPS" "$verdict" "$use" "$action" "$notes"
done < "$WORK/inst"
exit 0
