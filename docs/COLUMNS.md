# Column reference

The scripts have two modes, set by `MODE` near the top of each script. Make two Tanium sensors from them:

- **Summary sensor** (`MODE='summary'`, the default): 15 columns, one row per database instance. Every value stays the same between runs unless something changed on the server, so rows aggregate across the fleet, and rerunning the question shows only real changes. Use this one to track remediation.
- **Detail sensor** (`MODE='detail'`): 12 columns of counts and times from the listener log. These change on every run, so use this sensor to look into a server, not to track the fleet.

Both are `|` delimited. Tanium adds the computer name, so neither has a host column. A server with no Oracle database returns one row with `NoOracle` in `Verdict` and `NO-ORACLE` in `State`.

## Summary columns

| # | Column | Meaning | Values / how to read |
|---|---|---|---|
| 1 | `OracleHome` | Oracle home the instance runs from. | Unix: from the running `pmon` process (`/proc/<pid>/exe`), or `/etc/oratab` for stopped instances. Windows: from the `OracleService<SID>` service. `?` = not found. |
| 2 | `SID` | Instance name. | `ora_pmon_<SID>` (up to 21c) and `db_pmon_<SID>` (23ai) are both found. ASM and other `+`/`-` instances are skipped. Stale oratab entries (no `bin/oracle` in the home) are left out. |
| 3 | `Running` | Instance running now. | `Y` / `N` |
| 4 | `Version` | Full version including the Release Update. | `oraversion -compositeVersion` (18c and later), else the `Version` line of `sqlplus -V`, else its `Release` line (11g/12c: base release only, note `base-release-only`). `unknown` if nothing could be run. |
| 5 | `PatchStatus` | Fixed for CVE-2026-127507? | See below. |
| 6 | `XDBService` | The listener's XDB service for this instance. | e.g. `ORCLXDB` or `ORCLXDB.example.com` = registered (path open); `none` = the listener carries none; `configured(not-confirmed)` = the listener couldn't be used, but `DISPATCHERS` names an XDB service; `not-configured`; `unknown`. |
| 7 | `Dispatchers` | `DISPATCHERS` from the instance's spfile or pfile. | `<SID>.dispatchers` wins over `*.dispatchers`. e.g. `'(PROTOCOL=TCP) (SERVICE=ORCLXDB)'`; `none`; `spfile-elsewhere(ASM?)`; `unknown`. |
| 8 | `XDBHttpPorts` | Listener endpoints with an HTTP presentation (XDB HTTP/HTTPS, often EM Express on 5500). | Port numbers or `none`. Repeats on every row of a server. |
| 9 | `ListenerEndpoints` | TCP endpoints the listeners accept connections on. | `host:port` list; `no-listener-running`; `unknown`. Use it to judge who can reach the listener. |
| 10 | `Verdict` | Exposure to CVE-2026-127507. | See below. |
| 11 | `State` | Where the instance stands, for tracking. | `PATCHED`, `MITIGATED`, `MITIGATED-UNTIL-RESTART`, `EXPOSED`, `REVIEW`, `NO-ORACLE`. Group a scheduled question by this column to watch the estate move. |
| 12 | `XDBUse` | Whether anything has used XDB, from the listener log. | See below. |
| 13 | `Action` | Suggested next step. | See below. |
| 14 | `Notes` | Anything that qualifies the row. | See below. |
| 15 | `Rev` | Logic revision of the script, e.g. `o24-3`. | When a row changes, this tells you whether the server changed or the script did. |

### PatchStatus

| Value | Meaning |
|---|---|
| `patched(version)` | 19.33 or later, or 23.26.4 or later. See the caution below. |
| `patched(patch N)` / `patched(bug N)` | A patch listed in `FIX_PATCHES` is installed (`$ORACLE_HOME/inventory/oneoffs/N`), or a bug listed in `FIX_BUGS` appears in an installed patch's `inventory.xml`. Works for any release. |
| `UNCONFIRMED(version-only)` | The version is at or above the threshold, but `REQUIRE_PATCH_EVIDENCE=1` and no listed patch or bug was found. |
| `UNPATCHED` | 19.3–19.32, 23.4–23.26.3. |
| `CHECK-CSPU` | 21c: fixed only by the December 2026 CSPU, which the version doesn't show. Add the CSPU's patch or bug number to `FIX_PATCHES` / `FIX_BUGS`. |
| `NO-FIX` | 9i, 10g, 11g, 12c, 18c: out of support, no fix. |
| `UNKNOWN` | Version not found, or an unrecognised release. |

**Caution on `patched(version)`.** Public reporting says "19.33 or later" and "23.26.4 or later", but 19.33 was the October 2026 Release Update, and Oracle's December material may show the fix as a patch applied on top of it. Until that's confirmed from Oracle's own advisory (MOS CPU465), treat `patched(version)` as provisional. If Oracle's document lists a patch or bug number, put it in `FIX_PATCHES` or `FIX_BUGS` and set `REQUIRE_PATCH_EVIDENCE=1`: version-only rows then turn into `UNCONFIRMED(version-only)` and `EXPOSED?-UNCONFIRMED`.

### Verdict

| Verdict | Meaning |
|---|---|
| `EXPOSED` | Unpatched, and the XDB service is registered (or configured, if the listener couldn't be used). |
| `EXPOSED-NO-FIX` | As above on a release with no fix. |
| `EXPOSED?-CHECK-CSPU` | 21c with the path open: exposed unless the CSPU is installed. |
| `EXPOSED?-UNCONFIRMED` | Version looks fixed, but `REQUIRE_PATCH_EVIDENCE=1` and no fix patch was found. |
| `...(http-port)` suffix | No XDB service for this instance, but the server has an XDB HTTP or FTP endpoint, which leads to the same protocol server. Treated as exposed. |
| `XDB-path-closed(<PatchStatus>)` | The instance is running and registered with every listener the script could read, and none carries an XDB service for it; no XDB HTTP/FTP endpoint on the server. Still patch: the block isn't proven to cover every route. |
| `patched` | Fixed. |
| `REVIEW(...)` | Couldn't tell: `version unknown`, `XDB path unknown`, or `containerised` (the instance runs in a container the script can't see into). |
| `NoOracle` | No Oracle database on the server. |

A registered XDB service doesn't prove an attacker can reach it. Read `Verdict` together with `ListenerEndpoints` and your firewall rules.

### XDBUse and Action

The scripts read the last 50 MB of each listener's log (`lsnrctl status` gives its location; the text log under `trace/` is preferred, and `alert/log.xml` is read if that is all there is). They count connections to the instance's XDB service, matching both `<DBNAME>XDB` and the domain form `<DBNAME>XDB.<db_domain>`, and HTTP handoffs (`handoff * http`), split into before and after the disclosure date (15 December 2026). Both log timestamp formats are understood (`16-DEC-2026 07:00:00` and `2026-12-16T07:00:00`).

| XDBUse | What the log shows | Action when `State` is `EXPOSED` |
|---|---|---|
| `DEFAULT-ONLY` | No XDB port set, no XDB use, and the log covers 30 days or more. The default DBCA registration, unused. | `BLOCK-NOW`: remove the XDB dispatcher entry ([how-to](BLOCKING-XDB-HTTP.md)). |
| `NO-USE-SHORT-LOG` | Nothing logged, but the log covers less than 30 days, so a monthly job could be missed. | `CONFIRM-OWNER`, then block. |
| `PORT-SET-NO-RECENT-USE` | An XDB HTTP/HTTPS port is set, but nothing logged using it. | `CONFIRM-OWNER`, then block. |
| `IN-USE` | XDB connections or HTTP handoffs from before the disclosure: real use. | `COORDINATE`: restrict the listener and patch; don't just remove the service. |
| `NEW-SINCE-DISCLOSURE` | XDB connections or handoffs, but only since the disclosure. | `INVESTIGATE`: could be scanning or an attack. The detail sensor gives counts, sources and times. |
| `UNKNOWN(log-unreadable)` | No listener log found or readable. | `REVIEW`. |
| `UNKNOWN(log-stale)` | The newest log entry is more than 2 days old: the log isn't being written (logging off, or rotated elsewhere). | `REVIEW`. |

Other actions: `-` (patched), `PATCH` (`MITIGATED`: path closed but unpatched), `FIX-SPFILE` (`MITIGATED-UNTIL-RESTART`: the XDB entry was removed from memory but is still in the spfile, so the next restart reopens the path), `REVIEW` (anything unclear). `XDBUse` is shown on every row, so you can see a patched database's history too.

Host-level HTTP handoffs can't be tied to one instance, so they count towards every instance on the server.

### Notes

| Note | Meaning |
|---|---|
| `oratab-differs` | The running instance's home isn't the one in oratab (Unix). The row uses the running home. |
| `home-from-oratab` | The process's home couldn't be read, so oratab was used (Unix, mainly AIX/Solaris). |
| `containerised` | The instance runs in another mount namespace (a container); see `REVIEW(containerised)`. |
| `base-release-only` | Version from `sqlplus -V`'s `Release` line (11g/12c), without the patch level. |
| `not-run(<reason>)` | An Oracle program was not run, for safety: `owned-by-root`, `owner-mismatch:<name>`, `writable:<name>` (anyone, or on Windows Everyone/Users/Authenticated Users, can write it), `missing:<name>`, `not-owner`. |
| `dispatcher-on:<service>` | A non-XDB service has a dispatcher (shared server). Keep that entry when removing the XDB one. |
| `spfile-fixed-restart-pending` | The listener still has the XDB service, but the spfile no longer does: it closes at the next restart. |
| `reverts-on-restart` | The listener has no XDB service, but the spfile still has the entry. |
| `instance-down`, `lsnrctl-unreadable`, `not-in-listener` | Why the row fell back to the spfile. `lsnrctl-unreadable` means at least one running listener couldn't be checked, so no instance is called closed on the strength of the others. |
| `xdb-http-port-open`, `xdb-ftp-port-open(<ports>)` | The server has an XDB HTTP or FTP endpoint. |
| `fix-patch-N`, `fix-bug-N` | Which `FIX_PATCHES` / `FIX_BUGS` entry matched. |

## Detail columns

| # | Column | Meaning |
|---|---|---|
| 1 | `SID` | Instance. |
| 2 | `XDBServices` | As `XDBService` in the summary. |
| 3 | `ConnectsBeforeDisclosure` | Connections to the instance's XDB service before 15 December 2026, in the log window. |
| 4 | `ConnectsSince` | The same, on or after 15 December 2026 (lines without a timestamp count here). |
| 5 | `DistinctSources` | Distinct client addresses among those connections. |
| 6 | `LastConnect` | Timestamp of the latest one. |
| 7–9 | `HostHttpHandoffsBefore`, `HostHttpHandoffsSince`, `LastHandoff` | HTTP handoffs on the server, before and since. |
| 10–11 | `LogOldest`, `LogNewest` | The window the log covers. |
| 12 | `Rev` | As in the summary. |

## Settings

At the top of each script (same names, PowerShell spelling in the Windows script):

| Setting | Default | Use |
|---|---|---|
| `MODE` | `summary` | `detail` for the second sensor. |
| `FIX_PATCHES` | empty | Patch numbers that fix the CVE without changing the version. |
| `FIX_BUGS` | empty | Bug numbers that fix it; matched in any installed patch, so composite and superseding patches count. |
| `REQUIRE_PATCH_EVIDENCE` | `0` | `1` = a version at or above the threshold isn't enough on its own. |
| `DISCLOSURE` | `2026-12-15` | Splits log activity into before and since. |
| `LOG_MAX_BYTES` | 50 MB | How much of each log to read, from the end. |
| `STALE_DAYS` | `2` | Newest entry older than this = `UNKNOWN(log-stale)`. |
| `MIN_WINDOW_DAYS` | `30` | A log covering less than this gives `NO-USE-SHORT-LOG`. |

Changing a setting doesn't change `Rev`; if you change one mid-campaign, note the date.
