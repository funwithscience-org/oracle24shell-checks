# Column reference

The scripts have two modes, set by `MODE` near the top of each script. Make two Tanium sensors from them:

- **Summary sensor** (`MODE='summary'`, the default): 16 columns, one row per database instance. Every value stays the same between runs unless something changed on the server, so rows aggregate across the fleet, and rerunning the question shows only real changes. Use this one to track remediation.
- **Detail sensor** (`MODE='detail'`): 12 columns of counts and times from the listener log. These change on every run, so use this sensor to look into a server, not to track the fleet.

Both are `|` delimited. Tanium adds the computer name, so neither has a host column. A server with no Oracle database returns one row with `NoOracle` in `Verdict` and `NO-ORACLE` in `State`.

## Summary columns

| # | Column | Meaning | Values / how to read |
|---|---|---|---|
| 1 | `OracleHome` | Oracle home the instance runs from. | Unix: from the running `pmon` process (`/proc/<pid>/exe`, including a binary replaced on disk while running), or `/etc/oratab` for stopped instances. Windows: from the `OracleService<SID>` service. `?` = not found. |
| 2 | `SID` | Instance name. | `ora_pmon_<SID>` (up to 21c) and `db_pmon_<SID>` (23ai) are both found. ASM and other `+`/`-` instances are skipped. Stale oratab entries (no `bin/oracle` in the home) are left out. |
| 3 | `Running` | Instance running now. | `Y` / `N` |
| 4 | `Version` | Full version including the Release Update. | `oraversion -compositeVersion` (18c and later), else the `Version` line of `sqlplus -V`, else its `Release` line (11g/12c: base release only, note `base-release-only`). `unknown` if nothing could be run. |
| 5 | `PatchStatus` | Fixed for CVE-2026-127507? | See below. |
| 6 | `XDBService` | The listener's XDB service for this instance. | e.g. `ORCLXDB` or `ORCLXDB.example.com` = registered (path open); `none` = the listener carries none; `configured(not-confirmed)` = the listener couldn't be used, but `DISPATCHERS` names an XDB service; `not-configured`; `unknown`. |
| 7 | `Dispatchers` | `DISPATCHERS` from the instance's spfile or pfile. | `<SID>.dispatchers` wins over `*.dispatchers` or a plain `dispatchers` line (hand-written pfile). Any case and spaces round `=` are read; commented lines and `max_dispatchers` are not. e.g. `'(PROTOCOL=TCP) (SERVICE=ORCLXDB)'`; `none` (also for `dispatchers=''`); `spfile-elsewhere(ASM?)`; `unknown`. |
| 8 | `XDBHttpPorts` | Listener endpoints with an HTTP presentation (XDB HTTP/HTTPS, often EM Express on 5500). | Port numbers or `none`. Repeats on every row of a server. |
| 9 | `ListenerEndpoints` | TCP endpoints the listeners accept connections on. | `host:port` list; `no-listener-running`; `unknown`. Use it to judge who can reach the listener. |
| 10 | `Verdict` | Exposure to CVE-2026-127507. | See below. |
| 11 | `State` | Where the instance stands, for tracking. | `PATCHED`, `PATCHED-RESTART-PENDING`, `MITIGATED`, `MITIGATED-UNTIL-RESTART`, `EXPOSED`, `REVIEW`, `NO-ORACLE`. Group a scheduled question by this column to watch the estate move. |
| 12 | `XDBUse` | Whether anything has used XDB, from the listener log. | See below. |
| 13 | `Action` | Suggested next step. | See below. |
| 14 | `Notes` | Anything that qualifies the row. | See below. |
| 15 | `Rev` | Logic revision of the script, e.g. `o24-7`, plus `+s<number>` when any setting differs from the shipped default, e.g. `o24-7+s0412`. | When a row changes, this tells you whether the server changed, the script changed, or its settings did. The number is a checksum of the settings and is the same from both scripts when their settings match. |
| 16 | `DGGroup` | Data Guard group, so primaries and standbys can be paired. | `<DB_NAME>[<db_unique_names in DG_CONFIG>]/<this database's db_unique_name>`, e.g. `ORCL[orcl_a,orcl_b]/orcl_b`, read from `LOG_ARCHIVE_CONFIG`, `DB_NAME` and `DB_UNIQUE_NAME` in the spfile or pfile. The part before the `/` is the same on every member. `-` = not in a Data Guard configuration; `?` = parameters not readable (spfile in ASM). See "Data Guard" below. |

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
| `REVIEW(...)` | Couldn't tell: `version unknown`, `XDB path unknown`, or `containerised` (the instance runs in a container or chroot the script can't see into: either its root isn't `/`, or the running binary isn't the file at the same path on the host). |
| `NoOracle` | No Oracle database on the server. |

A registered XDB service doesn't prove an attacker can reach it. Read `Verdict` together with `ListenerEndpoints` and your firewall rules.

### XDBUse and Action

The scripts read the last 1 GB of each listener's log (`lsnrctl status` gives its location; the text log under `trace/` is preferred, and `alert/log.xml` is read if that is all there is). Only a regular file owned by the listener's user or root is read, never a link, FIFO or device. To stay fast, only lines mentioning XDB or a handoff are parsed, plus the first and last timestamped lines, which give the log's window. A log longer than 1 GB is read from its last 1 GB, with the cut-off first line dropped. They count connections to the instance's XDB service, matching both `<DBNAME>XDB` and the domain form `<DBNAME>XDB.<db_domain>`, and HTTP handoffs (`handoff * http`), split into before and after the disclosure date (15 December 2026). Both log timestamp formats are understood (`16-DEC-2026 07:00:00` and `2026-12-16T07:00:00`).

| XDBUse | What the log shows | Action when `State` is `EXPOSED` |
|---|---|---|
| `DEFAULT-ONLY` | No XDB port set, no XDB use, and the log covers 30 days or more. The default DBCA registration, unused. | `BLOCK-NOW`: remove the XDB dispatcher entry ([how-to](BLOCKING-XDB-HTTP.md)). |
| `NO-USE-SHORT-LOG` | Nothing logged, but the log covers less than 30 days, so a monthly job could be missed. | `CONFIRM-OWNER`, then block. |
| `PORT-SET-NO-RECENT-USE` | An XDB HTTP/HTTPS port is set, but nothing logged using it. | `CONFIRM-OWNER`, then block. |
| `IN-USE` | XDB connections or HTTP handoffs from before the disclosure: real use. | `COORDINATE`: restrict the listener and patch; don't just remove the service. |
| `NEW-SINCE-DISCLOSURE` | XDB connections or handoffs since the disclosure, none before it, and the log reaches at least 30 days before the disclosure, so earlier use would have shown. | `INVESTIGATE`: could be scanning or an attack. The detail sensor gives counts, sources and times. |
| `IN-USE(history-unknown)` | XDB use since the disclosure, but the log doesn't reach 30 days before it, so there's no telling whether this is new. Expect this to become the usual value for real XDB users as December leaves the logs. | `CONFIRM-OWNER`. |
| `UNKNOWN(log-unreadable)` | No listener log found or readable. | `REVIEW`. |
| `UNKNOWN(log-read-incomplete)` | A log read failed or ran past `LOG_TIME_LIMIT` (60 seconds for all logs together), so the counts are partial. | `REVIEW`. |
| `UNKNOWN(log-stale)` | The newest log entry is more than 2 days old: the log isn't being written (logging off, or rotated elsewhere). | `REVIEW`. |

A running instance that is in neither oratab nor any listener gets `State` `REVIEW` with the note `unregistered`. This applies when every running listener could be read, or when none is running at all (Unix; on Windows only an administrator can create an Oracle service). It applies whatever its verdict: it could be a stray or planted process dressed up as an instance, so it isn't counted as `PATCHED` or `MITIGATED`.

A patched home whose running instance still uses the old binary (note `binary-replaced`) gets `State` `PATCHED-RESTART-PENDING` and action `RESTART`: the home reads as patched, but the code in memory may predate the fix. In-place patching normally needs the instance down, so this should be rare; a relink while the instance runs triggers it too, and a restart clears it either way.

Other actions: `-` (patched), `RESTART` (see above), `PATCH` (`MITIGATED`: path closed but unpatched), `FIX-SPFILE` (`MITIGATED-UNTIL-RESTART`: the XDB entry was removed from memory but is still in the spfile, so the next restart reopens the path), `REVIEW` (anything unclear). `XDBUse` is shown on every row, so you can see a patched database's history too.

Host-level HTTP handoffs can't be tied to one instance, so they count towards every instance on the server.

### Notes

| Note | Meaning |
|---|---|
| `binary-replaced` | The `oracle` binary was replaced on disk while the instance ran (Linux reports it as deleted). The running process is still the old code, even if the home now reads as patched; with a patched home, `State` is `PATCHED-RESTART-PENDING`. |
| `unregistered` | Running, but in neither oratab nor any listener (or no listener running); `State` is `REVIEW`. |
| `oratab-differs` | The running instance's home isn't the one in oratab (Unix). The row uses the running home. |
| `home-from-oratab` | The process's home couldn't be read, so oratab was used (Unix, mainly AIX/Solaris). |
| `containerised` | The instance runs in another mount namespace (a container); see `REVIEW(containerised)`. |
| `base-release-only` | Version from `sqlplus -V`'s `Release` line (11g/12c), without the patch level. |
| `not-run(<reason>)` | An Oracle program was not run, for safety: `runs-as-root` (the process belongs to root, so the program would run as root), `owner-mismatch:<name>` (owned by someone other than the run-as user or root), `writable:<name>` (anyone, or on Windows Everyone/Users/Authenticated Users, can write it), `acl-unreadable:<name>` (Windows: its permissions couldn't be read), `missing:<name>`, `not-owner`, `time-budget` (the run had passed 150 seconds, so no new Oracle command was started). |
| `redo-apply-running` | Unix: the instance's redo-apply process (`ora_mrp0_<SID>`) is running, so it is a Data Guard standby, even if its spfile can't be read. A standby whose apply is stopped isn't spotted this way. |
| `dataguard-check-group` | A Data Guard member whose own log shows no XDB use: its `Action` is `CONFIRM-OWNER` rather than `BLOCK-NOW` until the whole group has been checked (see "Data Guard"). |
| `dispatcher-on:<service>` | A non-XDB service has a dispatcher (shared server). Keep that entry when removing the XDB one. |
| `spfile-fixed-restart-pending` | The listener still has the XDB service, but the spfile no longer does: it closes at the next restart. |
| `reverts-on-restart` | The listener has no XDB service, but the spfile still has the entry. |
| `spfile-not-checked` | The path is closed, but the spfile couldn't be read (usually because it's in ASM), so the script can't tell whether a restart would reopen it. `MITIGATED` with this note means "closed now, persistence not checked". |
| `instance-down`, `lsnrctl-unreadable(<reason>)`, `not-in-listener` | Why the row fell back to the spfile. `lsnrctl-unreadable` means at least one running listener couldn't be checked (the reason is a `not-run` reason above, `exe-mismatch`, or `no-output`), so no instance is called closed on the strength of the others. |
| `log-capped` | The log is longer than `LOG_MAX_BYTES`, so a short window is the script's limit rather than the log's. |
| `xdb-http-port-open`, `xdb-ftp-port-open(<ports>)` | The server has an XDB HTTP or FTP endpoint. |
| `fix-patch-N`, `fix-bug-N` | Which `FIX_PATCHES` / `FIX_BUGS` entry matched. |

## Data Guard

A standby's listener log only shows the standby's own traffic. Applications connect to the primary, so a standby will usually look unused even when its primary uses XDB, and after a switchover those users arrive on the standby. Whether a database is safe for the temporary mitigation is therefore a property of the whole Data Guard group, not of one server, and no sensor can see the other server's log.

So the sensor does two things for any database it can see is in Data Guard, either from its parameter file (`DGGroup` not `-` or `?`) or, on Unix, because it is a standby applying redo (its `ora_mrp0_<SID>` process runs, note `redo-apply-running`), which also catches standbys whose spfile is in ASM: it never says `BLOCK-NOW` on its own (`CONFIRM-OWNER` with the note `dataguard-check-group` instead), and it reports `DGGroup` so the members can be paired after collection. `tools/merge-dataguard.py` does the pairing: give it a CSV export of the summary question (with `Computer Name` if you want hosts named), and it adds three columns to every row:

| Column | Meaning |
|---|---|
| `GroupXDBUse` | The most cautious `XDBUse` of any member: `IN-USE`, then `IN-USE(history-unknown)`, `NEW-SINCE-DISCLOSURE`, `UNKNOWN(...)`, `PORT-SET-NO-RECENT-USE`, `NO-USE-SHORT-LOG`, and `DEFAULT-ONLY` last. |
| `GroupAction` | For `EXPOSED` rows, the action that goes with `GroupXDBUse`. `BLOCK-NOW` only when every member named in `DG_CONFIG` reported and none shows XDB use; a member missing from the results turns it into `CONFIRM-OWNER`. Other rows keep their own `Action`. |
| `GroupNote` | Which member and host the group value came from, and any member that didn't report. |

Rows outside Data Guard get their own `XDBUse` and `Action` in the group columns, so `GroupAction` can be used for every row. The pairing works whichever side is primary, so it survives a switchover. `python3 tools/merge-dataguard.py export.csv > merged.csv`; it also accepts raw `|` rows with the host name as an extra first field (`--raw`).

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
| `TRUST_FROM` | empty | Versions that count as fixed by version alone even with `REQUIRE_PATCH_EVIDENCE=1`, e.g. `19.34 23.26.5`, once Oracle's document makes that clear. Each applies to its own major release, so `21.25` would also lift a future 21c RU. |
| `DISCLOSURE` | `2026-12-15` | Splits log activity into before and since. |
| `LOG_MAX_BYTES` | 1 GB | How much of each log to read, from the end. |
| `LOG_TIME_LIMIT` | `60` | Seconds for reading all listener logs together. Past it the row says `UNKNOWN(log-read-incomplete)`. |
| `STALE_DAYS` | `2` | Newest entry older than this = `UNKNOWN(log-stale)`. |
| `MIN_WINDOW_DAYS` | `30` | A log covering less than this gives `NO-USE-SHORT-LOG`. |

Changing any of these except `MODE` adds `+s<checksum>` to `Rev`, so a step in a tracking chart caused by a settings change shows up as a new `Rev` value.
