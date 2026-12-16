# Oracle24Shell checks

A read-only Tanium sensor, with Linux/Unix and Windows scripts, that finds Oracle databases exposed to **Oracle24Shell** (CVE-2026-127507). It tells apart databases that carry the vulnerable XDB service only by default from ones that actually use it, and its output is stable between runs, so a scheduled question shows the estate moving from exposed to mitigated to patched. A how-to shows how to close the path where you can't patch yet.

**The sensor scripts change nothing and don't log in to any database.** The one exception in this repo is the sample remediation script in `samples/`, which is clearly marked and does nothing without `--apply`.

## The vulnerability in brief

| | |
|---|---|
| CVE | CVE-2026-127507, CVSS 9.8, no login needed |
| Component | Oracle XML DB (XDB), a mandatory part of the database since 12c |
| Attack path | A connection to the normal listener (TCP 1521) asking for the `<DBNAME>XDB` service with an HTTP presentation, followed by a malformed HTTP `Authorization` header |
| Precondition | The XDB service is registered with the listener. Databases created with DBCA set this by default through `DISPATCHERS='(PROTOCOL=TCP) (SERVICE=<DBNAME>XDB)'`. The XDB HTTP port (8080) does **not** need to be on. |
| Affected | 19.3–19.32, 21.3–21.24, 23.4–23.26.3 (Oracle's supported releases), and also 11g, 12c and 18c. Oracle doesn't list those three only because they're out of support; the flaw dates from 2002, and they get no fix. |
| Fixed | 19.33 or later; 23.26.4 or later; 21c through the December 2026 CSPU (MOS CPU465). Released 15 December 2026. See the caution below. |
| Exploited? | Not known to be exploited as of 16 December 2026, and not in CISA's KEV catalog. Third-party exploit scripts were reported that day, unverified. |

Sources: [Xint (the researchers)](https://www.oracle24shell.com/), [Tenable FAQ](https://securityboulevard.com/2026/12/oracle24shell-cve-2026-127507-frequently-asked-questions-about-remote-code-execution-vulnerability-in-oracle-database/), [DBAInsight](https://dbainsight.com/2026/12/oracle24shell-oracle-database-vulnerability/), [SOCRadar](https://socradar.io/blog/oracle24shell-cve-2026-127507/).

**Caution on the fixed versions.** 19.33 was the October 2026 Release Update, and another December advisory (CVE-2026-127506) still lists 19.33 and 23.26.4 as affected, so it isn't certain the version number alone shows the fix. Until Oracle's own advisory confirms it, treat a version-only "patched" as provisional. When MOS CPU465 gives a patch or bug number, put it in `FIX_PATCHES` or `FIX_BUGS` and set `REQUIRE_PATCH_EVIDENCE=1` (below).

## What the sensor reports

The summary sensor gives one row per database instance, 16 columns (full reference in [docs/COLUMNS.md](docs/COLUMNS.md)):

- **Version and PatchStatus**: `patched(...)`, `UNPATCHED`, `CHECK-CSPU` (21c), `NO-FIX` (11g/12c/18c) or `UNCONFIRMED(version-only)`.
- **XDBService**, the listener's XDB service for that instance (including the `<DBNAME>XDB.<db_domain>` form), read with `lsnrctl services` from every running listener. If a listener can't be read, it falls back to the `DISPATCHERS` setting in the spfile rather than calling the path closed.
- **Verdict**: `EXPOSED`, `EXPOSED-NO-FIX`, `EXPOSED?-CHECK-CSPU`, `EXPOSED?-UNCONFIRMED`, `XDB-path-closed(...)`, `patched` or `REVIEW(...)`. An XDB HTTP or FTP endpoint on the server counts as exposure even when the instance has no XDB service.
- **State**: `EXPOSED`, `MITIGATED`, `MITIGATED-UNTIL-RESTART` (fixed in memory, still in the spfile), `PATCHED`, `PATCHED-RESTART-PENDING` (patched home, old binary still running) or `REVIEW`. This is the column to track.
- **XDBUse and Action**, from the listener log:

| XDBUse | Means | Action |
|---|---|---|
| `DEFAULT-ONLY` | No XDB use in a log covering 30+ days | `BLOCK-NOW`: remove the XDB dispatcher entry |
| `NO-USE-SHORT-LOG` | No use, but the log covers under 30 days | `CONFIRM-OWNER`, then block |
| `PORT-SET-NO-RECENT-USE` | An XDB HTTP port is set (often EM Express) but nothing used it | `CONFIRM-OWNER`, then block |
| `IN-USE` | XDB use from before the disclosure | `COORDINATE`: restrict the listener and patch; don't just remove it |
| `NEW-SINCE-DISCLOSURE` | XDB use only since 15 December 2026, in a log reaching 30+ days before it | `INVESTIGATE`: possibly scanning or an attack |
| `IN-USE(history-unknown)` | XDB use since the disclosure, but the log doesn't reach back far enough to say whether it's new | `CONFIRM-OWNER` |
| `UNKNOWN(...)` | Log unreadable, stale (not written for 2+ days) or not fully read | `REVIEW` |

The detail sensor (same script, `MODE='detail'`) gives the counts behind `XDBUse`: connections before and since the disclosure, distinct sources, last connection, HTTP handoffs, and the log's time window.

## Closing the path without patching

[docs/BLOCKING-XDB-HTTP.md](docs/BLOCKING-XDB-HTTP.md) walks through it: how to check a database, how to remove the XDB service from `DISPATCHERS` (with RAC, multitenant and Data Guard notes), how to close the dedicated XDB ports, how to restrict who can reach the listener, what stops working, how to roll back, and how to verify. Patching remains the fix; the block is a stopgap.

### Sample remediation script (makes changes)

`samples/Oracle24Shell-Block.sh` automates the `DISPATCHERS` step for the plain default case on Linux, and nothing else. **It is a sample: it has only been run against a mock database, never a real one.** Run plan mode first, then `--apply --sid <SID>` on one test database with its DBA, before any wider use.

- **Plan mode (default)** logs in read-only as SYSDBA (OS authentication, as the instance owner, never as root), runs every check and reports `WOULD-BLOCK` or why it would skip. It changes nothing.
- **`--apply`** acts only where the sensor says `BLOCK-NOW` and the database confirms the plain case: a running single-instance primary started from an spfile, exactly one `DISPATCHERS` entry that is exactly `(PROTOCOL=TCP)(SERVICE=<name>XDB)`, the same in memory and spfile, and no shared-server connections. It saves a pfile copy and a before-record, runs `ALTER SYSTEM SET dispatchers='' SCOPE=BOTH SID='*'`, and confirms with the database and the sensor that the XDB service has gone. If it can't confirm, it puts the setting back. It never restarts anything or edits `listener.ora` or `sqlnet.ora`.
- **`--rollback`** puts back what it removed, from its own record.
- **Data Guard:** a database in Data Guard (judged from the database itself, so an spfile in ASM doesn't hide it) is changed only when its group is passed with `--dg-cleared '<DB_NAME>[<members>]'`. Pass a group only where `tools/merge-dataguard.py` shows `GroupAction` `BLOCK-NOW` for every member. Standbys also need `--include-standby`, and are best done after their primary.
- **Pinned to the sensor:** it runs the sensor beside it (root-owned, root-writable only) and refuses any other sensor revision than the one it was written for (`SENSOR_REV`, now `o24-7`). Update both together.

Output is one row per instance, `SID|Result|Detail|Rev`, with results such as `WOULD-BLOCK`, `BLOCKED`, `SKIPPED(<reason>)`, `ROLLED-BACK(...)` and `ROLLBACK-FAILED(...)` (which means a DBA is needed at once). A log, the pfile copies and the before-records are kept in `/var/opt/o24block`. A run that is killed leaves `/var/opt/o24block/lock` behind; remove it before the next run.

## Setting up the sensors in Tanium

Create two sensors from the same scripts:

| Sensor | Scripts | Delimiter / columns | Use |
|---|---|---|---|
| Oracle24Shell summary | both scripts as shipped (`MODE='summary'`) | pipe, the 16 columns in [docs/COLUMNS.md](docs/COLUMNS.md) | Fleet view and tracking |
| Oracle24Shell detail | copies with `MODE='detail'` | pipe, 12 columns | Looking into one server |

- **Unix script:** `scripts/Oracle24Shell-Check.sh`. Runs as root, but never runs an Oracle program as root: `oraversion`, `sqlplus`, `orabasehome` and `lsnrctl` are run as the user the database or listener process runs as, and only if the program, its directory and the home are each owned by that user or by root (Grid Infrastructure homes are root-owned) and none is world-writable.
- **Windows script:** `scripts/Oracle24Shell-Check.ps1`. Runs as SYSTEM (PowerShell 2.0 and later). Windows can't easily run a program as another user from a sensor, so instead it refuses to run any Oracle program whose file, folder or home gives Everyone, Users or Authenticated Users write access, or whose permissions it can't read.
- **Timeout:** 300 seconds is safe; see run time below.

### Run time

A typical database server (one listener, a few instances) takes **about 5–15 seconds**. Most of that is `lsnrctl services` and `lsnrctl status` (two calls per listener) and one version lookup per Oracle home, each usually under a second or two. The listener log adds roughly 1–2 seconds per GB on Unix and 5–10 seconds per GB on Windows when the file is in memory, more when it has to come off a slow disk; only the last 1 GB of each log is read.

The worst case is bounded so the sensor always reports inside a 300-second Tanium timeout: each Oracle command is stopped after 30 seconds, no new one starts after 150 seconds (the row then notes `not-run(time-budget)`), and reading all listener logs together is limited to 60 seconds (`UNKNOWN(log-read-incomplete)`). That puts the worst case at about 240 seconds. A consolidated server with many instances or listeners scales with their number, about a second or two each.

**Watch the first runs for I/O.** Reading up to 1 GB of each listener log on every run was fast in testing, where the file was already in memory. On an hourly schedule across production database servers, check disk read and sensor run time on a few busy servers before widening it. If it's too much, lower `LOG_MAX_BYTES` (a smaller window means more `NO-USE-SHORT-LOG` rows, each with a `log-capped` note) or use Tanium's maximum sensor age so a run is reused rather than repeated. The detail sensor costs the same as the summary, so for a loop, schedule the summary and run the detail sensor only on servers you're looking into.

Run it by hand on one database server first, and compare what it reports with `lsnrctl services` and the listener log.

### Tracking the estate over time

The summary rows are built to be compared run to run: no host column (Tanium adds it), no counts or timestamps, and values that change only when the server does. Schedule the summary question (for example hourly) and group by `State`, or by `State` and `Action`, to watch databases move from `EXPOSED` to `MITIGATED` to `PATCHED`. A database that drops back from `MITIGATED` to `EXPOSED` after a restart is the `MITIGATED-UNTIL-RESTART` case you were warned about. A jump in `NEW-SINCE-DISCLOSURE` is worth a look with the detail sensor. If the script itself changes, the `Rev` column changes, so you can tell a script update from a server change.

### Data Guard

A standby's listener log doesn't show its primary's traffic, so a standby on its own would usually look unused. Whether a database is safe for the temporary mitigation depends on the whole Data Guard group, so the sensor never says `BLOCK-NOW` for a Data Guard member on its own (`CONFIRM-OWNER`, note `dataguard-check-group`), and its `DGGroup` column pairs the members. When the spfile is in ASM the sensor can't read the group (`?`), but a standby that is applying redo (its `ora_mrp0_<SID>` process is running) is still recognised and held back the same way (Unix; note `redo-apply-running`). A standby whose apply is stopped, or one on Windows, isn't. `tools/merge-dataguard.py` takes a CSV export of the summary question and gives every member the most cautious XDB use of its group (`GroupXDBUse`, `GroupAction`, `GroupNote`); `BLOCK-NOW` comes back only when every member reported and none uses XDB. Details in [docs/COLUMNS.md](docs/COLUMNS.md#data-guard). Mitigations aren't copied between members either: change `DISPATCHERS` on each.

### Patch settings

At the top of each script:

- `FIX_PATCHES`: patch numbers that fix the CVE without changing the version (the 21c CSPU, a December patch on top of 19.33 / 23.26.4, or a fix supplied for 11g/12c/18c under extended support). A home counts as patched when `$ORACLE_HOME/inventory/oneoffs/<patch>` exists.
- `FIX_BUGS`: bug numbers that fix it. A home counts as patched when any installed patch's `inventory.xml` lists the bug, which also catches composite and superseding patches.
- `REQUIRE_PATCH_EVIDENCE=1`: a version at or above the threshold is no longer enough on its own.
- `TRUST_FROM`: versions that count as fixed by version alone even with `REQUIRE_PATCH_EVIDENCE=1`, for example `19.34 23.26.5` once Oracle's document says later RUs include the fix.

Changing any setting adds `+s<checksum>` to the `Rev` column, so a tracking chart shows when a step came from a settings change rather than from servers.

### 11g and 12c

Both scripts handle 11g and 12c (and 10g): they read the release from `sqlplus -V`, since `oraversion` only exists from 18c, and set `LD_LIBRARY_PATH` for older homes. The listener checks and logs work the same way. These releases read `NO-FIX` unless a listed patch is installed, so for them blocking the XDB path and restricting the listener are the main defences. On 11g, XML DB is an optional component: a database without it has no XDB service and reads `XDB-path-closed(NO-FIX)`.

## Testing and limits

`tests/run-tests.sh` builds fake Oracle homes, fake processes, a fake listener and fake listener logs, and runs both scripts against them (109 checks). It needs Linux and root, because it checks that the Unix script really switches to the owner (`nobody` in the test) and never runs a planted program. It passes under `dash` and `bash`, and with both `mawk` and `gawk` (`O24_SH=bash` picks the shell).

It covers a domain-qualified XDB service, `db_pmon`, stale and mismatched oratab entries, a Grid-style root-owned listener home, hand-written pfiles (no prefix, spaces round `=`, upper case, commented lines), `dispatchers=''`, an spfile in ASM, XDB HTTP and FTP endpoints, an unreadable second listener, root-owned and world-writable homes, a forged unregistered "instance", stale, short, capped, XML-only and FIFO or symlinked listener logs, a 100 MB two-month log, use before and since the disclosure with and without enough history, both log timestamp formats, spfile changes pending restart, Data Guard grouping from spfiles and pfiles and the merge script (raw rows and a CSV export), `FIX_PATCHES`, `FIX_BUGS`, `REQUIRE_PATCH_EVIDENCE`, `TRUST_FROM`, the settings marker, the detail mode, stable output between runs, and no Oracle. Two checks use live processes on the real kernel: a binary replaced while running, and a process in its own mount namespace running a different binary at the same path. With PowerShell 7 installed it also checks that the Windows script parses, gives the same rows as the Unix script, refuses a Users-writable home or one whose permissions can't be read, and uses no PowerShell 3.0+ features.

The mocks can't confirm real Oracle behaviour. In particular, the listener-log patterns (`SERVICE_NAME=<DBNAME>XDB)` and `handoff * http`) follow how these connections are normally logged. Linux is the main Unix target; AIX and Solaris are best effort (no `/proc/<pid>/exe`, so homes come from oratab, and no `timeout` command). Version thresholds come from public reporting of Oracle's December 2026 CSPU, so confirm them against Oracle's advisory.

`tests/run-block-tests.sh` tests the sample remediation script (56 checks) against a mock `sqlplus` that keeps a small "database" in files, the real sensor and a fake listener: plan, apply, a leftover dispatcher, a change the database refuses, an unconfirmed change rolled back, a rollback that fails, rollback mode, standbys, every skip reason including the Data Guard ones, and its own guards. Same needs as the sensor tests (Linux, root).

## Licence

MIT; see [LICENSE](LICENSE). Provided as is, with no warranty. Not affiliated with Oracle or Tanium.
