# Oracle24Shell checks

A read-only Tanium sensor, with Linux/Unix and Windows scripts, that finds Oracle databases exposed to **Oracle24Shell** (CVE-2026-127507). It also tells apart databases that carry the vulnerable XDB service only by default from ones that actually use it, and a how-to shows how to close the path where you can't patch yet.

**The scripts change nothing and don't log in to any database.**

## The vulnerability in brief

| | |
|---|---|
| CVE | CVE-2026-127507, CVSS 9.8, no login needed |
| Component | Oracle XML DB (XDB), a mandatory part of the database since 12c |
| Attack path | A connection to the normal listener (TCP 1521) asking for the `<DBNAME>XDB` service with an HTTP presentation, followed by a malformed HTTP `Authorization` header |
| Precondition | The XDB service is registered with the listener. Databases created with DBCA set this by default through `DISPATCHERS='(PROTOCOL=TCP) (SERVICE=<DBNAME>XDB)'`. The XDB HTTP port (8080) does **not** need to be on. |
| Affected | 19.3–19.32, 21.3–21.24, 23.4–23.26.3 (Oracle's supported releases). 11g, 12c and 18c aren't listed only because they're out of support; the flaw dates from 2002. |
| Fixed | 19.33 or later; 23.26.4 or later; 21c through the December 2026 CSPU (MOS CPU465). Released 15 December 2026. |
| Exploited? | Not known to be exploited as of 16 December 2026, and not in CISA's KEV catalog. Third-party exploit scripts were reported that day, unverified. |

Sources: [Xint (the researchers)](https://www.oracle24shell.com/), [Tenable FAQ](https://securityboulevard.com/2026/12/oracle24shell-cve-2026-127507-frequently-asked-questions-about-remote-code-execution-vulnerability-in-oracle-database/), [DBAInsight](https://dbainsight.com/2026/12/oracle24shell-oracle-database-vulnerability/), [SOCRadar](https://socradar.io/blog/oracle24shell-cve-2026-127507/).

## What the sensor reports

One row per database instance, 14 columns (full reference in [docs/COLUMNS.md](docs/COLUMNS.md)):

- **Version and PatchStatus**, from `oraversion -compositeVersion`: `patched`, `UNPATCHED`, `CHECK-CSPU` (21c) or `NO-FIX` (11g/12c/18c).
- **XDBService**, the listener's XDB service for that instance, read with `lsnrctl services`. If no listener can be read, it falls back to the `DISPATCHERS` setting in the spfile.
- **Verdict**: `EXPOSED`, `EXPOSED-NO-FIX`, `EXPOSED?-CHECK-CSPU`, `XDB-path-closed(...)`, `patched` or `REVIEW(...)`.
- **XDBUse and Action**, from the listener log:

| XDBUse | Means | Action |
|---|---|---|
| `DEFAULT-ONLY` | No XDB ports set and no XDB use logged | `BLOCK-NOW`: remove the XDB dispatcher entry |
| `PORT-SET-NO-RECENT-USE` | A port is set (often EM Express) but nothing used it | `CONFIRM-OWNER`, then block |
| `IN-USE` | Connections to the XDB service, or HTTP handoffs | `COORDINATE`: restrict the listener and patch; don't just remove it |

A clean log covers only its retention window, so ask the owner before blocking. An attack attempt also logs as XDB use, so XDB traffic on a database nobody uses XDB on is worth a look.

## Closing the path without patching

[docs/BLOCKING-XDB-HTTP.md](docs/BLOCKING-XDB-HTTP.md) walks through it: how to check a database, how to remove the XDB service from `DISPATCHERS` (with RAC, multitenant and Data Guard notes), how to close the dedicated XDB ports, how to restrict who can reach the listener, what stops working, how to roll back, and how to verify. Patching remains the fix; the block is a stopgap.

## Setting up the sensor in Tanium

Create one sensor with:

- **Unix script:** `scripts/Oracle24Shell-Check.sh` (runs as root; `lsnrctl` and `oraversion` are run as the Oracle owner)
- **Windows script:** `scripts/Oracle24Shell-Check.ps1` (runs as SYSTEM; PowerShell 2.0 and later)
- **Delimiter:** `|`, with the 14 columns in the order in [docs/COLUMNS.md](docs/COLUMNS.md)
- **Timeout:** about 120 seconds (each Oracle command is limited to 30 seconds)

If a fix arrives as a patch that doesn't change the version number (the 21c CSPU, or a fix Oracle supplies for 11g, 12c or 18c under extended or market-driven support), put its patch number in `FIX_PATCHES` near the top of each script. A home then counts as patched when OPatch has recorded that patch under `$ORACLE_HOME/inventory/oneoffs/<number>`.

### 11g and 12c

Both scripts handle 11g and 12c (and 10g): they read the release from `sqlplus -V`, since `oraversion` only exists from 18c, and set `LD_LIBRARY_PATH` for older homes. The listener checks and logs work the same way. These releases read `NO-FIX` unless a patch listed in `FIX_PATCHES` is applied, so for them blocking the XDB path and restricting the listener are the main defences. On 11g, XML DB is an optional component: a database without it has no XDB service and reads `XDB-path-closed(NO-FIX)`.

Run it by hand on one database server first, and compare what it reports with `lsnrctl services` and the listener log.

## Testing and limits

`tests/run-tests.sh` builds fake Oracle homes, a fake listener and a fake listener log, and runs both scripts against them. It covers patched, unpatched, 21c, 12c (version from `sqlplus`, which needs `LD_LIBRARY_PATH`) and stopped instances, `FIX_PATCHES`, an XDB FTP port, a database using XDB, no listener, and no Oracle. It also checks that the Windows script gives identical results and uses no PowerShell 3.0+ features. It runs on Linux or macOS (with PowerShell 7 for the Windows half).

The mocks can't confirm real Oracle behaviour. In particular, the listener-log patterns (`SERVICE_NAME=<DBNAME>XDB)` and `handoff * http`) follow how these connections are normally logged. Linux is the main Unix target; AIX and Solaris are best effort (they lack `/proc/<pid>/environ` and `su -s`). Version thresholds come from public reporting of Oracle's December 2026 CSPU, so confirm them against Oracle's advisory.

## Licence

MIT; see [LICENSE](LICENSE). Provided as is, with no warranty. Not affiliated with Oracle or Tanium.
