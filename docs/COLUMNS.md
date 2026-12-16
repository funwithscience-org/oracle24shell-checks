# Column reference

Both scripts output the same **14 columns**, `|` delimited, one row per database instance. A server with no Oracle database returns one row with `NoOracle` in `Verdict`. `XDBHttpPorts` and `ListenerEndpoints` describe the listeners, so they repeat on every instance row of a server.

| Column | Meaning | Values / how to read |
|---|---|---|
| `Host` | Server name. | |
| `OracleHome` | Oracle home the instance runs from. | From `/etc/oratab` or the running process (Unix), or the `OracleService<SID>` service (Windows). `?` = not found. |
| `SID` | Instance name. | ASM and other `+`/`-` instances are skipped. |
| `Running` | Instance running now. | `Y` / `N` |
| `Version` | Full version including the Release Update. | From `oraversion -compositeVersion` (18c and later), e.g. `19.21.0.0.0`. Older releases fall back to `sqlplus -V`, which shows only the base release (note `base-release-only`). |
| `PatchStatus` | Fixed for CVE-2026-127507? | `patched` (19.33+, 23.26.4+); `UNPATCHED` (19.3–19.32, 23.4–23.26.3); `CHECK-CSPU` (21c: fixed by the December 2026 CSPU, which the version can't show; check with `opatch lspatches`); `NO-FIX` (11g, 12c, 18c, out of support); `UNKNOWN`. Any release reads `patched` when a patch number listed in the script's `FIX_PATCHES` is applied (note `fix-patch-<number>`). |
| `XDBService` | The listener's XDB service for this instance. | e.g. `ORCLXDB` = registered (path open); `none` = the listener carries none; `configured(not-confirmed)` = no listener readable, but `DISPATCHERS` names an XDB service; `not-configured`; `unknown`. |
| `Dispatchers` | `DISPATCHERS` from the instance's spfile or pfile. | e.g. `'(PROTOCOL=TCP) (SERVICE=ORCLXDB)'`; `none`; `spfile-elsewhere(ASM?)` when the spfile lives in ASM; `unknown`. |
| `XDBHttpPorts` | Listener endpoints with an HTTP presentation (XDB HTTP/HTTPS ports, often EM Express on 5500). | Port numbers or `none`. |
| `ListenerEndpoints` | TCP endpoints the listeners accept connections on. | `host:port` list; `no-listener-running`; `unknown`. Use it to judge who can reach the listener. |
| `Verdict` | Exposure to CVE-2026-127507. | See below. |
| `XDBUse` | Whether anything has used XDB lately, from the listener log. | See below. |
| `Action` | Suggested next step. | See below. |
| `Notes` | Anything that qualifies the row. | `instance-down`, `lsnrctl-unreadable`, `base-release-only` (11g/12c: version from `sqlplus -V`), `xdb-http-port-open`, `xdb-ftp-port-open(<ports>)`, `fix-patch-<number>`. |

## Verdict

| Verdict | Meaning |
|---|---|
| `EXPOSED` | Unpatched, and the instance's XDB service is registered (or configured, if the listener couldn't be read). |
| `EXPOSED-NO-FIX` | As above on 11g, 12c or 18c, which get no fix. |
| `EXPOSED?-CHECK-CSPU` | 21c with the XDB path open: exposed unless the December 2026 CSPU is applied. |
| `XDB-path-closed(UNPATCHED / NO-FIX / CHECK-CSPU)` | No XDB service for this instance, so the demonstrated path is closed. Still patch: the block isn't proven to cover every route. |
| `patched` | Fixed version. |
| `REVIEW(...)` | Couldn't tell: version unknown, or XDB path unknown. |
| `NoOracle` | No Oracle database found on the server. |

A registered XDB service doesn't prove an attacker can reach it. Read `Verdict` together with `ListenerEndpoints` and your firewall rules.

## XDBUse and Action

The scripts read the last 50 MB of each listener's text log (`lsnrctl status` gives its location) and count connections to the instance's XDB service (`SERVICE_NAME=<DBNAME>XDB)`) and HTTP handoffs (`handoff * http`, which covers EM Express and other XDB HTTP use on the server).

| XDBUse | What the log shows | Action (when the verdict is EXPOSED) |
|---|---|---|
| `DEFAULT-ONLY` | No XDB ports set, and no XDB use logged: the default DBCA registration, unused. | `BLOCK-NOW`: remove the XDB dispatcher entry ([how-to](BLOCKING-XDB-HTTP.md)). |
| `PORT-SET-NO-RECENT-USE(<ports>)` | An XDB HTTP/HTTPS port is set, but nothing logged using it. | `CONFIRM-OWNER`, then block. |
| `IN-USE(xdb-connects:N last <time>; host-http-handoffs:M ...)` | Connections to this instance's XDB service, or HTTP handoffs on the server. | `COORDINATE`: restrict the listener and patch; don't just remove the service. |
| `UNKNOWN(listener log not readable)` | Log not found or unreadable. | `REVIEW`. |

Other actions: `PATCH` (path closed but unpatched), `-` (patched), `REVIEW` (anything unclear).

Two cautions. The log covers only its retention window, so a job that runs monthly can be missed: ask the application owner before blocking anything marked `CONFIRM-OWNER`. And an attack attempt also logs as an XDB connection, so XDB connections on a database where nobody uses XDB are worth investigating.
