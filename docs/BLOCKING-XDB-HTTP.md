# Blocking the Oracle XDB HTTP path (Oracle24Shell)

As of 16 December 2026.

## What this closes and when to use it

Removing the database's XDB service from the listener closes the demonstrated Oracle24Shell attack path (CVE-2026-127507, CVSS 9.8, no login needed) without patching. It is a stopgap for databases that can't take 19.33, 23.26.4 or the December 2026 CSPU yet, and the only option for 11g, 12c and 18c, which get no fix.

The attack doesn't need the XDB HTTP port (8080) to be on. The attacker connects to the normal listener on TCP 1521, asks for the `<DBNAME>XDB` service with an HTTP presentation, and sends a malformed HTTP `Authorization` header. That service is registered by the `DISPATCHERS` parameter, which databases created with DBCA set by default, for example `(PROTOCOL=TCP) (SERVICE=ORCLXDB)`. The researchers reached it on a default install with no extra setup ([Xint](https://www.oracle24shell.com/)).

Patching remains the fix. This block reduces exposure; it hasn't been proven to cover every route into the vulnerable code, so treat it as a stopgap and confirm with Oracle Support for your version.

## Check whether a database exposes the path

A database exposes the path when its listener carries a service ending in `XDB` and untrusted hosts can reach the listener. The Tanium sensor reports the same signals across the estate; for a single server, run these as the Oracle software owner.

1. List each listener's services and look for `<DBNAME>XDB` with a `DISPATCHER` handler. A listener with a non-default name needs its name (`ps -ef | grep tnslsnr` shows them all):

   ```
   lsnrctl services <listener_name>
   ```
2. Check the dispatcher setting, connected as SYSDBA (in a CDB, from the root):

   ```sql
   SHOW PARAMETER dispatchers
   ```

   A value containing `SERVICE=<something>XDB` registers the path.
3. Check the dedicated XDB ports (0 means off):

   ```sql
   SELECT DBMS_XDB_CONFIG.GETHTTPPORT() http, DBMS_XDB_CONFIG.GETHTTPSPORT() https, DBMS_XDB_CONFIG.GETFTPPORT() ftp FROM dual;
   ```
4. Check the patch level:

   ```
   $ORACLE_HOME/bin/oraversion -compositeVersion
   ```

   19.33 or later and 23.26.4 or later are fixed; 21c needs the December 2026 CSPU (MOS CPU465); 11g, 12c and 18c have no fix.

A registered XDB service doesn't prove an attacker can reach it, and ports set to 0 don't prove the 1521 path is closed ([DBAInsight](https://dbainsight.com/2026/12/oracle24shell-oracle-database-vulnerability/)). Treat a registered service on an unpatched database as exposed until the listener is restricted.

### Default registration or in use?

Most databases carry the XDB service only because DBCA set it; a few actually use it. The listener log tells them apart, and the Tanium sensor reads it into its `XDBUse` and `Action` columns.

| XDBUse | What the log shows | Action |
| --- | --- | --- |
| `DEFAULT-ONLY` | No XDB ports set, and no connections to the XDB service in a log covering 30 days or more | `BLOCK-NOW`: remove the XDB dispatcher entry (next section) |
| `NO-USE-SHORT-LOG` | Nothing logged, but the log covers less than 30 days | `CONFIRM-OWNER`, then block |
| `PORT-SET-NO-RECENT-USE` | An XDB HTTP or HTTPS port is set (often EM Express on 5500), but nothing logged using it | `CONFIRM-OWNER`, then block |
| `IN-USE` | Connections to `<DBNAME>XDB`, or `handoff * http` entries, from before the disclosure (15 December 2026) | `COORDINATE`: restrict the listener and patch; don't just remove it |
| `NEW-SINCE-DISCLOSURE` | XDB connections or handoffs only since the disclosure, in a log reaching at least 30 days before it | `INVESTIGATE`: possibly scanning or an attack; check the source addresses |
| `IN-USE(history-unknown)` | XDB use since the disclosure, but the log is too recent to show whether it's new | `CONFIRM-OWNER` |
| `UNKNOWN(...)` | Log not found or unreadable, or not written for more than 2 days | Check by hand |

To check one server by hand, search the listener's text log (`lsnrctl status` names its location):

```
grep -ci 'SERVICE_NAME=ORCLXDB)' listener.log
grep -ci 'handoff \* http' listener.log
```

The log covers only its retention window, so a monthly job can be missed: ask the application owner before blocking anything marked `CONFIRM-OWNER`. An attack attempt also logs as an XDB connection, so XDB traffic on a database nobody uses XDB on is worth investigating.

## Close the 1521 path: remove the XDB service from DISPATCHERS

Taking the XDB entry out of `DISPATCHERS` stops the database registering `<DBNAME>XDB` with the listener, which is the route the attack uses. Do it in a test database first, with the DBA who owns the system, in a change window.

For the plain default case on Linux, the sample `samples/Oracle24Shell-Block.sh` in the repo does steps 1 to 4 with checks, a confirmation and an automatic roll-back; see the README before using it. It has not yet been run against a real database.

1. Record the current setting for rollback (as SYSDBA; in a CDB, from the root):

   ```sql
   SHOW PARAMETER dispatchers
   SELECT name, status FROM v$dispatcher;
   CREATE PFILE='/tmp/init_before_xdb_block.ora' FROM SPFILE;
   ```
2. Check whether anything else uses dispatchers. If `DISPATCHERS` holds more than the XDB entry (for example a shared-server entry for an application), keep those entries and remove only the one with `SERVICE=...XDB`. Don't clear dispatchers wholesale on a shared-server database.
3. Remove the XDB entry. Where it is the only entry:

   ```sql
   ALTER SYSTEM SET dispatchers='' SCOPE=BOTH SID='*';
   ALTER SYSTEM REGISTER;
   ```

   Where other entries stay, set the parameter to just those entries, with the same `SCOPE=BOTH SID='*'`.
4. Check that the running dispatcher has gone. If `v$dispatcher` still shows the old process (for example `D000`), stop it:

   ```sql
   ALTER SYSTEM SHUTDOWN IMMEDIATE 'D000';
   ```
5. If the change won't take effect online on your version, make it persistent and restart in the window:

   ```sql
   ALTER SYSTEM RESET dispatchers SCOPE=SPFILE SID='*';
   ```

Notes:

- **RAC:** `SID='*'` applies to every instance; check `lsnrctl services` on each node.
- **Multitenant:** set it in the CDB root. The XDB service is registered for the container database.
- **Data Guard:** make the same change on standbys, so the path doesn't come back on switchover. Parameters aren't shipped with redo, so each member needs its own change. Decide whether a group is safe to block from all its members' XDB use, not one: a standby's log won't show the primary's users (the sensor's `tools/merge-dataguard.py` combines them).
- **Static entries:** also check `listener.ora` for a hand-added `SID_LIST` entry naming an XDB service. It's rare, but it would keep the path open.

## Close the dedicated XDB HTTP, HTTPS and FTP ports

Setting the XDB ports to 0 closes the separate HTTP listener endpoints, such as 8080 on old releases or 5500 for EM Express. On its own it doesn't close the 1521 path, so do it as well as the previous step, not instead of it.

```sql
EXEC DBMS_XDB_CONFIG.SETHTTPPORT(0);
EXEC DBMS_XDB_CONFIG.SETHTTPSPORT(0);
EXEC DBMS_XDB_CONFIG.SETFTPPORT(0);
ALTER SYSTEM REGISTER;
```

Record the current values first (the `SELECT` in the check section) so you can put them back. In a CDB, each PDB can have its own ports: run the check and the change in every PDB that uses them.

On 9.2 and 10.2, which opened XDB HTTP on 8080 by default, also block 8080 and 2100 at the host firewall.

## Restrict who can reach the listener

Limiting port 1521 to the hosts that need it protects against this path and anything else reachable through the listener, whatever the XDB setting. Do this even after patching; for 11g, 12c and 18c it is the main defence.

The XDB service is registered with every listener the instance registers with, not just a default `LISTENER` on 1521: whatever `LOCAL_LISTENER` points at (any name or port) and, on RAC, the SCAN listeners named in `REMOTE_LISTENER`. Restrict all of them. `SHOW PARAMETER local_listener` and `SHOW PARAMETER remote_listener` list them.

- **Network or host firewall:** allow 1521 only from application servers, DBA jump hosts, monitoring and backup servers, and Data Guard or RAC peers.
- **Oracle valid node checking:** in the server's `sqlnet.ora` (the one under the listener's `TNS_ADMIN`), then restart the listener:

  ```
  TCP.VALIDNODE_CHECKING = YES
  TCP.INVITED_NODES = (localhost, 10.20.30.0/24, app01.example.internal)
  ```

  List every client that connects, including the database host itself, OEM agents, backup and replication. A missed host loses its connection, so build the list from listener logs first.
- **Oracle Connection Manager (if you already use it):** add a rule rejecting the XDB service ahead of the accept rules, for example `(RULE=(SRC=*)(DST=*)(SRV=ORCLXDB)(ACT=REJECT))`.

A web application firewall doesn't help: this traffic goes to the database listener, not a web server ([Xint](https://www.oracle24shell.com/)).

## What breaks, and how to roll back

Blocking the XDB path stops only features that reach the database over HTTP, WebDAV or FTP. Ask the application owner about each one before the change.

| Feature | Affected | Why |
| --- | --- | --- |
| EM Express (12c and later) | Yes | Served over the XDB HTTPS port |
| APEX through the embedded PL/SQL gateway | Yes | Runs on XDB HTTP; APEX through ORDS is not affected |
| WebDAV or FTP access to the XML DB repository | Yes | Uses the XDB protocol server |
| Native database web services | Yes | Uses the XDB HTTP servlet |
| XMLType, XQuery and other XML in SQL or PL/SQL | No | Runs inside normal database sessions |
| Shared-server application connections | No, if their entries are kept | Only the `SERVICE=...XDB` entry is removed |

To roll back, put back the values recorded in step 1 of the DISPATCHERS change:

```sql
ALTER SYSTEM SET dispatchers='(PROTOCOL=TCP) (SERVICE=ORCLXDB)' SCOPE=BOTH SID='*';  -- your recorded value
EXEC DBMS_XDB_CONFIG.SETHTTPSPORT(5500);                                         -- your recorded port
ALTER SYSTEM REGISTER;
```

For valid node checking, remove the two lines from `sqlnet.ora` and restart the listener.

## Verify the path is closed

The block is in place when the listener no longer offers an XDB service and the dispatcher setting has no XDB entry. Check each instance, and record the result against the server.

- [ ] `lsnrctl services` shows no service ending in `XDB`
- [ ] `lsnrctl status` shows no endpoint with `Presentation=HTTP`
- [ ] `SHOW PARAMETER dispatchers` has no `SERVICE=...XDB` entry, in memory and in the spfile
- [ ] The three `DBMS_XDB_CONFIG` port checks return 0
- [ ] From an untrusted network segment, a connection to 1521 is refused, if you restricted the listener
- [ ] The Tanium sensor's `State` column reads `MITIGATED` or `PATCHED` (`PATCHED-RESTART-PENDING` means the home is patched but the instance still runs the old binary); `MITIGATED-UNTIL-RESTART` means the spfile still holds the XDB entry, and the note `spfile-not-checked` means the spfile (usually in ASM) couldn't be checked, so confirm it with `SHOW SPPARAMETER dispatchers`
- [ ] The database is booked for 19.33, 23.26.4 or the December 2026 CSPU; legacy versions are on the migration list

Repeat the listener check after the next restart: an spfile still holding the old value would put the path back. The sensor flags this case as `reverts-on-restart` before it happens.

Sources: [Xint](https://www.oracle24shell.com/), [Tenable FAQ](https://securityboulevard.com/2026/12/oracle24shell-cve-2026-127507-frequently-asked-questions-about-remote-code-execution-vulnerability-in-oracle-database/), [DBAInsight](https://dbainsight.com/2026/12/oracle24shell-oracle-database-vulnerability/), [SOCRadar](https://socradar.io/blog/oracle24shell-cve-2026-127507/).
