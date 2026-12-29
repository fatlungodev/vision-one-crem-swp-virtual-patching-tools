# Scheduling unattended runs

`crem_ips_report.py --all-cves --apply --yes` assigns IPS rules without asking. Without `--yes` the
tool refuses to write when there is no interactive terminal. Drop `--apply --yes` to schedule
a **report-only** run instead (recommended while you are still building trust in the results).

Read this before scheduling a run that writes:

- Unattended runs add rules to production computers. In Prevent mode new rules enforce immediately.
  Consider `--rules recommended` at first and review the CSV and log after each run.
- The tool exits 0 even if some computers fail. Check the `apply_result` column in the CSV and the log.
- Every applying run saves `reports/crem_ips_before_<time>.json` (used by `--rollback`). These files are
  never deleted automatically, so clean them up yourself.
- Logs and reports older than `--retention-days` (default 30) are removed at start-up. Files you redirect
  yourself (`cron.out`, `task.out`) are not managed.
- API keys expire. An expired key makes scheduled runs fail quietly, so watch the log.
- The machine must be on and online at run time.

Use the same variables everywhere:

| Variable | Value |
| --- | --- |
| `TMV1_TOKEN` | Vision One API key |
| `TMV1_BASE` | Vision One API URL for your region, e.g. `https://api.sg.xdr.trendmicro.com` |
| `SWP_API_KEY` | SWP API key (write access to apply) |
| `SWP_BASE` | e.g. `https://workload.sg-1.cloudone.trendmicro.com/api` |
| `SWP_AUTH` | `legacy` for legacy SWP keys, otherwise omit |

Keep the secrets in a file readable only by the account that runs the job, and never commit it
(`.env` and `*.env` are in `.gitignore`).

---

## macOS (cron)

1. Put the keys in `~/crem_ips/.env`, then `chmod 600 ~/crem_ips/.env`:

   ```bash
   export TMV1_TOKEN='...'
   export TMV1_BASE='https://api.sg.xdr.trendmicro.com'
   export SWP_API_KEY='...'
   export SWP_BASE='https://workload.sg-1.cloudone.trendmicro.com/api'
   export SWP_AUTH=legacy
   ```

2. Create `~/crem_ips/run.sh`, then `chmod +x ~/crem_ips/run.sh`:

   ```bash
   #!/bin/zsh
   set -e
   cd ~/crem_ips
   source .venv/bin/activate
   source ~/crem_ips/.env
   python3 crem_ips_report.py --all-cves --apply --yes --out-dir ~/crem_ips/reports --log-dir ~/crem_ips/logs
   ```

3. `crontab -e`, daily at 03:15:

   ```
   15 3 * * * /bin/zsh $HOME/crem_ips/run.sh >> $HOME/crem_ips/logs/cron.out 2>&1
   ```

Notes: the Mac must be awake at 03:15 or cron will not run. `launchd` can run a missed job on wake
(use a `StartCalendarInterval` in a LaunchAgent plist that calls `run.sh`). On recent macOS versions
cron may need Full Disk Access (System Settings > Privacy & Security) to read files in protected folders.
Create `~/crem_ips/logs` before the first run so the `cron.out` redirect works.

---

## Linux

### Option A: cron

1. Env file `/opt/crem_ips/.env` (`chmod 600`, owned by the service account):

   ```bash
   export TMV1_TOKEN='...'
   export TMV1_BASE='https://api.sg.xdr.trendmicro.com'
   export SWP_API_KEY='...'
   export SWP_BASE='https://workload.sg-1.cloudone.trendmicro.com/api'
   export SWP_AUTH=legacy
   ```

2. `/opt/crem_ips/run.sh` (`chmod +x`):

   ```bash
   #!/bin/bash
   set -euo pipefail
   cd /opt/crem_ips
   mkdir -p logs reports
   source .venv/bin/activate
   source /opt/crem_ips/.env
   python3 crem_ips_report.py --all-cves --apply --yes \
     --out-dir /opt/crem_ips/reports --log-dir /opt/crem_ips/logs
   ```

3. `crontab -e` as the service account, daily at 03:15:

   ```
   15 3 * * * /opt/crem_ips/run.sh >> /opt/crem_ips/logs/cron.out 2>&1
   ```

### Option B: systemd timer

`/etc/systemd/system/crem-ips.service`:

```ini
[Unit]
Description=CREM to SWP IPS rule sync
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=crem
WorkingDirectory=/opt/crem_ips
EnvironmentFile=/opt/crem_ips/crem_ips.env
ExecStart=/opt/crem_ips/.venv/bin/python crem_ips_report.py --all-cves --apply --yes --out-dir /opt/crem_ips/reports --log-dir /opt/crem_ips/logs
```

`/opt/crem_ips/crem_ips.env` (`chmod 600`; systemd format, no `export`):

```
TMV1_TOKEN=...
TMV1_BASE=https://api.sg.xdr.trendmicro.com
SWP_API_KEY=...
SWP_BASE=https://workload.sg-1.cloudone.trendmicro.com/api
SWP_AUTH=legacy
```

`/etc/systemd/system/crem-ips.timer`:

```ini
[Unit]
Description=Run CREM to SWP IPS rule sync daily

[Timer]
OnCalendar=*-*-* 03:15:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable and check:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now crem-ips.timer
systemctl list-timers crem-ips.timer
sudo systemctl start crem-ips.service      # run once now
journalctl -u crem-ips.service -n 50       # output of the last run
```

`Persistent=true` runs a missed job after the machine was off at 03:15.

---

## Windows (Task Scheduler)

Example layout: the tool in `C:\crem_ips`, with a virtual environment in `C:\crem_ips\.venv`
(`py -3 -m venv .venv` then `.\.venv\Scripts\pip install requests`).

1. Env file `C:\crem_ips\.env.ps1`:

   ```powershell
   $env:TMV1_TOKEN   = '...'
   $env:TMV1_BASE    = 'https://api.sg.xdr.trendmicro.com'
   $env:SWP_API_KEY  = '...'
   $env:SWP_BASE     = 'https://workload.sg-1.cloudone.trendmicro.com/api'
   $env:SWP_AUTH     = 'legacy'
   ```

   Restrict it to your account:

   ```powershell
   icacls C:\crem_ips\.env.ps1 /inheritance:r /grant:r "$($env:USERNAME):(R)"
   ```

2. `C:\crem_ips\run.ps1`:

   ```powershell
   $ErrorActionPreference = 'Stop'
   Set-Location C:\crem_ips
   New-Item -ItemType Directory -Force -Path logs, reports | Out-Null
   . .\.env.ps1
   & .\.venv\Scripts\python.exe crem_ips_report.py --all-cves --apply --yes `
       --out-dir C:\crem_ips\reports --log-dir C:\crem_ips\logs *>> C:\crem_ips\logs\task.out
   ```

3. Register the task, daily at 03:15 (run in an elevated or normal PowerShell as the account that owns the files):

   ```powershell
   $action    = New-ScheduledTaskAction -Execute 'powershell.exe' `
                  -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\crem_ips\run.ps1"'
   $trigger   = New-ScheduledTaskTrigger -Daily -At 3:15am
   $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)
   $principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType S4U
   Register-ScheduledTask -TaskName 'CREM-SWP-IPS' -Action $action -Trigger $trigger `
                          -Settings $settings -Principal $principal
   ```

   - `-LogonType S4U` runs the task whether or not you are logged on, without storing your password.
     Use `-LogonType Interactive` if you want it to run only while you are logged on.
   - `-StartWhenAvailable` runs a missed job once the machine is back.

   Run it once now and read the result:

   ```powershell
   Start-ScheduledTask -TaskName 'CREM-SWP-IPS'
   Get-ScheduledTaskInfo -TaskName 'CREM-SWP-IPS'     # LastTaskResult 0 = the script launched OK
   Get-Content C:\crem_ips\logs\task.out -Tail 30
   ```

   `LastTaskResult` only tells you PowerShell finished. Per-computer failures are in the CSV and log.

Remove the task with `Unregister-ScheduledTask -TaskName 'CREM-SWP-IPS' -Confirm:$false`.

On Windows, the `chmod 600` the tool applies to its own reports and logs has little effect; rely on
folder permissions for `C:\crem_ips`.
