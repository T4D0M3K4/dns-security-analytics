# Windows PowerShell setup

Open the Windows repository folder in a local VS Code window (`code .`). Use a PowerShell 7 terminal in the repository root. Python, Git, the virtual environment, inputs and reports live on Windows. Docker Desktop runs Linux containers and manages the separate postgres_data, superset_metadata_data and superset_home volumes under dns-ctu. Its internal WSL2 backend needs no Ubuntu terminal. Keep the private environment file with your backups.

## Normal startup on the migrated machine

Use these commands with the retained reference logs. Stop on any error. Start Docker Desktop first if necessary.

```powershell
docker desktop start
docker info --format '{{.OSType}}'
$py = '.\.venv\Scripts\python.exe'
$dc = @('compose','--env-file','.env.ctu','-p','dns-ctu','-f','compose.yaml')
docker @dc config --quiet
docker @dc up -d --wait postgres
& $py -m dns_security_analytics.analysis.ctu --env-file .env.ctu
docker @dc up -d --no-build superset
docker @dc ps
Invoke-RestMethod http://localhost:8089/health
```

Wait for health before login. The runner checks the Docker cluster, Git HEAD, both PCAP and log identities, and minute collisions. It runs twice and compares persisted rows. For a locally generated extraction always append `--extraction data/processed/ctu/extraction.json` to the runner and isolated test commands. Do not switch extractions on a populated cluster.

## Prerequisites and first setup

Use Python 3.11 or newer, Git for Windows, Docker Desktop with Linux containers and Compose, and curl.exe for optional downloads. Check several GB free. Keep the $dc and $py definitions above for all sections.

```powershell
[Environment]::OSVersion.Version
$PSVersionTable.PSVersion
py -0p
git --version
code --version
docker compose version
docker info --format '{{.OSType}}'
Get-PSDrive C
Get-NetTCPConnection -State Listen | Where-Object LocalPort -in 55434,8089
docker ps -a
docker volume ls
git status -sb
```

Only create a new environment if missing. Activation is optional. Select the same interpreter in VS Code if the Python extension is installed.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
& $py -m pip install -e '.[dev]'
& $py -c "import psycopg, dns_security_analytics.analysis.ctu"
& $py -m pytest -q
```

For existing volumes restore their matching private .env.ctu. Never use demo credentials. **Only on a new installation with no existing CTU volumes**, generate secrets once with the following command. It refuses to overwrite a file.

```powershell
& $py scripts/windows_ctu.py configure
docker @dc config --quiet
```

## Locate and verify inputs

```powershell
$roots = @('.\data','C:\Projects\dns-security-data','C:\Projects\dns-security-analytics') | Where-Object { Test-Path $_ }
Get-ChildItem -Path $roots -Recurse -File -Include *.pcap,dns.log,*extraction*.json,*provenance*.json,*manifest*.json | Get-FileHash | Format-List
Get-Content docs/public_datasets/provenance.json,docs/public_datasets/extraction.json
```

Copy matching files byte-for-byte to the relative destinations below. The migrated logs came from the same relative paths under `\\wsl.localhost\Ubuntu\home\ubuntu\zkip_projekat`. Both copies were verified. Only Windows paths are needed now.

| Input | Windows repository path | Verified SHA-256 |
|---|---|---|
| Normal PCAP | data/raw/pcap/public/normal/2015-03-24_capture1-only-dns.pcap | `7fbefbe1a18867bc683f59890cbc0124e5f6166e5aa13035fcf1ccf2f06f7ae4` |
| Malware PCAP | data/raw/pcap/public/malware/2014-02-07_capture-win3.pcap | `505f6e256381b3e427937c07ff6ab79cc5e07f205cded81324be07a29ca2db57` |
| Normal log | data/zeek/run-APT7omPL/dns.log | `ffc3324c06e278cd572bfa353245ce6943a0d1c56906e9f076f3efe8d1709adf` |
| Malware log | data/zeek/run-oldNald5/dns.log | `f62b954544f7abe2c45457839d66d5393dcd2edbb89f8cf9c41072fe01477f2a` |

Validate the retained pair with the committed extraction manifest. An export manifest cannot identify an extraction.

```powershell
& $py -c "from dns_security_analytics.analysis.ctu import inputs,source_identity; source_identity(); print(inputs())"
```

## Fresh installations only

If PCAPs are missing, use the allowlisted Stratosphere Laboratory CTU downloader. Preserve the existing download manifest on retries.

```powershell
New-Item -ItemType Directory -Force data/processed/ctu | Out-Null
$m = 'data/processed/ctu/download-provenance.json'
if (!(Test-Path $m)) { Copy-Item docs/public_datasets/provenance.json $m }
& $py -m dns_security_analytics.analysis.public_datasets download --manifest $m
```

If accepted logs are missing and the database is fresh, extract both captures together. The helper mirrors process_pcap.sh using the pinned image, offline networking, read-only PCAPs and separate output directories. It verifies the PCAP hashes and records the new log hashes. Never edit logs or combine runs. Preserve the malware 1970 timestamps.

```powershell
& $py scripts/windows_ctu.py extract
docker @dc up -d --wait postgres
& $py -m dns_security_analytics.analysis.ctu --env-file .env.ctu --extraction data/processed/ctu/extraction.json
```

With retained reference logs on a fresh database use the normal PostgreSQL and runner lines instead. After successful processing, provision reporting and Superset once. Compose runs superset-init automatically. Wait for health before importing. Import overwrites matching asset UUIDs. Skip it on a working installation.

```powershell
& $py scripts/windows_ctu.py reporting
docker @dc build superset-init
docker @dc up -d superset
Invoke-RestMethod http://localhost:8089/health
docker @dc run --rm --no-deps -v "$PWD/infra/superset:/app/dashboard-setup:ro" -v "$PWD/infra/superset/assets:/assets:ro" superset-init python /app/dashboard-setup/dashboard_assets.py import
```

## Verification and access

```powershell
& $py scripts/windows_ctu.py verify
(Get-Content data/processed/ctu/summary.json -Raw | ConvertFrom-Json).idempotent_rows
& $py scripts/test_isolated.py
docker @dc run --rm --no-deps -v "$PWD/infra/superset:/app/dashboard-setup:ro" superset-init python /app/dashboard-setup/dashboard_assets.py verify
docker @dc run --rm --no-deps superset-init python /app/project/verify.py
```

The isolated suite retains a separate test database per execution. Never export analytics credentials to pytest. Compare SQL totals with the [reference findings](../README.md). Inspect unexpected changes before proceeding. Capture membership follows source hash and line identity. Alert counts describe detector activation.

Use SUPERSET_ADMIN_USER and SUPERSET_ADMIN_PASSWORD from the private file at [Superset](http://localhost:8089). Verify 6 datasets and 21 charts across [Traffic](http://localhost:8089/superset/dashboard/dns-traffic-overview/), [Security](http://localhost:8089/superset/dashboard/dns-security-anomaly-analysis/) and [Comparison](http://localhost:8089/superset/dashboard/ctu-security-comparison/).

## Shutdown and troubleshooting

```powershell
docker @dc stop
```

- Keep all volumes. If another application owns 55434, resolve the conflict before startup. Keep the guarded endpoint unchanged. For a web conflict change only SUPERSET_PORT in .env.ctu and adjust browser URLs.
- For daemon errors start Desktop and confirm linux output. For mount errors allow Desktop access to the Windows project folder. Keep paths with spaces quoted.
- If activation is blocked, use $py directly. If Git is missing from the terminal, reopen VS Code after adding Git for Windows to PATH. Use a Git checkout with HEAD. The LF rules in .gitattributes protect the byte comparison and Linux entrypoints. Check `git ls-files --eol src infra/ctu` for w/lf. Investigate edits before correcting CRLF in older clones. Never normalize capture or log bytes.
- Clear unrelated PG*, CTU_* and SUPERSET_* overrides from the terminal environment. Avoid printing expanded Compose configuration. A new password file cannot unlock old volumes.
- For failed startup inspect `docker @dc logs --tail 60 superset-init superset` privately. Check reporting views and reader provisioning before importing assets. For registry mismatches recover the original pair and manifest. Never bypass the guard.
