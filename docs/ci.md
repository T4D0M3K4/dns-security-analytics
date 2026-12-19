# Continuous integration

[CI runs](https://github.com/T4D0M3K4/dns-security-analytics/actions/workflows/ci.yml) check changes on pushes to `main`, pull requests targeting `main`, and manual dispatch. Both jobs use GitHub-hosted Ubuntu 24.04 and Python 3.11, the minimum supported version. Each installs `.[dev]` from pyproject.toml. Only pip's cache is enabled.

## Coverage

The repository has one pytest suite. The counts below describe the current tests and are not pass criteria.

| Job | Command | Current result expected |
|---|---|---|
| Unit tests | `python -m pytest -q -ra` | 104 pass, 10 skip |
| PostgreSQL 17 integration | `python scripts/test_isolated.py --disposable -ra` | 7 pass, no skips |

The first job imports psycopg and the CTU runner, then uses full discovery under tests/. Leave RUN_DB_TESTS and RUN_CTU_TESTS unset. The suite reports each skip. Parsing, lexical calculations, rules, mocked download and cluster checks, dashboard definitions and sanitized asset checks run offline. No tests require a running Superset web server or a particular host OS.

Seven skips are covered in the second job. These include two ingestion tests, one lexical persistence test, three alert synchronization and constraint tests, and the window aggregation and refresh test. The invalid batch size test in the window module runs in the first job.

The disposable mode starts the same digest-pinned PostgreSQL 17 image as Compose with a fresh Docker-created database, random password, loopback-only dynamic port and in-memory data directory. It waits for TCP readiness, applies the existing migrations 001–005, and supplies POSTGRES_HOST, POSTGRES_PORT, POSTGRES_DB, POSTGRES_USER and POSTGRES_PASSWORD to the pytest subprocess with RUN_DB_TESTS=1 and RUN_CTU_TESTS=0. The fixtures use the core schema. Migration 006 requires real capture provenance and is outside this job. The wrapper stops only its own auto-removed container on success or failure. No test issues CREATE DATABASE or DROP DATABASE.

## Local checks

From the Windows repository root with the [project environment](windows_setup.md) installed, use PowerShell. Keep PG* overrides unset. Only the last command requires Docker Desktop running Linux containers.

```powershell
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install -e '.[dev]'
& $py -c "import psycopg, dns_security_analytics.analysis.ctu"
& $py -m pytest -q -ra
& $py scripts/test_isolated.py --disposable -ra
```

On Linux use `.venv/bin/python` for the same commands. A local checkout of the CTU inputs and .env.ctu are unnecessary for both jobs.

## Three local-only checks

Two tests in test_ctu.py compare stored events, timestamps and windows against the accepted PCAP hashes and Zeek logs. One test in test_ctu_reporting.py checks populated views, provenance and reader privileges. All three require RUN_CTU_TESTS and the guarded Docker cluster, including its private .env.ctu. The reporting test reads PostgreSQL directly and needs the configured reader. Hosted CI never downloads captures, starts Zeek or imports dashboards.

For full local verification follow the [reproduction guide](reproduction_guide.md) or Windows guide. On an already provisioned reference installation run `python scripts/test_isolated.py -ra` in the activated environment. For a fresh extraction also pass `--extraction data/processed/ctu/extraction.json`. This original mode creates and retains a separate test database in the guarded cluster and runs all 114 tests, including read-only CTU checks. It is separate from routine CI.

## Troubleshooting and changes

Open **Actions → CI**, select the run and failed job, then expand the failing step. Check the printed Python version, pip errors, Docker health, pytest traceback and short summary. A failing pytest process fails its job. Review unexpected skips even on a successful run.

New offline tests are discovered automatically. For new PostgreSQL fixtures use the existing RUN_DB_TESTS gate and include the module or node in the disposable selection in scripts/test_isolated.py. Check the skip list against the integration results. Keep the PostgreSQL digest aligned with compose.yaml. Verify action release SHAs before updates. Preserve read-only token permissions, disabled checkout credentials and unprivileged pull_request events. Keep private inputs, credentials and database state out of caches and artifacts.
