"""Run mutating integration tests in a new database, never in analytical data.

Run from the repository root with the editable package installed. The temporary
database is retained for diagnosis unless --disposable is used.
"""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
from uuid import uuid4

import psycopg
from psycopg import sql

from dns_security_analytics.analysis.ctu import ROOT, ctu_settings, guard, read_environment


def migrate(connection: psycopg.Connection) -> None:
    # Generic fixtures use the core schema, without CTU registry constraints.
    for path in sorted((ROOT / "sql/init").glob("*.sql")):
        if not path.name.startswith("006"):
            connection.execute(path.read_text())


def disposable(pytest_args: list[str]) -> int:
    """Create a single-use Docker PostgreSQL instance without CTU settings."""
    if any(key.startswith("PG") for key in os.environ):
        raise ValueError("Unset PG* overrides before running isolated tests")
    env = {**os.environ, "POSTGRES_HOST": "127.0.0.1", "POSTGRES_USER": "fixture_owner",
           "POSTGRES_DB": "fixture_tests", "POSTGRES_PASSWORD": secrets.token_hex(32),
           "RUN_DB_TESTS": "1", "RUN_CTU_TESTS": "0"}
    image = "postgres:17@sha256:3b0cda93be7c8dba2ed484d19393d93845dc3dafb88973e248ba8e6d99d784e1"
    container = subprocess.check_output([
        "docker", "run", "--detach", "--rm", "--tmpfs", "/var/lib/postgresql/data",
        "--publish", "127.0.0.1::5432", "-e", "POSTGRES_USER", "-e", "POSTGRES_DB",
        "-e", "POSTGRES_PASSWORD", "--health-cmd",
        "pg_isready -h 127.0.0.1 -U fixture_owner -d fixture_tests",
        "--health-interval", "2s", "--health-timeout", "3s", "--health-retries", "20", image,
    ], env=env, text=True).strip()
    try:
        for _ in range(60):
            health = subprocess.check_output(
                ["docker", "inspect", "--format", "{{.State.Health.Status}}", container], text=True
            ).strip()
            if health == "healthy":
                break
            time.sleep(1)
        else:
            raise TimeoutError("Disposable PostgreSQL failed its health check")
        address = subprocess.check_output(["docker", "port", container, "5432/tcp"], text=True)
        host, port = address.strip().rsplit(":", 1)
        if host != env["POSTGRES_HOST"] or not port.isdigit() or port == "55434":
            raise ValueError("Unexpected disposable PostgreSQL binding")
        env["POSTGRES_PORT"] = port
        with psycopg.connect(host=host, port=int(port), dbname=env["POSTGRES_DB"],
                             user=env["POSTGRES_USER"], password=env["POSTGRES_PASSWORD"],
                             autocommit=True, connect_timeout=10) as connection:
            migrate(connection)
        return subprocess.run([
            sys.executable, "-m", "pytest", "-q", "tests/test_detection_integration.py",
            "tests/test_features_integration.py", "tests/test_ingestion_integration.py",
            "tests/test_window_features.py::test_windows_metrics_boundaries_and_refresh",
            *pytest_args,
        ], cwd=ROOT, env=env).returncode
    finally:
        subprocess.run(["docker", "stop", container], check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable", action="store_true", help="Run generic database tests in temporary Docker PostgreSQL")
    parser.add_argument("--extraction", type=Path, default=ROOT / "docs/public_datasets/extraction.json",
                        help="Accepted CTU extraction manifest for the read-only checks")
    args, pytest_args = parser.parse_known_args()
    if args.disposable:
        return disposable(pytest_args)
    if not args.extraction.is_file():
        parser.error("Extraction manifest does not exist")
    settings = ctu_settings(read_environment(ROOT / ".env.ctu"))
    guard(settings, ROOT / ".env.ctu")
    name = "dns_ctu_tests_" + uuid4().hex[:10]
    with psycopg.connect(**settings, autocommit=True) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    with psycopg.connect(**{**settings, "dbname": name}, autocommit=True) as c:
        migrate(c)
    env = {**os.environ, "POSTGRES_HOST": settings["host"], "POSTGRES_PORT": settings["port"],
           "POSTGRES_DB": name, "POSTGRES_USER": settings["user"],
           "POSTGRES_PASSWORD": settings["password"], "RUN_DB_TESTS": "1", "RUN_CTU_TESTS": "1",
           "CTU_EXTRACTION": str(args.extraction.resolve())}
    print("Isolated integration database (retained):", name, flush=True)
    return subprocess.run([sys.executable, "-m", "pytest", "-q", *pytest_args], cwd=ROOT, env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
