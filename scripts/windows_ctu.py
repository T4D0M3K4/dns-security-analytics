"""PowerShell entry points for host steps that otherwise require Bash."""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

from dns_security_analytics.analysis import ctu

ENV = Path(".env.ctu")
OUTPUT = Path("data/processed/ctu/extraction.json")


def configure() -> None:
    template = Path(".env.example").read_text()
    with ENV.open("x", encoding="utf-8", newline="\n") as stream:
        for line in template.splitlines():
            if line.endswith("="):
                line += "ctu_admin" if line == "SUPERSET_ADMIN_USER=" else secrets.token_hex(32)
            print(line, file=stream)


def extract() -> None:
    if OUTPUT.exists():
        raise FileExistsError("Reuse the existing extraction manifest")
    reference = Path("docs/public_datasets")
    doc = json.loads((reference / "extraction.json").read_text())
    provenance = json.loads((reference / "provenance.json").read_text())
    hashes = {f["path"]: f["sha256"] for f in provenance["files"]}
    doc["processing_script"] = "scripts/windows_ctu.py extract"
    root = Path("data/zeek")
    root.mkdir(parents=True, exist_ok=True)
    for name in ctu.CAPTURES:
        item = doc["datasets"][name]
        source = Path(item["pcap"]).resolve(strict=True)
        if not source.is_relative_to(ctu.ROOT / "data/raw/pcap") or ctu.sha256(source) != hashes[item["pcap"]]:
            raise ValueError(f"Unexpected PCAP for {name}")
        item["pcap_sha256"] = hashes[item["pcap"]]
        directory = Path(tempfile.mkdtemp(prefix="run-", dir=root)).resolve()
        print(directory, flush=True)
        subprocess.run([
            "docker", "run", "--rm", "--network", "none",
            "--mount", f"type=bind,source={source},target=/input/capture.pcap,readonly",
            "--mount", f"type=bind,source={directory},target=/output",
            "--workdir", "/output", doc["zeek_image"], "zeek", "-r",
            "/input/capture.pcap", "LogAscii::use_json=T",
        ], check=True)
        log = directory / "dns.log"
        if not log.stat().st_size:
            raise ValueError(f"Empty log for {name}")
        item["zeek_output_directory"] = directory.relative_to(ctu.ROOT).as_posix()
        item["dns_log_sha256"] = ctu.sha256(log)
        # Packet measurements belong to the reference extraction.
        item.pop("packets_received_by_zeek", None)
    doc.pop("packets_method", None)
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("x", encoding="utf-8") as stream:
        json.dump(doc, stream, indent=2)
    print(ctu.inputs(OUTPUT))


def sql(reporting: bool) -> None:
    values = ctu.read_environment(ENV)
    ctu.guard(ctu.ctu_settings(values), ENV)
    cmd = ["docker", "compose", "--env-file", str(ENV), "-p", "dns-ctu",
           "-f", "compose.yaml", "exec", "-T"]
    env = os.environ.copy()
    files = ["scripts/verify_ctu.sql"]
    if reporting:
        for key in ("SUPERSET_ANALYTICS_USER", "SUPERSET_ANALYTICS_PASSWORD"):
            env[key] = values[key]
            cmd.extend(["-e", key])
        files = ["sql/reporting/001_ctu_views.sql", "sql/superset/configure_reader.sql"]
    for filename in files:
        subprocess.run([*cmd, "postgres", "psql", "-X", "-v", "ON_ERROR_STOP=1",
                        "-U", values["CTU_USER"], "-d", values["CTU_DB"]],
                       input=Path(filename).read_bytes(), env=env, check=True)


if __name__ == "__main__":
    os.chdir(ctu.ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["configure", "extract", "reporting", "verify"])
    action = parser.parse_args().action
    if action == "configure":
        configure()
    elif action == "extract":
        extract()
    else:
        sql(action == "reporting")
