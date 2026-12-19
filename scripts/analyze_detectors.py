"""Read accepted CTU facts once and produce aggregate detector tables offline."""
import csv
from dataclasses import replace
from itertools import combinations
from math import floor
from statistics import mean
from typing import Iterable

import psycopg
from psycopg.rows import dict_row

from dns_security_analytics.analysis.ctu import MARKER, ROOT, ctu_settings, inputs, read_environment
from dns_security_analytics.detection.config import load_config
from dns_security_analytics.detection.rules import evaluate_window

OUT = ROOT / "docs/detector_tables"
CONFIG = load_config()
TYPES = [rule.alert_type for rule in CONFIG.rules]
GRID = {
    "query_count": (15, 25, 30),
    "unique_domain_count": (15, 25, 30),
    "nxdomain_ratio": (0.4, 0.6, 0.7),
    "avg_entropy": (3.9, 3.95, 4.05, 4.1),
    "avg_domain_length": (50, 55, 65, 70),
}


def snapshot() -> list[dict]:
    sources = inputs()
    env = read_environment(ROOT / ".env.ctu")
    settings = ctu_settings(env)
    if env["SUPERSET_ANALYTICS_USER"] != "dns_ctu_reader":
        raise ValueError("Expected dedicated CTU reader")
    settings.update(user=env["SUPERSET_ANALYTICS_USER"], password=env["SUPERSET_ANALYTICS_PASSWORD"],
                    options="-c timezone=UTC -c default_transaction_read_only=on")
    with psycopg.connect(**settings, connect_timeout=10, row_factory=dict_row) as db:
        db.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        db.read_only = True
        identity = db.execute("""SELECT current_user AS role, current_database() AS db,
            current_setting('transaction_read_only') AS ro,
            shobj_description(oid,'pg_database') AS marker
            FROM pg_database WHERE datname=current_database()""").fetchone()
        if identity != dict(role="dns_ctu_reader", db="dns_ctu", ro="on",
                            marker=MARKER):
            raise ValueError("Unexpected database or transaction identity")
        print(identity)
        provenance = db.execute("""SELECT capture,source_sha256,pcap_sha256,count(*) AS n,
            count(DISTINCT source_line) AS lines,min(source_line) AS first,max(source_line) AS last
            FROM reporting.vw_dns_event_analysis GROUP BY 1,2,3 ORDER BY 1""").fetchall()
        expected = []
        for capture, item in sorted(sources.items()):
            n = item["events_expected"]
            expected.append(dict(capture=capture, source_sha256=item["source_sha256"],
                                 pcap_sha256=item["pcap_sha256"], n=n, lines=n, first=1, last=n))
        if provenance != expected:
            raise ValueError("Source hashes or line identities differ")
        counts = db.execute("""SELECT (SELECT count(*) FROM public.dns_events) AS events,
            (SELECT count(*) FROM public.dns_event_features) AS lexical,
            (SELECT count(*) FROM public.dns_window_features) AS windows,
            count(*) AS records, count(DISTINCT (source_ip,window_start)) AS alerting,
            bool_and(config_sha256=%s) AS config_matches FROM public.dns_alerts""",
                            (CONFIG.sha256,)).fetchone()
        print(counts, CONFIG.sha256)
        rows = db.execute("""SELECT * FROM reporting.vw_dns_window_analysis
                             ORDER BY capture,source_ip,window_start""").fetchall()
        for source in db.execute("""SELECT e.capture,e.source_ip,count(*) AS events,
                count(f.dns_event_id) AS lexical FROM reporting.vw_dns_event_analysis e
                LEFT JOIN public.dns_event_features f ON f.dns_event_id=e.event_id
                GROUP BY 1,2 ORDER BY 1,2"""):
            volume = sum(r["query_count"] for r in rows if r["capture"] == source["capture"]
                         and r["source_ip"] == source["source_ip"])
            if not volume == source["events"] == source["lexical"]:
                raise ValueError("Per-source feature coverage mismatch")
            print(source)
        for r in rows:
            actual = sorted(r["alert_types"])
            if (r["capture_count"] != 1 or r["alert_count"] != len(actual) or
                    actual != sorted(a.alert_type for a in evaluate_window(r, CONFIG))):
                raise ValueError("Mixed provenance or detector mismatch")
        total = sum(x["n"] for x in expected)
        if not (total == counts["events"] == counts["lexical"] == sum(r["query_count"] for r in rows)
                and counts["windows"] == len(rows) == len({key(r) for r in rows})
                and counts["records"] == sum(r["alert_count"] for r in rows)
                and counts["alerting"] == sum(bool(r["alert_types"]) for r in rows)
                and counts["config_matches"]):
            raise ValueError("Inconsistent fact counts or rule configuration")
        for row in db.execute("""SELECT w.window_start, e.query_type_name, count(*) AS events
                FROM reporting.vw_dns_event_analysis e JOIN reporting.vw_dns_window_analysis w
                USING(source_ip,window_start) WHERE 'HIGH_DNS_FREQUENCY'=ANY(w.alert_types)
                GROUP BY 1,2 ORDER BY 1,2"""):
            print(row)
        db.rollback()
    return rows


def key(row: dict) -> tuple:
    return row["source_ip"], row["window_start"]


def save(name: str, columns: list[str], records: Iterable[tuple]) -> None:
    with (OUT / f"{name}.csv").open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(columns)
        writer.writerows(records)


def percentile(values: list[float], p: float) -> float:
    index = (len(values) - 1) * p
    i = floor(index)
    return values[i] + (index - i) * (values[min(i + 1, len(values) - 1)] - values[i])


def analyze(rows: list[dict]) -> None:
    OUT.mkdir(exist_ok=True)
    totals, pairs, stats, changes, gates = [], [], [], [], []
    for capture in ("normal", "malware"):
        group = [r for r in rows if r["capture"] == capture]
        for ip in sorted({r["source_ip"] for r in group}):
            source = [r for r in group if r["source_ip"] == ip]
            totals.append((capture, ip, sum(r["query_count"] for r in source), len(source),
                           sum(r["alert_count"] for r in source),
                           *(sum(r["alert_count"] == n for r in source) for n in (0, 1)),
                           sum(r["alert_count"] > 1 for r in source),
                           sum(r["alert_count"] > 0 for r in source),
                           *(sum(t in r["alert_types"] for r in source) for t in TYPES)))
        sets = {t: {key(r) for r in group if t in r["alert_types"]} for t in TYPES}
        for rule in CONFIG.rules:
            remaining = group
            for metric, threshold in sorted(rule.conditions, key=lambda item: list(GRID).index(item[0])):
                passed = {key(r) for r in group if r[metric] is not None and r[metric] >= threshold}
                remaining = [r for r in remaining if key(r) in passed]
                gates.append((capture, rule.alert_type, metric, threshold, len(passed), len(remaining)))
        for a, b in combinations(TYPES, 2):
            pairs.append((capture, a, b, len(sets[a] & sets[b])))
        for label, keys in {"all": {key(r) for r in group}, **sets}.items():
            for metric in GRID:
                values = sorted(r[metric] for r in group if key(r) in keys and r[metric] is not None)
                if values:
                    stats.append((capture, label, metric, len(values), round(mean(values), 6),
                                  *(round(percentile(values, p), 6) for p in (0, .25, .5, .75, .95, 1))))
        for rule in CONFIG.rules:
            name = rule.alert_type
            base = sets[name]
            others = set().union(*(keys for t, keys in sets.items() if t != name))
            for metric, threshold in rule.conditions:
                alternatives = (80, 90, 110, 120) if name == "HIGH_DNS_FREQUENCY" else GRID[metric]
                for value in sorted((*alternatives, threshold)):
                    conditions = tuple((m, value if m == metric else v) for m, v in rule.conditions)
                    trial = replace(CONFIG, rules=(replace(rule, conditions=conditions),))
                    active = {key(r) for r in group if evaluate_window(r, trial)}
                    changes.append((capture, name, metric, threshold, value, len(base), len(active),
                                    len(active) - len(base), len(others | active)))
    save("sources", ["capture", "source_ip", "events", "windows", "records", "none", "single",
                     "multiple", "alerting", *TYPES], totals)
    save("intersections", ["capture", "first", "second", "shared_windows"], pairs)
    save("gates", ["capture", "rule", "metric", "threshold", "alone", "cumulative"], gates)
    save("features", ["capture", "subset", "metric", "n", "mean", "min", "p25", "median", "p75",
                      "p95", "max"], stats)
    save("sensitivity", ["capture", "rule", "metric", "baseline_threshold", "trial_threshold",
                         "persisted", "trial", "delta", "trial_unique_any_rule"], changes)


if __name__ == "__main__":
    analyze(snapshot())
