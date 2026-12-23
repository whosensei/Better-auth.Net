"""Aggregate AuthFlowBenchmark JSON as CSV. Pass the JSON path as the only argument."""
import csv
import json
import math
import statistics
import sys
from collections import defaultdict

counts = ("Selects", "Mixed", "Writes", "Redis", "Hits")
pairs = {
    "oauth-total": ("oauth-start", "oauth-complete"),
    "oidc-total": ("oidc-start", "oidc-complete"),
    "mfa-total": ("mfa-login", "totp-verify"),
}


def summarize(samples):
    groups = defaultdict(dict)
    for row in samples:
        key = row["Flow"], row["Profile"]
        if row["Round"] in groups[key]:
            raise ValueError(f"Duplicate round for {key}")
        groups[key][row["Round"]] = row

    # Combine requests within each round before computing percentiles.
    suite = [f for f, p in groups if p == "sql" and f != "activity" and not f.endswith("-x8")]
    for profile in {p for _, p in groups}:
        for name, flows in {**pairs, "suite-total": suite}.items():
            if not flows or not all((f, profile) in groups for f in flows):
                continue
            for i in groups[flows[0], profile]:
                rows = [groups[f, profile][i] for f in flows]
                groups[name, profile][i] = {
                    **{k: sum(r[k] for r in rows) for k in counts},
                    "Milliseconds": [sum(r["Milliseconds"][0] for r in rows)],
                }

    for (flow, profile), rounds in sorted(groups.items()):
        times = sorted(t for row in rounds.values() for t in row["Milliseconds"])
        n = len(times)
        totals = [sum(row[k] for row in rounds.values()) for k in counts]
        yield [flow, profile, n, f"{statistics.median(times):.2f}",
               f"{times[math.ceil(0.95 * n) - 1]:.2f}",
               *(f"{value / n:.3f}" for value in [sum(totals[:3]), *totals])]


if __name__ == "__main__":
    with open(sys.argv[1], encoding="utf-8") as source:
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(["flow", "profile", "n", "p50_ms", "p95_ms", "sql_commands",
                         "selects", "mixed", "writes_other", "redis_operations", "redis_hits"])
        writer.writerows(summarize(json.load(source)))
