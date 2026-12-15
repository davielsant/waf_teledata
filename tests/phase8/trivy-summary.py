#!/usr/bin/env python3
"""Summarises Trivy JSON reports (one per image) for the Phase 8 evidence.

    python3 trivy-summary.py final-*.json
"""
import collections, json, sys

total = collections.Counter()
for path in sorted(sys.argv[1:]):
    with open(path) as f:
        doc = json.load(f)
    counts, high = collections.Counter(), []
    for result in doc.get("Results", []):
        for v in result.get("Vulnerabilities") or []:
            counts[v["Severity"]] += 1
            total[v["Severity"]] += 1
            if v["Severity"] in ("CRITICAL", "HIGH"):
                high.append(f'    {v["Severity"]} {v["VulnerabilityID"]} {v["PkgName"]} {v.get("InstalledVersion")} '
                            f'fixed in: {v.get("FixedVersion") or "none"} ({result["Target"]})')
    name = doc.get("ArtifactName", path)
    print(f"{name:32} " + " ".join(f"{s}={counts[s]}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")))
    print("\n".join(high)) if high else None
print("TOTAL " + " ".join(f"{s}={total[s]}" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")))
sys.exit(1 if total["CRITICAL"] else 0)
