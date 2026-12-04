"""Offline Local CI/CD Webhook & Release Gate Simulator."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]


def run_gate(
    api_url: str,
    host: str,
    sarif_path: Path,
    trivy_path: Path,
) -> int:
    base = api_url.rstrip("/")
    with httpx.Client(timeout=15.0) as client:
        # Ensure target asset exists as public/critical for accurate CI/CD scoring
        existing = client.get(f"{base}/api/assets")
        existing.raise_for_status()
        hosts = {a["host"] for a in existing.json()}
        if host not in hosts:
            resp = client.post(
                f"{base}/api/assets",
                json={
                    "host": host,
                    "name": f"{host} (CI/CD Target)",
                    "exposure": "public",
                    "criticality": "critical",
                },
            )
            resp.raise_for_status()

        for tool, path in [("sarif", sarif_path), ("trivy", trivy_path)]:
            if not path.exists():
                print(f"[ERROR] Scan file not found: {path}", file=sys.stderr)
                return 2
            with path.open("rb") as fh:
                r = client.post(
                    f"{base}/api/ingest",
                    params={"tool": tool, "host": host},
                    files={"file": (path.name, fh, "application/json")},
                )
            r.raise_for_status()
            data = r.json()
            print(
                f"[INGEST] tool={tool} host={host} -> "
                f"raw={data['raw_alert_count']} new={data['new_unique_count']} "
                f"merged={data['merged_duplicate_count']} suppressed={data['suppressed_count']}"
            )

        gate_resp = client.get(
            f"{base}/api/vulnerabilities",
            params={"ssvc_decision": "Act", "host": host},
        )
        gate_resp.raise_for_status()
        act_items = gate_resp.json()
        active_blockers = [
            v
            for v in act_items
            if v.get("status") not in ("Fixed", "False Positive")
        ]

        if active_blockers:
            print(
                f"\n[RELEASE GATE: BLOCKED] {len(active_blockers)} active SSVC 'Act' finding(s) on '{host}':"
            )
            for item in active_blockers:
                print(
                    f"  - [{item['severity']}] {item['title']} "
                    f"(cve={item.get('cve_id') or '-'}, risk={item['risk_score']}, status={item['status']})"
                )
            return 1

        print(f"\n[RELEASE GATE: PASSED] 0 active SSVC 'Act' findings on '{host}'.")
        return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulate CI/CD Security Release Gate.")
    parser.add_argument("--api-url", default="http://localhost:8000")
    parser.add_argument("--host", default="payment-api")
    parser.add_argument(
        "--sarif",
        type=Path,
        default=REPO_ROOT / "sample_scans" / "semgrep_report.sarif",
    )
    parser.add_argument(
        "--trivy",
        type=Path,
        default=REPO_ROOT / "sample_scans" / "trivy_report.json",
    )
    args = parser.parse_args()
    sys.exit(run_gate(args.api_url, args.host, args.sarif, args.trivy))


if __name__ == "__main__":
    main()
