"""Run the verification loop overnight and record every pass.

Each cycle runs the full test suite and the held-out evaluation, then appends a
record to reports/nightly/history.jsonl. The loop stops after --runs cycles, or
after --hours of wall time, whichever comes first. A cycle is recorded as failed
when the suite exits non-zero or the held-out detection drops below its floor.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "reports" / "nightly"
RECALL_FLOOR = 0.90
SPECIFICITY_FLOOR = 0.90


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_suite() -> dict:
    started = time.time()
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True,
    )
    tail = [line for line in proc.stdout.strip().splitlines() if line.strip()][-3:]
    return {"step": "pytest", "exit_code": proc.returncode, "seconds": round(time.time() - started, 1),
            "summary": tail}


def run_heldout() -> dict:
    started = time.time()
    script = (
        "import json, pandas as pd\n"
        "from static_analysis.pattern_rules import tag_categories\n"
        "d = pd.read_csv('datasets/testing/heldout_contracts.csv')\n"
        "tp = fn = tn = fp = 0\n"
        "for _, r in d.iterrows():\n"
        "    tags = {t['category'] for t in tag_categories(open(r['source_path']).read()) if t['confidence'] >= 0.6}\n"
        "    if r['label'] == 1:\n"
        "        tp += r['vulnerability_category'] in tags; fn += r['vulnerability_category'] not in tags\n"
        "    else:\n"
        "        tn += not tags; fp += bool(tags)\n"
        "print(json.dumps({'rows': len(d), 'recall': tp / max(tp + fn, 1),"
        " 'specificity': tn / max(tn + fp, 1), 'tp': tp, 'fn': fn, 'tn': tn, 'fp': fp}))\n"
    )
    proc = subprocess.run([sys.executable, "-c", script], cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        return {"step": "heldout", "exit_code": proc.returncode, "seconds": round(time.time() - started, 1),
                "error": proc.stderr.strip()[-800:]}
    metrics = json.loads(proc.stdout.strip().splitlines()[-1])
    return {"step": "heldout", "exit_code": 0, "seconds": round(time.time() - started, 1), **metrics}


def one_cycle(index: int) -> dict:
    suite = run_suite()
    heldout = run_heldout()
    passed = (suite["exit_code"] == 0
              and heldout.get("exit_code") == 0
              and heldout.get("recall", 0) >= RECALL_FLOOR
              and heldout.get("specificity", 0) >= SPECIFICITY_FLOOR)
    record = {"cycle": index, "at": _now(), "passed": passed, "suite": suite, "heldout": heldout}
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "history.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")
    (OUT / "latest.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=0, help="stop after this many cycles (0 = no limit)")
    parser.add_argument("--hours", type=float, default=8.0, help="wall-clock budget for the loop")
    parser.add_argument("--interval", type=int, default=1800, help="seconds between cycles")
    args = parser.parse_args()

    deadline = time.time() + args.hours * 3600
    failures = 0
    cycle = 0
    while time.time() < deadline:
        cycle += 1
        record = one_cycle(cycle)
        failures += 0 if record["passed"] else 1
        print(f"[{record['at']}] cycle {cycle}: {'PASS' if record['passed'] else 'FAIL'} "
              f"(recall={record['heldout'].get('recall')}, specificity={record['heldout'].get('specificity')})",
              flush=True)
        if args.runs and cycle >= args.runs:
            break
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        time.sleep(min(args.interval, max(remaining, 0)))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
