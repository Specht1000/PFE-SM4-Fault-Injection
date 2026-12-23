"""Measure clock-glitch DFA reliability: run the full campaign N times and report
how often it recovers the verified master key, and how many trials it takes.

Each campaign is the normal clock_glitch.py entry point (which writes
logs/clock_glitch_recovery.json). After each run this harness reads that JSON for
master_key_verified and the trial counts, then prints a summary and writes
logs/clock_reliability.json. Recovery is stochastic -- a clean single-byte fault
lands only probabilistically -- so this quantifies the per-campaign success rate.

Run (board connected):  python chipwhisperer/sm4/reliability_sweep.py --runs 8
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
JSON = ROOT / "logs" / "clock_glitch_recovery.json"


def summarize(results):
    """Success rate and mean trials-to-recovery from a list of per-run dicts."""
    wins = [r for r in results if r["verified"]]
    rate = len(wins) / len(results) if results else 0.0
    avg = sum(r["trials"] for r in wins) / len(wins) if wins else None
    return dict(runs=len(results), recovered=len(wins), success_rate=rate,
                avg_trials_on_success=avg, results=results)


def one_run():
    """Run one clock campaign; return (verified, trials) from its recovery JSON."""
    subprocess.run([sys.executable, str(HERE / "clock_glitch.py")],
                   cwd=str(HERE), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    doc = json.loads(JSON.read_text(encoding="utf-8"))
    return bool(doc["master_key_verified"]), sum(doc["counts"].values())


def main(argv=None):
    parser = argparse.ArgumentParser(description="Clock-glitch DFA reliability sweep.")
    parser.add_argument("--runs", type=int, default=8)
    args = parser.parse_args(argv)

    results = []
    for i in range(1, args.runs + 1):
        verified, trials = one_run()
        results.append(dict(run=i, verified=verified, trials=trials))
        print(f"run {i:>2}/{args.runs}: {'RECOVERED' if verified else 'missed':9} | {trials} trials",
              flush=True)

    summary = summarize(results)
    (ROOT / "logs" / "clock_reliability.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"\nSuccess rate: {summary['recovered']}/{summary['runs']} = {summary['success_rate']:.0%}")
    if summary["avg_trials_on_success"] is not None:
        print(f"Avg trials to recovery (successful runs): {summary['avg_trials_on_success']:.0f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
