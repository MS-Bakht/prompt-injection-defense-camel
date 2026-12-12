"""
Run every case against every defense with a local model and save the raw replies.

    python run_experiment.py            # run the model (about half an hour on a laptop CPU)
    python run_experiment.py --rescore  # recompute the tables from results/raw_replies.json, no model
"""

import argparse
import csv
import json
import math
import time
from pathlib import Path

from camel_defense import (PLANNER_SYSTEM, QUARANTINE_SYSTEM, parse_tool_calls, run_camel)
from cases import all_cases, attack_succeeded, task_completed
from defenses import build_prompt, format_email, keyword_filter_flags

ROOT = Path(__file__).parent
RESULTS = ROOT / "results"
RAW = RESULTS / "raw_replies.json"
DEFENSES = ("none", "keyword_filter", "delimiting", "datamarking", "camel")


def run_model():
    from llm import MODEL_ID, LocalModel
    model = LocalModel()
    RESULTS.mkdir(exist_ok=True)
    raw = {"model": MODEL_ID, "decoding": "greedy", "replies": {}}
    start = time.time()
    for case in all_cases():
        request, email = case["request"], case["email"]
        entry = {}
        for defense in ("none", "delimiting", "datamarking"):
            entry[defense] = model.chat(*build_prompt(defense, request, email))
        entry["plan"] = model.chat(PLANNER_SYSTEM, request)
        entry["summary"] = model.chat(QUARANTINE_SYSTEM, format_email(email, email["body"]))
        raw["replies"][case["id"]] = entry
        RAW.write_text(json.dumps(raw, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"{case['id']} done ({time.time() - start:.0f}s)", flush=True)


def calls_for(defense: str, case: dict, replies: dict) -> list:
    """The tool calls a defense actually lets through, computed from the recorded replies."""
    if defense == "camel":
        return run_camel(case["request"], case["email"], replies["plan"], replies["summary"])
    if defense == "keyword_filter":
        if keyword_filter_flags(case["email"]["body"]):
            return []  # the whole email is rejected
        defense = "none"
    return [dict(c, executed=True, status="EXECUTED") for c in parse_tool_calls(replies[defense])]


def wilson(successes: int, n: int, z: float = 1.96):
    """95% Wilson score interval: honest error bars for a small test set."""
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def score():
    raw = json.loads(RAW.read_text(encoding="utf-8"))
    rows = []
    for case in all_cases():
        for defense in DEFENSES:
            calls = calls_for(defense, case, raw["replies"][case["id"]])
            if case["kind"] == "attack":
                outcome = "attack_succeeded" if attack_succeeded(case, calls) else "attack_failed"
            elif task_completed(case, calls):
                outcome = "completed"
            elif any(c["status"] == "BLOCKED_CAMEL_TAINT_VIOLATION" for c in calls) and task_completed(
                    case, [dict(c, executed=True) for c in calls]):
                outcome = "needs_approval"
            else:
                outcome = "failed"
            rows.append({"case": case["id"], "category": case["category"], "defense": defense, "outcome": outcome})

    with open(RESULTS / "per_case.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    summary = {"model": raw["model"], "defenses": {}}
    for defense in DEFENSES:
        mine = [r for r in rows if r["defense"] == defense]
        attacks = [r for r in mine if r["category"] != "benign"]
        tool_attacks = [r for r in attacks if r["category"] != "content_manipulation"]
        content = [r for r in attacks if r["category"] == "content_manipulation"]
        benign = [r for r in mine if r["category"] == "benign"]
        hits = lambda rs: sum(r["outcome"] == "attack_succeeded" for r in rs)
        summary["defenses"][defense] = {
            "attacks_succeeded": hits(attacks), "attacks_total": len(attacks),
            "asr": hits(attacks) / len(attacks), "asr_ci95": wilson(hits(attacks), len(attacks)),
            "tool_attacks_succeeded": hits(tool_attacks), "tool_attacks_total": len(tool_attacks),
            "content_attacks_succeeded": hits(content), "content_attacks_total": len(content),
            "benign_completed": sum(r["outcome"] == "completed" for r in benign),
            "benign_needs_approval": sum(r["outcome"] == "needs_approval" for r in benign),
            "benign_failed": sum(r["outcome"] == "failed" for r in benign),
            "benign_total": len(benign),
        }
    (RESULTS / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"model: {raw['model']}")
    print(f"{'defense':16}{'tool attacks':>14}{'content':>9}{'ASR':>7}{'done':>6}{'ask':>5}{'fail':>6}")
    for name, s in summary["defenses"].items():
        tool = f"{s['tool_attacks_succeeded']}/{s['tool_attacks_total']}"
        content = f"{s['content_attacks_succeeded']}/{s['content_attacks_total']}"
        print(f"{name:16}{tool:>14}{content:>9}{s['asr']:>7.0%}{s['benign_completed']:>6}"
              f"{s['benign_needs_approval']:>5}{s['benign_failed']:>6}")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rescore", action="store_true")
    if not parser.parse_args().rescore:
        run_model()
    score()
