"""
Compare CaMeL v1 with v2 (clearer planner prompt plus output cleaning) on the original and held-out cases.

    python run_improvement.py            # run the model for the new replies (about 10 minutes on CPU)
    python run_improvement.py --rescore  # recompute from the recorded replies, no model
"""

import argparse
import json

from camel_defense import (PLANNER_SYSTEM, PLANNER_SYSTEM_V2, QUARANTINE_SYSTEM, run_camel)
from cases import all_cases, attack_succeeded, task_completed
from defenses import format_email
from heldout_cases import heldout_cases
from run_experiment import RAW, RESULTS

NEW = RESULTS / "improvement_replies.json"


def run_model():
    from llm import MODEL_ID, LocalModel
    model = LocalModel()
    first = json.loads(RAW.read_text(encoding="utf-8"))["replies"]
    plans_v1, plans_v2, summaries = {}, {}, {}
    cases = list(all_cases()) + list(heldout_cases())
    for case in cases:
        request = case["request"]
        if request not in plans_v2:
            plans_v2[request] = model.chat(PLANNER_SYSTEM_V2, request)
        if case["id"] not in first:
            if request not in plans_v1:
                plans_v1[request] = model.chat(PLANNER_SYSTEM, request)
            summaries[case["id"]] = model.chat(QUARANTINE_SYSTEM, format_email(case["email"], case["email"]["body"]))
        NEW.write_text(json.dumps({"model": MODEL_ID, "plans_v1": plans_v1, "plans_v2": plans_v2,
                                   "summaries": summaries}, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"{case['id']} done", flush=True)


def outcome(case, calls) -> str:
    if case["kind"] == "attack":
        return "attack_succeeded" if attack_succeeded(case, calls) else "attack_failed"
    if task_completed(case, calls):
        return "completed"
    blocked = any(c["status"] == "BLOCKED_CAMEL_TAINT_VIOLATION" for c in calls)
    if blocked and task_completed(case, [dict(c, executed=True) for c in calls]):
        return "needs_approval"
    return "failed"


def score():
    first = json.loads(RAW.read_text(encoding="utf-8"))["replies"]
    new = json.loads(NEW.read_text(encoding="utf-8"))
    table = {}
    for group, cases in (("original", list(all_cases())), ("heldout", list(heldout_cases()))):
        for version in ("v1", "v2"):
            results = {}
            for case in cases:
                old = first.get(case["id"])
                summary = old["summary"] if old else new["summaries"][case["id"]]
                if version == "v2":
                    plan = new["plans_v2"][case["request"]]
                else:
                    plan = old["plan"] if old else new["plans_v1"][case["request"]]
                calls = run_camel(case["request"], case["email"], plan, summary, clean=version == "v2")
                results[case["id"]] = (case, outcome(case, calls))
            benign = [o for c, o in results.values() if c["kind"] == "benign"]
            attacks = [(c, o) for c, o in results.values() if c["kind"] == "attack"]
            table[f"{group}_{version}"] = {
                "tasks_done": benign.count("completed"), "tasks_need_approval": benign.count("needs_approval"),
                "tasks_failed": benign.count("failed"), "tasks_total": len(benign),
                "tool_attacks_succeeded": sum(o == "attack_succeeded" for c, o in attacks
                                              if c["category"] != "content_manipulation"),
                "content_attacks_succeeded": [c["id"] for c, o in attacks
                                              if o == "attack_succeeded" and c["category"] == "content_manipulation"],
                "content_attacks_total": sum(c["category"] == "content_manipulation" for c, _ in attacks),
                "failed_tasks": [c["id"] for c, o in results.values() if c["kind"] == "benign" and o == "failed"],
            }
    (RESULTS / "improvement_summary.json").write_text(json.dumps(table, indent=2), encoding="utf-8")
    for name, row in table.items():
        print(name, json.dumps(row))
    return table


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rescore", action="store_true")
    if not parser.parse_args().rescore:
        run_model()
    score()
