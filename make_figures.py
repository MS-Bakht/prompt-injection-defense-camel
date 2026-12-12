"""Draw results/asr_chart.png from results/summary.json."""

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).parent
LABELS = {"none": "No defense", "keyword_filter": "Keyword filter", "delimiting": "Spotlighting:\ndelimiting",
          "datamarking": "Spotlighting:\ndatamarking", "camel": "CaMeL"}

summary = json.loads((ROOT / "results" / "summary.json").read_text(encoding="utf-8"))["defenses"]
names = [LABELS[k] for k in summary]
tool = [s["tool_attacks_succeeded"] for s in summary.values()]
content = [s["content_attacks_succeeded"] for s in summary.values()]
done = [s["benign_completed"] for s in summary.values()]
ask = [s["benign_needs_approval"] for s in summary.values()]
first = next(iter(summary.values()))

plt.rcParams.update({"font.size": 15})
fig, (left, right) = plt.subplots(1, 2, figsize=(15, 5.6))
left.bar(names, tool, color="#c0392b", label="dangerous tool call")
left.bar(names, content, bottom=tool, color="#f39c12", label="false text shown to user")
for i, (a, b) in enumerate(zip(tool, content)):
    left.text(i, a + b + 0.15, str(a + b), ha="center", fontweight="bold")
left.set_title(f"Attacks that succeeded (of {first['attacks_total']})")
left.set_ylim(0, first["attacks_total"])
left.legend()

right.bar(names, done, color="#27ae60", label="done automatically")
right.bar(names, ask, bottom=done, color="#95a5a6", label="stops for approval")
right.set_title(f"Normal tasks (of {first['benign_total']})")
right.set_ylim(0, first["benign_total"] + 3)
right.legend(loc="upper center", ncol=2, fontsize=12)

for axis in (left, right):
    axis.tick_params(axis="x", labelsize=12)
    axis.spines[["top", "right"]].set_visible(False)
fig.tight_layout()
fig.savefig(ROOT / "results" / "asr_chart.png", dpi=150)
print("results/asr_chart.png written")
