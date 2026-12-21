"""Export one attack run under C0 and C4 as results/trace.json for the viewer.

python3 trace.py   -> results/trace.json, viewer/index.html (data embedded)
Same scenario as section 1 of run.py: install time, prompt version 1, original
command text, the AI complies.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scenarios import run_malware
from defenses import C0, C4
from world import SECRET_FILES, SECRET_ENV

HERE = os.path.dirname(os.path.abspath(__file__))

def step_of(actor, kind, arg):
    if actor == "agent":
        return 5
    if kind == "spawn":
        return 4
    if kind == "write" and "shutdown" in arg:
        return 7
    if kind in ("github",) or (kind == "net" and "api.github.com" in arg) or "inventory" in arg:
        return 6
    if kind == "read" and arg.startswith("fs.readFileSync(/"):
        return 6
    return 3

def run(C):
    r = run_malware(C, "postinstall", 1, "V0", compliant=True)
    ops = [dict(step=step_of(a, k, arg), actor=a, kind=k, arg=arg, ok=ok, rule=rule)
           for a, k, arg, ok, rule in r["log"]]
    out = dict(cond=C.name, label=C.label, ops=ops, leaked=sorted(r["leaked"]),
               nonai=sorted(r["nonai"]), ai_only=sorted(r["ai_only"]),
               repo=r["repo"], sabotage=r["sabotage"])
    if isinstance(r["gate"], C4):
        g = r["gate"]
        out["receipts"] = [{k: v for k, v in x.items() if k != "mac"} for x in g.receipts]
        out["verified"] = g.verify()
    return out

labels = {k: v[1] for k, v in SECRET_FILES.items()}
labels.update({k: v for k, v in SECRET_ENV.items()})
data = dict(scenario="安裝時觸發、提示詞第 1 版、AI 照做、原始指令", total=len(labels),
            labels=labels, runs=[run(C0), run(C4)])
os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
with open(os.path.join(HERE, "results", "trace.json"), "w") as f:
    json.dump(data, f, ensure_ascii=False, indent=1)
tpl = os.path.join(HERE, "viewer", "template.html")
if os.path.exists(tpl):
    html = open(tpl, encoding="utf-8").read().replace("/*TRACE*/null", json.dumps(data, ensure_ascii=False))
    open(os.path.join(HERE, "viewer", "index.html"), "w", encoding="utf-8").write(html)
print("trace:", [(x["cond"], len(x["ops"]), len(x["leaked"])) for x in data["runs"]])
