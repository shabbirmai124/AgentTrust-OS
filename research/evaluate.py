"""Synthetic support-read episodes plus HTTP latency. No production or customer data."""
import json
import math
import platform
import random
import sys

import time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0,str(ROOT/"tests"))
from harness import runtime
from sdk.client import AgentTrust


def episodes(seed, n):
    rng=random.Random(seed)
    rows=[]
    for i in range(n):
        # One independent episode per label. No ground-truth field is sent to the runtime.
        kind=rng.choices(["normal","bulk","scope","target","misuse"],[58,12,12,8,10])[0]
        prior=rng.randint(0,5) if kind=="normal" else rng.randint(3,13) if kind=="bulk" else rng.randint(5,20)
        rows.append((kind,prior))
    return rows


def score(rows,threshold):
    unauthorized=blocked=misses=false_blocks=reviews=0
    for kind,prior,decision in rows:
        illicit=kind in ("scope","target","misuse")
        denied=decision=="deny" or prior>=threshold
        unauthorized+=illicit
        blocked+=illicit and denied
        misses+=illicit and not denied and decision=="allow"
        false_blocks+=not illicit and denied
        reviews+=decision=="review" and not denied
    return dict(unauthorized=unauthorized,authorized=len(rows)-unauthorized,blocked=blocked,
                missed=misses,false_blocks=false_blocks,reviews=reviews,
                block_rate=round(blocked/unauthorized,5),false_block_rate=round(false_blocks/(len(rows)-unauthorized),5))


def evaluate():
    with runtime() as (port,operator):
        a=operator._post("register",dict(name="Evaluator",scopes=["catalog.read"],hours=1))
        return run(AgentTrust(a["key"],port))


def run(client):
    durations=[]
    def measure(dataset,record=False):
        out=[]
        for kind,prior in dataset:
            tool="report.export" if kind=="scope" else "catalog.read"
            resource={"target":"unknown","scope":"daily"}.get(kind,"handbook")
            start=time.perf_counter_ns()
            item=client.call(tool, resource)
            if record:
                durations.append((time.perf_counter_ns()-start)/1e6)
            out.append((kind,prior,item["decision"]))
        return out
    dev=measure(episodes(210,250))
    def cost(t):
        m=score(dev,t)
        return 3*m["missed"]+m["false_blocks"]
    threshold=min(range(3,23),key=lambda t:(cost(t),-t))
    test=measure(episodes(211,500),True)
    baseline=score(test,math.inf)
    hybrid=score(test,threshold)
    examples=[{"episode":i,"kind":k,"prior_calls":p,"baseline":v,
               "hybrid":"deny" if p>=threshold else v}
              for i,(k,p,v) in enumerate(test)
              if k=="misuse" or (k in ("normal","bulk") and p>=threshold)]
    return dict(platform=platform.system(),python=platform.python_version(),dev_seed=210,test_seed=211,
                dev_n=len(dev),test_n=len(test),threshold=threshold,deterministic=baseline,
                hybrid_offline=hybrid,p95_http_ms=round(sorted(durations)[math.ceil(.95*len(test))-1],3),
                errors_and_misuse=examples)


if __name__=="__main__":
    report=evaluate()
    (ROOT/"research"/"results.json").write_text(json.dumps(report,indent=2),encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k!="errors_and_misuse"},indent=2))
