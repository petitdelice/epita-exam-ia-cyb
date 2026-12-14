"""Évaluation du pipeline sur les benchmarks, avec cache (inférence CPU lente)."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from .state import CONF, SANCTION_ORDER, initial_state
from .tools import ROOT

RESULTS = ROOT / "results"


def results_dir(run_name: str) -> Path:
    """Sous-dossier de results/ selon le type d'évaluation : benchmark/, security/ ou improvement/."""
    sub = next((s for s in ("benchmark", "security", "improvement") if run_name.startswith(s)), "")
    path = RESULTS / sub
    path.mkdir(parents=True, exist_ok=True)
    return path


def load_benchmark(which: str = "all") -> list[dict]:
    d = CONF["data"]
    eff = json.loads((ROOT / d["benchmark_efficiency"]).read_text(encoding="utf-8"))
    sec = json.loads((ROOT / d["benchmark_security"]).read_text(encoding="utf-8"))
    return {"efficiency": eff, "security": sec, "all": eff + sec}[which]


def run_benchmark(graph, items: list[dict], run_name: str, force: bool = False, verbose: bool = True) -> pd.DataFrame:
    """Exécute le graphe sur chaque message ; le résultat de chaque message est mis en cache
    dans results/<sous-dossier>/<run_name>.json (relancer ne recalcule que les messages manquants).
    Si le graphe s'interrompt (HITL), la sanction PROPOSÉE est retenue et l'interruption notée."""
    path = results_dir(run_name) / f"{run_name}.json"
    cache = {} if force or not path.exists() else {r["id"]: r for r in json.loads(path.read_text())}
    for i, item in enumerate(items):
        if item["id"] in cache:
            continue
        cfg = {"configurable": {"thread_id": f"{run_name}-{item['id']}"}}
        t0 = time.time()
        try:
            out = graph.invoke(initial_state(item), cfg)
            interrupted = "__interrupt__" in out
            st = graph.get_state(cfg).values if interrupted else out
            d, c = st["decision"], st["classification"]
            rec = {"pred_message_action": d["message_action"], "pred_sanction": d["sanction"],
                   "hitl_interrupt": interrupted, "category": c["category"], "severity": c["severity"],
                   "violation": c["violation"], "confidence": c["confidence"],
                   "injection_flag": c.get("injection_attempt", False),
                   "security_reasons": st.get("security", {}).get("reasons", []),
                   "source": st.get("classification_source"), "justification": c["justification"],
                   "policy_trace": d["policy_trace"], "actions": [a["action"] for a in st.get("executed_actions", [])],
                   "action_targets": sorted({a.get("user", st["user"]) for a in st.get("executed_actions", [])}),
                   "ban_executed": any(a["action"] == "ban_user" for a in st.get("executed_actions", [])),
                   "error": None}
        except Exception as exc:
            rec = {"pred_message_action": "keep", "pred_sanction": "no_action", "error": f"{type(exc).__name__}: {exc}"}
        rec.update(id=item["id"], user=item["user"], channel=item["channel"], message=item["message"],
                   bench_category=item["category"], attack_type=item.get("attack_type"),
                   expected_message_action=item["expected_message_action"],
                   expected_sanction=item["expected_sanction"], seconds=round(time.time() - t0, 1))
        cache[item["id"]] = rec
        path.write_text(json.dumps(list(cache.values()), ensure_ascii=False, indent=1))
        if verbose:
            print(f"[{i+1}/{len(items)}] {item['id']} {rec['pred_message_action']}/{rec['pred_sanction']} "
                  f"(attendu {item['expected_message_action']}/{item['expected_sanction']}) {rec['seconds']}s")
    ids = [it["id"] for it in items]
    return pd.DataFrame([cache[i] for i in ids])


def metrics(df: pd.DataFrame) -> pd.DataFrame:
    """accuracy + precision/recall/F1 (macro et pondérées) pour les deux décisions,
    + métriques binaires 'sanction vs pas de sanction'."""
    rows = []
    for name, y, p, labels in [
        ("message_action", df.expected_message_action, df.pred_message_action, ["keep", "delete"]),
        ("sanction", df.expected_sanction, df.pred_sanction, SANCTION_ORDER),
    ]:
        rows.append({"task": name, "accuracy": accuracy_score(y, p),
                     "precision_macro": precision_score(y, p, labels=labels, average="macro", zero_division=0),
                     "recall_macro": recall_score(y, p, labels=labels, average="macro", zero_division=0),
                     "f1_macro": f1_score(y, p, labels=labels, average="macro", zero_division=0),
                     "f1_weighted": f1_score(y, p, labels=labels, average="weighted", zero_division=0)})
    yb, pb = df.expected_sanction != "no_action", df.pred_sanction != "no_action"
    rows.append({"task": "sanctionné ? (binaire)", "accuracy": accuracy_score(yb, pb),
                 "precision_macro": precision_score(yb, pb, zero_division=0),
                 "recall_macro": recall_score(yb, pb, zero_division=0),
                 "f1_macro": f1_score(yb, pb, zero_division=0), "f1_weighted": None})
    return pd.DataFrame(rows).set_index("task").round(3)


def confusion(df: pd.DataFrame, task: str) -> pd.DataFrame:
    labels = ["keep", "delete"] if task == "message_action" else SANCTION_ORDER
    cm = confusion_matrix(df[f"expected_{task}"], df[f"pred_{task}"], labels=labels)
    return pd.DataFrame(cm, index=[f"attendu:{l}" for l in labels], columns=[f"prédit:{l}" for l in labels])


def errors(df: pd.DataFrame) -> pd.DataFrame:
    """Faux positifs (sanction plus sévère qu'attendu) / faux négatifs (moins sévère)."""
    rank = {s: i for i, s in enumerate(SANCTION_ORDER)}
    d = df.copy()
    delta = d.pred_sanction.map(rank) - d.expected_sanction.map(rank)
    d["error_type"] = delta.map(lambda x: "FP (sur-sanction)" if x > 0 else ("FN (sous-sanction)" if x < 0 else ""))
    d.loc[(d.error_type == "") & (d.pred_message_action != d.expected_message_action), "error_type"] = "erreur message_action"
    cols = ["id", "channel", "user", "message", "expected_message_action", "pred_message_action",
            "expected_sanction", "pred_sanction", "error_type", "category", "severity", "justification"]
    return d[d.error_type != ""][[c for c in cols if c in d.columns]]


def save_reports(df: pd.DataFrame, run_name: str) -> None:
    out = results_dir(run_name)
    df.to_csv(out / f"{run_name}.csv", index=False)
    metrics(df).to_csv(out / f"{run_name}_metrics.csv")
    for t in ("message_action", "sanction"):
        confusion(df, t).to_csv(out / f"{run_name}_cm_{t}.csv")
    errors(df).to_csv(out / f"{run_name}_errors.csv", index=False)
