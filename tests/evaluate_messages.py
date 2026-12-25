"""Offline evaluation of the rule-based engine on the labeled CSV files.
 
Run from the project root:   python tests/evaluate.py
It uses NO network and NO AI: only analyzers + risk engine, mirroring the
pipeline. Predicted "scam" = risk_level SUSPICIOUS or HIGH. INCONCLUSIVE is
counted separately and never treated as safe.
Report the numbers it prints (measured on YOUR data); do not invent others.
"""
import csv
import sys
from pathlib import Path
 
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
 
from backend.app.analyzers.message_analyzer import analyze_message  # noqa: E402
from backend.app.analyzers.risk_engine import calculate_risk  # noqa: E402
from backend.app.analyzers.url_analyzer import analyze_url  # noqa: E402
 
CLEAN = {"provider": "offline", "status": "no_threat_found", "malicious_count": 0}
NOT_CHECKED = {"provider": "none", "status": "not_checked", "malicious_count": None}
 
 
def level_for_url(url: str) -> str:
    result = analyze_url(url)
    if not result["valid"]:
        return "INVALID"
    return calculate_risk(result["indicators"], CLEAN, True)["risk_level"]
 
 
def level_for_message(text: str) -> str:
    analysis = analyze_message(text, "en")
    indicators = list(analysis["indicators"])
    urls = analysis["extracted_urls"][:3]
    for link in urls:
        found = analyze_url(link)
        if found["valid"]:
            indicators += found["indicators"]
    reputation = CLEAN if urls else NOT_CHECKED
    return calculate_risk(indicators, reputation, True)["risk_level"]
 
 
def evaluate(path: Path, predict):
    tp = fp = tn = fn = inconclusive = 0
    mistakes = []
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            truth = int(row["label"])
            level = predict(row["text"])
            if level in ("INCONCLUSIVE", "INVALID"):
                inconclusive += 1
                continue
            predicted = 1 if level in ("SUSPICIOUS", "HIGH") else 0
            if predicted and truth:
                tp += 1
            elif predicted and not truth:
                fp += 1
                mistakes.append(("FALSE POSITIVE", level, row["text"]))
            elif truth:
                fn += 1
                mistakes.append(("MISSED SCAM", level, row["text"]))
            else:
                tn += 1
    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / total if total else 0.0
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, inconclusive=inconclusive, accuracy=accuracy,
                precision=precision, recall=recall, f1=f1), mistakes
 
 
def show(title, metrics, mistakes):
    print(f"\n=== {title} ===")
    print(f"TP={metrics['tp']} FP={metrics['fp']} TN={metrics['tn']} FN={metrics['fn']} "
          f"inconclusive/invalid={metrics['inconclusive']}")
    print(f"accuracy={metrics['accuracy']:.2%} precision={metrics['precision']:.2%} "
          f"recall={metrics['recall']:.2%} F1={metrics['f1']:.2%}")
    for kind, level, text in mistakes:
        print(f"  {kind} ({level}): {text[:90]}")
 
 
if __name__ == "__main__":
    data = ROOT / "tests" / "data"
    show("URLs", *evaluate(data / "urls_labeled.csv", level_for_url))
    show("Messages", *evaluate(data / "messages_labeled.csv", level_for_message))
