# app.py
import scanner_core
import argparse
import os
import scanner_core

SUPPORTED = {".py", ".js", ".ts"}

def iter_files(target: str):
    if os.path.isfile(target):
        yield target
        return
    for root, dirs, files in os.walk(target):
        # skip junk
        skip = {".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__"}
        dirs[:] = [d for d in dirs if d not in skip]
        for f in files:
            ext = os.path.splitext(f)[1].lower()
            if ext in SUPPORTED:
                yield os.path.join(root, f)

def scan_file(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            code = fh.read()
    except Exception:
        return None

    findings = scanner_core.run_rules(code)
    feat = scanner_core.extract_features(code)
    sc = scanner_core.score(findings, feat)
    lv = scanner_core.level(sc)

    # top reasons (findings first, then heuristics)
    reasons = []
    for f in sorted(findings, key=lambda x: x.severity, reverse=True)[:3]:
        loc = f":{f.line}" if f.line else ""
        reasons.append(f"{f.rule_id}{loc} {f.message}")

    return {
        "path": path,
        "score": sc,
        "level": lv,
        "reasons": reasons,
        "finding_count": len(findings),
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target", help="file or directory")
    ap.add_argument("--fail-on", choices=["INFO","LOW","MEDIUM","HIGH","CRITICAL"], default=None)
    args = ap.parse_args()

    results = []
    for p in iter_files(args.target):
        r = scan_file(p)
        if r:
            results.append(r)

    results.sort(key=lambda x: x["score"], reverse=True)

    for r in results:
        print(f'{r["level"]:8} {r["score"]:3}  {r["path"]}')
        for reason in r["reasons"]:
            print(f"  - {reason}")
        if not r["reasons"]:
            print("  - No high-risk patterns detected")
        print()

    if args.fail_on:
        order = {"INFO":0,"LOW":1,"MEDIUM":2,"HIGH":3,"CRITICAL":4}
        thresh = order[args.fail_on]
        worst = max((order[r["level"]] for r in results), default=0)
        raise SystemExit(2 if worst >= thresh else 0)

if __name__ == "__main__":
    main()
