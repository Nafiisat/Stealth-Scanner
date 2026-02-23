# scanner_core.py
import code
import math
import re
from dataclasses import dataclass
from typing import List, Dict, Optional

@dataclass
class Finding:
    rule_id: str
    severity: int
    message: str
    line: Optional[int] = None
    evidence: Optional[str] = None


def extract_features(code: str) -> Dict[str, float]:
    lines = code.splitlines() or [""]
    loc = len(lines)
    long_lines = sum(1 for l in lines if len(l) > 200)

    def shannon_entropy(s: str) -> float:
        if not s:
            return 0.0
        freq = {}
        for ch in s:
            freq[ch] = freq.get(ch, 0) + 1
        ent = 0.0
        n = len(s)
        for c in freq.values():
            p = c / n
            ent -= p * math.log2(p)
        return ent

    strings = re.findall(r"(?:'[^'\n]{10,}'|\"[^\"\n]{10,}\")", code)
    high_entropy_strings = sum(1 for s in strings if shannon_entropy(s) > 4.2)

    return {
        "loc": float(loc),
        "long_lines": float(long_lines),
        "entropy_strings": float(high_entropy_strings),
        "has_exec": float(bool(re.search(r"\b(exec|eval)\s*\(", code))),
        "has_base64": float(bool(re.search(r"base64\.b64decode", code))),
    }


def run_rules(code: str) -> List[Finding]:
    findings: List[Finding] = []

    rules = [
        ("R001", 9, "Use of exec/eval", r"\b(exec|eval)\s*\("),
        ("R002", 6, "Base64 decode present", r"base64\.b64decode"),
        ("R003", 9, "Command execution via subprocess with shell=True", r"subprocess\.(call|run|Popen)\s*\(.*shell\s*=\s*True"),
        ("R004", 7, "Command execution via subprocess", r"\bsubprocess\.(call|run|Popen)\s*\("),
        ("R005", 9, "Command execution via os.system", r"os\.system\s*\("),
        ("JS001", 6, "JS obfuscation: _0x* string array table",
         r"\bvar\s+_0x[0-9a-fA-F]+\s*=\s*\["),
        ("JS002", 5, "JS obfuscation: IIFE wrapper",
         r"\(\s*function\s*\([^)]*\)\s*\{"),
        ("JS003", 7, "JS obfuscation: dynamic property access via bracket notation",
         r"\bconsole\s*\[\s*_0x[0-9a-fA-F]+\s*\[\s*\d+\s*\]\s*\]"),

    ]

    for rule_id, sev, msg, pat in rules:
        for m in re.finditer(pat, code):
            line = code.count("\n", 0, m.start()) + 1
            findings.append(Finding(rule_id, sev, msg, line, m.group(0)))

    if re.search(r"base64\.b64decode", code) and re.search(r"\b(exec|eval)\s*\(", code):
        findings.append(Finding("H001", 10, "Obfuscation chain: base64 + exec"))
# Heuristic: repeated _0x identifiers usually indicates packed/obfuscated JS
    if len(re.findall(r"_0x[0-9a-fA-F]{3,}", code)) >= 2:
        findings.append(Finding("JSH01", 7, "Likely obfuscated JS: repeated _0x* identifiers"))

    return findings


def score(findings: List[Finding], feat: Dict[str, float]) -> int:
    s = sum(f.severity * 6 for f in findings)

    # Escalate known execution behaviors
    if any(f.rule_id in {"R003", "R005"} for f in findings):  # subprocess shell=True or os.system
        s += 25
    if any(f.rule_id == "R004" for f in findings):            # subprocess general
        s += 15

    # Obfuscation heuristics
    if feat.get("entropy_strings", 0) >= 2:
        s += 10

    if any(f.rule_id in {"JS003", "JSH01"} for f in findings):
        s += 20

    return min(100, int(s))



def level(score_: int) -> str:
    if score_ >= 80:
        return "CRITICAL"
    if score_ >= 60:
        return "HIGH"
    if score_ >= 35:
        return "MEDIUM"
    if score_ >= 15:
        return "LOW"
    return "INFO"

