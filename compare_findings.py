"""Порівняння журналів статичного аналізу Bandit до й після виправлення (JSON-журнали)."""
import json
import os
import sys
from collections import Counter

BASE = os.path.dirname(os.path.abspath(__file__))
LEVELS = ("HIGH", "MEDIUM", "LOW")


def load(name):
    with open(os.path.join(BASE, "logs", name), encoding="utf-8") as f:
        return json.load(f)["results"]


def summarize(results):
    sev = Counter(r["issue_severity"] for r in results)
    codes = Counter(r["test_id"] for r in results)
    return sev, codes


def main():
    before, after = load("static_before.json"), load("static_after.json")
    sb, cb = summarize(before)
    sa, ca = summarize(after)
    lines = ["Порівняння результатів Bandit", "=" * 60,
             f"{'Показник':<34}{'До':>10}{'Після':>10}",
             f"{'Усього попереджень':<34}{len(before):>10}{len(after):>10}"]
    for lvl in LEVELS:
        lines.append(f"{'Рівень ' + lvl:<34}{sb.get(lvl, 0):>10}{sa.get(lvl, 0):>10}")
    lines += ["", "Коди тестів (кількість входжень):", f"{'Код':<8}{'До':>6}{'Після':>8}  Опис"]
    names = {r["test_id"]: r["test_name"] for r in before + after}
    for code in sorted(set(cb) | set(ca)):
        lines.append(f"{code:<8}{cb.get(code, 0):>6}{ca.get(code, 0):>8}  {names[code]}")
    lines += ["", f"Усунуто попереджень: {len(before) - len(after)}"]
    text = "\n".join(lines)
    print(text)
    with open(os.path.join(BASE, "logs", "comparison.txt"), "w", encoding="utf-8") as f:
        f.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
