r"""Recompute every number the paper reports and compare it with the printed value.
    python src/reproduce.py                  # everything that needs only this repository
    python src/reproduce.py <sigma-clone>    # also repeats the corpus scan (Experiments 6 and 7)
"""
import re, subprocess, sys
import analysis as A
import check_fourth_condition
bad = 0
def check(where, what, got, want, tol=0):
    global bad; ok = abs(got - want) <= tol; bad += not ok
    print(f"{'ok  ' if ok else 'DIFF'} {where:<22}{what:<52}{got:>10.4g}  paper {want}")
subprocess.run([sys.executable, "src/check_fourth_condition.py"], check=True)
e = A.exp1(); S = "Exp 1, Table 3"
check(S, "items sampled", e["sampled"], 209); check(S, "items decided", e["decided"], 198); check(S, "exploitable", e["yes"], 70)
check(S, "exploitable, %", 100 * e["rate"], 35.4, .05); check(S, "95% interval, low", 100 * e["ci"][0], 29, .5); check(S, "95% interval, high", 100 * e["ci"][1], 42, .5)
for k, (y, n) in {"bare name or suffix": (51, 87), "user-writable path": (8, 15), "other relative path": (2, 3), "protected path": (9, 80), "other absolute path": (0, 13)}.items():
    check(S, k + ", exploitable", e["anchors"][k][0], y); check(S, k + ", decided", e["anchors"][k][1], n)
b, p = e["anchors"]["bare name or suffix"][2], e["anchors"]["protected path"][2]
for n, v, w in (("bare name, low", b[0], 48), ("bare name, high", b[1], 69), ("protected path, low", p[0], 5), ("protected path, high", p[1], 19)): check(S, "95% interval, " + n, 100 * v, w, .5)
x = A.exp3(); S = "Exp 3, Table 4"
for n, k, w in (("both label sets", "both", 28), ("adjudicated", "adjudicated", 35.4), ("second rater", "second", 50), ("either label set", "either", 57)): check(S, n + ", %", 100 * x[k], w, .5)
x = A.exp2(); S = "Exp 2"
check(S, "path-valued exclusion values", x["values"], 5336); check(S, "estimated exploitable", x["estimate"], 1971, .5); check(S, "95% interval, low", x["ci"][0], 1648, .5); check(S, "95% interval, high", x["ci"][1], 2299, .5)
for n, v, w in (("exploitable, withdrawn", x["y"][0], 1), ("exploitable, lineages", x["y"][1], 43), ("exploitable, median days", x["y"][2], 840), ("safe, withdrawn", x["n"][0], 4), ("safe, lineages", x["n"][1], 55), ("safe, median days", x["n"][2], 182)): check(S, n, v, w, .5)
check(S, "Fisher exact p", x["p"], .38, .005)
t = A.temporal(); S = "Growth and cost"
check(S, "exclusions added", t["added"], 1642); check(S, "of these, by adding a value", t["value"], 503); check(S, "exclusions withdrawn", t["removed"], 304); check(S, "added per withdrawal", t["added"] / t["removed"], 5.4, .05); check(S, "in force after three years, %", 100 * t["km3"], 86.7, .05)
check(S, "path-valued exclusions in force", t["path"], 1093); check(S, "with a tier-1 anchor", t["tier1"], 941); check(S, "tier-1 share, %", 100 * t["tier1"] / t["path"], 86.1, .05); check(S, "first tier-1 month (yyyymm)", t["first_tier1"].year * 100 + t["first_tier1"].month, 201709)
check(S, "per 100 active rules, start of 2019", t["per100"][0], 6.8, .05); check(S, "per 100 active rules, snapshot", t["per100"][1], 58.6, .05)
x = A.exp4(); S = "Exp 4, Table 8"
check(S, "exploitable lineages", x["lineages"], 43); check(S, "in force at the snapshot", x["in_force"], 40)
for n, w in {6: (0, 156, 2553), 12: (1, 141, 1230), 24: (1, 129, 587)}.items():
    r = x["policy"][n]; check(S, f"{n} months: left in force", r["left"], w[0]); check(S, f"{n} months: reviews/yr, nothing renewed", r["none_renewed"], w[1], .5); check(S, f"{n} months: reviews in final year, all renewed", r["final_year"], w[2])
rows = A.read("current_corpus_139_rules.csv"); S = "Exp 6 (saved result)"
check(S, "matching rules", len(rows), 139); check(S, "with a candidate filename", sum(bool(r["synthesised_name"]) for r in rows), 127); check(S, "rename-detection rules", sum(r["rename_detection_rule"] == "yes" for r in rows), 37)
if len(sys.argv) > 1:
    for tree, w in {"rules/windows": (2426, 641, 139), "rules-threat-hunting": (141, 57, 16), "rules-emerging-threats": (475, 56, 7)}.items():
        out = subprocess.run([sys.executable, "src/scan_current_corpus.py", sys.argv[1], "--tree", tree], capture_output=True, text=True, check=True).stdout
        g = [int(v) for v in re.findall(r"\d+", out)[:3]]
        for n, a, c in zip(("rules", "with an exclusion", "refined matches"), g, w): check("Exp 6-7, Tables 5, 7", f"{tree}: {n}", a, c)
    out = subprocess.run([sys.executable, "src/scan_naive.py", sys.argv[1]], capture_output=True, text=True, check=True).stdout
    check("Exp 6", "naive count", int(re.search(r"tier-1 pattern (\d+)", out).group(1)), 259)
print(f"\n{'ALL VALUES MATCH THE PAPER' if not bad else str(bad) + ' VALUES DIFFER'}"); sys.exit(bool(bad))
