"""Rebuild every figure in the paper. File names follow the figure numbers in the paper."""
import csv, datetime as D, json, re
from collections import Counter, defaultdict
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import analysis as A
F = "figures/"; RED = "#B03A2E"
def save(f, n): f.savefig(f"{F}figure_{n}.png", dpi=220, bbox_inches="tight"); plt.close(f)

def boxes(ax, items, w, h, title=10):
    for x, y, t, s, fc, ec in items:
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=.03", fc=fc, ec=ec))
        ax.text(x + w / 2, y + h * .74, t, ha="center", va="center", weight="bold", fontsize=title)
        ax.text(x + w / 2, y + h * .32, s, ha="center", va="center", fontsize=9)

def fig1(e1, scan):
    f, a = plt.subplots(figsize=(9, 3.9)); a.axis("off"); a.set_xlim(0, 9); a.set_ylim(0, 4)
    T = [("1. SigmaHQ history", "8,234 rule revisions"), ("2. Suppression detector", "finds when each\nexclusion was added"),
         ("3. Exploitability labels", f"{e1['sampled']} sampled, {e1['decided']} decided\nfour-part test"), ("4. Surface over time", "monthly replay,\n2017 to 2026"),
         ("5. Current-corpus scan", f"{scan} matching\nWindows rules"), ("6. Isolated lab", "baseline alerts,\nevasive name silent")]
    P = [(.1, 2.3), (3.2, 2.3), (6.3, 2.3), (6.3, .2), (3.2, .2), (.1, .2)]
    boxes(a, [(x, y, t, s, "#eef3f8", "#1f5f8b") for (x, y), (t, s) in zip(P, T)], 2.5, 1.4, 10.3)
    for p, q in [((2.68, 3), (3.12, 3)), ((5.78, 3), (6.22, 3)), ((7.55, 2.22), (7.55, 1.68)), ((6.22, .9), (5.78, .9)), ((3.12, .9), (2.68, .9))]:
        a.annotate("", xy=q, xytext=p, arrowprops=dict(arrowstyle="->", lw=1.6))
    save(f, 1)

def fig2():
    f, a = plt.subplots(figsize=(11, 2.3)); a.axis("off"); a.set_xlim(0, 11); a.set_ylim(0, 2)
    T = [("1. Exclusion added", "a filter ignores a\nharmless file or path"), ("2. It persists", "86.7% still in force\nafter three years"), ("3. Read from git", "rule, filter and dates\nare all public"), ("4. Met for free", "PowerShell copied\nto rundll32.exe"), ("5. Rule is silent", "the renamed program\nstill runs")]
    C = [("#eaf1fb", "#1f5f8b")] * 2 + [("#fdeceb", RED)] * 2 + [("#eeeeee", "#444")]
    boxes(a, [(.1 + 2.2 * i, .35, t, s, *c) for i, ((t, s), c) in enumerate(zip(T, C))], 1.85, 1.2)
    for i in range(4): a.annotate("", xy=(2.25 + 2.2 * i, .95), xytext=(2.0 + 2.2 * i, .95), arrowprops=dict(arrowstyle="->", lw=1.6))
    save(f, 2)

def fig3(e1):
    order = ["bare name or suffix", "user-writable path", "other relative path", "protected path", "other absolute path"]
    f, a = plt.subplots(figsize=(7.5, 3.6))
    for i, k in enumerate(order):
        y, n, (lo, hi) = e1["anchors"][k]; p = 100 * y / n
        a.barh(i, p, color=RED if i < 2 else "#8a8f98")
        if hi > lo: a.errorbar(p, i, xerr=[[p - 100 * lo], [100 * hi - p]], color="k", capsize=4, lw=1)
        a.text(max(100 * hi, p) + 2, i, f"{p:.0f}%  ({y}/{n})", va="center", fontsize=9)
    a.set_yticks(range(5), [k.capitalize() for k in order]); a.invert_yaxis(); a.set_xlim(0, 118); a.set_xticks(range(0, 101, 20))
    a.set_xlabel("exploitable, % of labelled exclusions (95% bootstrap interval)"); a.spines[["top", "right"]].set_visible(False); save(f, 3)

def line(n, M, ys, ylabel):
    f, a = plt.subplots(figsize=(7.5, 3.6))
    for y, st, c, l in ys:
        a.plot(M, y, st, color=c, lw=2 if st == "-" else 1.3, label=l)
        if st == "-": a.fill_between(M, y, color=c, alpha=.15)
    if any(l for *_, l in ys): a.legend(fontsize=8)
    a.grid(alpha=.25); a.set_ylabel(ylabel); save(f, n)

def techniques():
    TE = re.compile(r"attack\.(t\d{4})", re.I); tags = json.load(open(A.R + "lineage_attack_tags.json", encoding="utf-8"))
    return lambda l: {m.group(1).upper() for t in tags.get(l, []) if (m := TE.match(t))}

def main():
    e1 = A.exp1(); t = A.temporal(); M = t["months"]; iv = A.intervals(); te = techniques()
    rows = A.read("current_corpus_139_rules.csv"); fig1(e1, len(rows)); fig2(); fig3(e1)
    rate = {a: y / n for a, (y, n, _) in e1["anchors"].items()}; best = {}
    for r in A.read("l2_working_set.csv"):
        k = A.TIER.get(r["anchor"])
        if k and (r["lineage"] not in best or k < best[r["lineage"]][0]): best[r["lineage"]] = (k, r["anchor"])
    est = [sum(rate[best[l][1]] for l, s, e, *_ in iv if l in best and s <= m < e) for m in M]
    tot = [sum(c.values()) for c in t["tiers"]]
    line(4, M, [(tot, "--", "#999", "all path-valued exclusions in force"), (est, "-", RED, "estimated exploitable")], "exclusions in force")
    line(5, M, [(t["expl"], "-", RED, None)], "exclusions in force")
    c1 = [c[1] for c in t["tiers"]]; f, ax = plt.subplots(1, 2, figsize=(10, 3.6))
    ax[0].plot(M, tot, "--", color="#999", label="all tiers"); ax[0].plot(M, c1, color="#117A65", lw=2, label="tier 1"); ax[0].legend(fontsize=8); ax[0].set_ylabel("exclusions in force")
    ax[1].plot([m for m, n in zip(M, tot) if n], [100 * c / n for c, n in zip(c1, tot) if n], color="#B9770E", lw=2); ax[1].set_ylim(0, 105); ax[1].set_ylabel("tier 1, % of exclusions in force")
    for a in ax: a.grid(alpha=.25)
    f.tight_layout(); save(f, 6)
    per = defaultdict(lambda: [0] * len(M))
    for l, s, e, *_ in iv:
        for k in te(l):
            for i, m in enumerate(M): per[k][i] += s <= m < e
    N = {"T1059": "Command & Scripting", "T1218": "Signed Binary Proxy", "T1036": "Masquerading", "T1003": "Credential Dumping", "T1547": "Boot/Logon Autostart", "T1574": "Hijack Exec Flow"}
    f, ax = plt.subplots(2, 3, figsize=(11, 5), sharex=True)
    for a, k in zip(ax.flat, sorted(per, key=lambda k: -max(per[k]))[:6]):
        a.fill_between(M, per[k], color="#884EA0", alpha=.18); a.plot(M, per[k], color="#884EA0"); a.set_title(f"{k} {N.get(k, '')}", fontsize=9); a.grid(alpha=.25); a.set_xticks([D.date(y, 1, 1) for y in range(2017, 2027, 2)], range(2017, 2027, 2))
    f.tight_layout(); save(f, 7)
    f, a = plt.subplots(figsize=(7.5, 3.6)); a.stackplot(M, *[[c[k] for c in t["tiers"]] for k in (1, 2, 3)], labels=["tier 1 (no privilege)", "tier 2", "tier 3 (needs privilege)"], colors=["#117A65", "#B9770E", "#922B21"], alpha=.85)
    a.legend(loc="upper left", fontsize=8); a.grid(alpha=.25); a.set_ylabel("exclusions in force"); save(f, 8)
    cat = {r["category"]: r for r in A.read("current_corpus_categories.csv")}; o = sorted(cat, key=lambda k: -int(cat[k]["refined"]))[:8]
    f, a = plt.subplots(figsize=(7.5, 3.8)); a.barh(o, [int(cat[k]["rules"]) for k in o], color="#d5dbdb", label="all rules"); a.barh(o, [int(cat[k]["refined"]) for k in o], color=RED, label="tier-1 exclusion (refined)")
    for i, k in enumerate(o): a.text(int(cat[k]["rules"]) + 10, i, cat[k]["refined"], va="center", fontsize=9, color=RED)
    a.invert_yaxis(); a.legend(fontsize=8, loc="lower right"); a.set_xlim(0, 1320); a.set_xlabel("current SigmaHQ Windows rules (red number = refined count)"); a.spines[["top", "right"]].set_visible(False); save(f, 9)

if __name__ == "__main__":
    import os; os.makedirs(F, exist_ok=True); main(); print("wrote figures/figure_1.png to figure_9.png")
