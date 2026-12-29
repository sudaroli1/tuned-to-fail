"""All measurements reported in the paper, computed from the files in results/.
Each function returns plain numbers. reproduce.py compares them with the paper."""
import csv, datetime as D, json, random, re
from collections import Counter, defaultdict
from scipy.stats import fisher_exact

R = "results/"; SNAP = D.date(2026, 4, 10)
TIER = {"bare name or suffix": 1, "user-writable path": 1, "other relative path": 2, "other absolute path": 2, "protected path": 3}
read = lambda f: list(csv.DictReader(open(R + f, encoding="utf-8")))
yn = lambda v: (v or "?").strip().upper()[:1] or "?"

def labels():
    """Final label per sampled item: three labelled conditions AND the fourth condition."""
    fourth = {int(r["item"]): r["fires_without_exclusion"] for r in read("l2_fourth_condition.csv")}
    out = []
    for i, r in enumerate(read("l2_worksheet.csv"), 1):
        three = yn(r["exploitable"]); four = three
        if three == "Y" and fourth[i] != "Y": four = "N"
        out.append(dict(item=i, lineage=r["lineage"], anchor=r["anchor"], three=three, final=four if three in "YN" else "?"))
    return out

def lineage_labels():
    d = {}
    for x in labels():
        if x["final"] == "Y": d[x["lineage"]] = "Y"
        elif x["final"] == "N": d.setdefault(x["lineage"], "N")
    return d

def intervals():
    """Every exclusion-adding revision: lineage, start, end, removed."""
    out = []
    for r in read("survival_suppressions.csv"):
        s = D.date.fromisoformat(r["suppressed_on"]); rem = r["removed"] in ("1", "True", "true"); days = float(r["days"])
        out.append((r["lineage"], s, s + D.timedelta(days=days) if rem else SNAP, rem, days))
    return out

def months():
    return [D.date(y, m, 1) for y in range(2017, 2027) for m in range(1, 13) if D.date(y, m, 1) <= SNAP]

pct = lambda xs: (sorted(xs)[int(.025 * len(xs))], sorted(xs)[int(.975 * len(xs))])

def exp1(n=5000, seed=7):
    random.seed(seed); by = defaultdict(list)
    for x in labels():
        if x["final"] in "YN": by[x["anchor"]].append(x["final"] == "Y")
    al = [v for g in by.values() for v in g]
    ci = lambda v: pct([sum(random.choices(v, k=len(v))) / len(v) for _ in range(n)])
    return dict(yes=sum(al), decided=len(al), rate=sum(al) / len(al), ci=ci(al),
                three=sum(x["three"] == "Y" for x in labels()), sampled=len(labels()),
                anchors={a: (sum(v), len(v), ci(v)) for a, v in by.items()})

def exp2(n=5000, seed=7):
    random.seed(seed); pop = Counter(r["anchor"] for r in read("l2_working_set.csv")); by = defaultdict(list)
    for x in labels():
        if x["final"] in "YN": by[x["anchor"]].append(x["final"] == "Y")
    est = lambda f: sum(f(v) / len(v) * pop[a] for a, v in by.items())
    boot = [est(lambda v: sum(random.choices(v, k=len(v)))) for _ in range(n)]
    lab = lineage_labels(); g = defaultdict(list); 
    first = {}
    for l, s, e, rem, days in intervals(): first[l] = (rem, days)      # one record per lineage, as recorded
    for l, v in lab.items():
        if l in first: g[v].append(first[l])
    (y, nn) = (g["Y"], g["N"]); ry, rn = sum(r for r, _ in y), sum(r for r, _ in nn)
    med = lambda d: sorted(x for _, x in d)[len(d) // 2]
    return dict(values=sum(pop.values()), estimate=est(sum), ci=pct(boot), y=(ry, len(y), med(y)), n=(rn, len(nn), med(nn)),
                p=fisher_exact([[ry, len(y) - ry], [rn, len(nn) - rn]])[1])

def exp3():
    a = [x["three"] for x in labels()]; b = []
    for r in read("l2_second_rater.csv"):
        t = [yn(r[k]) for k in ("reachable", "utility_retained", "non_neutralising")]
        b.append("?" if any(v not in "YN" for v in t) else ("Y" if t == ["Y"] * 3 else "N"))
    both = [(x, y) for x, y in zip(a, b) if x in "YN" and y in "YN"]; f = lambda v: v.count("Y") / (v.count("Y") + v.count("N"))
    return dict(adjudicated=f(a), second=f(b), both=sum(x == y == "Y" for x, y in both) / len(both), either=sum("Y" in p for p in both) / len(both), n=len(both))

def addm(d, n):
    y, m = d.year + (d.month - 1 + n) // 12, (d.month - 1 + n) % 12 + 1
    try: return d.replace(year=y, month=m)
    except ValueError: return d.replace(year=y, month=m, day=28)

def exp4():
    lab = lineage_labels(); first = {}
    for l, s, e, *_ in intervals():
        if lab.get(l) == "Y" and (l not in first or s < first[l][0]): first[l] = (s, e)
    last = months()[-1]; live = lambda n=None: sum(s <= last < (e if n is None else min(e, addm(s, n))) for s, e in first.values())
    iv = intervals(); span = (SNAP - min(s for _, s, *_ in iv)).days / 365.25; res = {}
    for n in (6, 12, 24):
        one = every = final = 0
        for _, s, e, *_ in iv:
            k = 1
            while addm(s, n * k) < e:
                d = addm(s, n * k); one += k == 1; every += 1; final += (SNAP - d).days <= 365; k += 1
        res[n] = dict(left=live(n), none_renewed=one / span, all_renewed=every / span, final_year=final)
    return dict(lineages=len(first), in_force=live(), policy=res)

def temporal():
    cheap = {}
    for r in read("l2_working_set.csv"):
        t = TIER.get(r["anchor"])
        if t: cheap[r["lineage"]] = min(t, cheap.get(r["lineage"], 9))
    iv = intervals(); births = [D.date.fromisoformat(r["birth"][:10]) for r in read("lineage_births.csv")]
    M = months(); tiers = [Counter(cheap[l] for l, s, e, *_ in iv if l in cheap and s <= t < e) for t in M]
    allx = [sum(s <= t < e for _, s, e, *_ in iv) for t in M]; act = [sum(b <= t for b in births) for t in M]
    lab = lineage_labels(); expl = [sum(s <= t < e for l, s, e, *_ in iv if lab.get(l) == "Y") for t in M]
    ev = Counter(r["kind"] for r in read("events.csv")); mech = Counter(r["mechanism"] for r in read("events.csv") if r["kind"] == "suppression")
    at = sorted((d, r) for *_, r, d in iv); n = len(at); q = 1.0; i = 0                 # Kaplan-Meier at three years
    while i < len(at) and at[i][0] <= 1095:
        t = at[i][0]; same = [r for d, r in at[i:] if d == t]; q *= 1 - sum(same) / n; n -= len(same); i += len(same)
    return dict(months=M, tiers=tiers, all=allx, expl=expl, cheap=cheap, tier1=tiers[-1][1], path=sum(tiers[-1].values()),
                first_tier1=next(t for t, c in zip(M, tiers) if c[1]), per100=(100 * allx[24] / act[24], 100 * allx[-1] / act[-1]),
                added=ev["suppression"], removed=ev["relaxation"], value=mech["value"], km3=q)
