r"""Fourth condition: with the exclusion removed, would the rule still fire on the attack?

Uses the text of each sampled rule at the version that was labelled
(results/l2_sample_rules.csv). For every item labelled exploitable on the first three
conditions, the script takes the filter block that holds the excluded value and asks
whether ONE event can satisfy both that block and the rule's selection. If it can, the
exclusion is what hides the event (Y). If it cannot, the rule would not have fired (N).

    python src/check_fourth_condition.py        # writes results/l2_fourth_condition.csv
"""
import csv, re, fnmatch, itertools, yaml
from collections import deque, Counter
R = "results/"
nb = lambda s: re.sub(r"\\+", r"\\", str("" if s is None else s))
aslist = lambda x: x if isinstance(x, list) else [x]

def globs(key, val):
    """(field, [requirement, ...]); each requirement is a list of alternative patterns."""
    f, *mods = key.split("|"); mods = [m.lower() for m in mods]
    if {"re", "cidr", "base64offset", "base64", "fieldref"} & set(mods): return f, None
    pats = []
    for v in aslist(val):
        v = nb(v).lower()
        if "contains" in mods: v = "*" + v + "*"
        elif "endswith" in mods: v = "*" + v
        elif "startswith" in mods: v = v + "*"
        pats.append(re.sub(r"\*+", "*", v))
    return f, ([[p] for p in pats] if "all" in mods else [pats])

def alternatives(block):
    """A block is a map (all keys must hold) or a list of maps (any may hold)."""
    out = []
    for it in aslist(block):
        if isinstance(it, dict): out.append([globs(k, v) for k, v in it.items()])
        else: out.append([("_keyword", [["*" + nb(it).lower() + "*"]])])
    return out

def step(p, states, c):
    n = set()
    for i in states:
        if i < len(p):
            if p[i] == "*": n.add(i)
            elif p[i] == "?" or p[i] == c: n.add(i + 1)
    return close(p, n)
def close(p, s):
    s = set(s); q = list(s)
    while q:
        i = q.pop()
        if i < len(p) and p[i] == "*" and i + 1 not in s: s.add(i + 1); q.append(i + 1)
    return frozenset(s)

def compatible(reqs):
    """Is there one string that matches at least one pattern in every requirement?"""
    for choice in itertools.islice(itertools.product(*reqs), 20000):
        ps = list(dict.fromkeys(choice)); alpha = set("".join(ps)) - set("*?") | {"~"}
        start = tuple(close(p, {0}) for p in ps); seen = {start}; q = deque([start])
        while q and len(seen) < 200000:
            st = q.popleft()
            if all(len(p) in s for p, s in zip(ps, st)): return True
            for c in alpha:
                n = tuple(step(p, s, c) for p, s in zip(ps, st))
                if all(n) and n not in seen: seen.add(n); q.append(n)
    return False

def positive(cond, names):
    """Selection blocks required by the condition, as a list of alternative sets."""
    t = re.findall(r"\(|\)|[^\s()]+", cond); pos = [0]
    def match(p): return [n for n in names if fnmatch.fnmatch(n, p)] if p != "them" else [n for n in names if not n.startswith("_")]
    def OR():
        a = AND()
        while pos[0] < len(t) and t[pos[0]].lower() == "or": pos[0] += 1; a = a + AND()
        return a
    def AND():
        a = NOT()
        while pos[0] < len(t) and t[pos[0]].lower() == "and":
            pos[0] += 1; b = NOT(); a = [x | y for x in a for y in b]
        return a
    def NOT():
        if t[pos[0]].lower() == "not": pos[0] += 1; ATOM(); return [frozenset()]
        return ATOM()
    def ATOM():
        w = t[pos[0]]; pos[0] += 1
        if w == "(": a = OR(); pos[0] += 1; return a
        if w.lower() in ("1", "all", "any") and pos[0] < len(t) and t[pos[0]].lower() == "of":
            ns = match(t[pos[0] + 1]); pos[0] += 2
            return [frozenset(ns)] if w.lower() == "all" else [frozenset([n]) for n in ns]
        return [frozenset([w])]
    return OR()

def judge(rule, field, literal):
    d = yaml.safe_load(rule); cond = d["condition"]; cond = cond[0] if isinstance(cond, list) else cond
    names = [k for k in d if k not in ("condition", "timeframe")]
    want = nb(literal).lower(); f0 = re.split(r"[|:]", field)[0].lower()
    used = set().union(*positive(cond, names)); blocks = []
    for n in names:
        if n in used: continue
        for alt in alternatives(d[n]):
            for i, (f, rq) in enumerate(alt):
                if f.lower() == f0 and rq and any(want in r for r in rq):
                    b = list(alt); b[i] = (f, [[want]] + [r for r in rq if want not in r]); blocks.append((n, b))
    if not blocks: return "?", "excluded value not found in a filter of the sampled rule text"
    unsure = False
    for n, blk in blocks:
        for sel in positive(cond, names):
            for combo in itertools.product(*[alternatives(d[s]) for s in sorted(sel)]):
                per = {}; opaque = False
                for f, rq in itertools.chain(blk, *combo):
                    if rq is None: opaque = True; continue
                    per.setdefault(f.lower(), []).extend(rq)
                if all(len(rq) < 2 or compatible(rq) for rq in per.values()):
                    if not opaque: return "Y", f"one event can match both {sorted(sel)} and {n}"
                    unsure = True
    return ("?", "depends on a regular expression, checked by hand") if unsure else ("N", "no single event can match the selection and this filter")

if __name__ == "__main__":
    norm = lambda v: (v or "").strip().upper()[:1]
    lab = list(csv.DictReader(open(R + "l2_worksheet.csv", encoding="utf-8")))
    rules = list(csv.DictReader(open(R + "l2_sample_rules.csv", encoding="utf-8")))
    out = []
    for i, (l, r) in enumerate(zip(lab, rules), 1):
        assert l["lineage"] == r["lineage"]
        if norm(l["exploitable"]) != "Y": continue
        v, why = judge(r["rule_at_version"], l["field"], l["literal"])
        out.append(dict(item=i, lineage=l["lineage"], field=l["field"], literal=nb(l["literal"]), anchor=l["anchor"], fires_without_exclusion=v, reason=why))
    w = csv.DictWriter(open(R + "l2_fourth_condition.csv", "w", newline="", encoding="utf-8"), fieldnames=out[0]); w.writeheader(); w.writerows(out)
    print("items checked:", len(out), dict(Counter(o["fires_without_exclusion"] for o in out)))
    for o in out:
        if o["fires_without_exclusion"] != "Y": print(" ", o["item"], o["lineage"], o["field"], o["literal"][:70], "|", o["fires_without_exclusion"], o["reason"])
