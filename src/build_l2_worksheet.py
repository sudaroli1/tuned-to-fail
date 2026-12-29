r"""
Build the L2 exploitability worksheet used for labelling.

The ratchet paper measured *reachability* (can an exclusion be satisfied). L2 adds
*utility* (does the technique still run once the exclusion is satisfied). This module
assembles the working set — one row per path-valued exclusion literal, joined to the
rule's ATT&CK technique and its anchor class — and draws a stratified sample for hand
labelling.

It reuses the existing pipeline rather than reloading the corpus. Run it inside the
notebook session where `sup2` already exists:

    from build_l2_worksheet import build
    build(sup2)                      # writes results/l2_working_set.csv + l2_worksheet.csv

Outputs
  results/l2_working_set.csv   every path literal: lineage, rule, field, literal,
                               anchor, techniques, tactic  (the full frame)
  results/l2_worksheet.csv     a stratified sample with empty label columns:
                               reachable, utility_retained, non_neutralising,
                               exploitable, reason

The label columns are left blank on purpose — they are filled by hand against the
rubric in FROZEN_L2_RUBRIC.md.
"""

import csv
import json
import pathlib
import random
import re
from collections import Counter, defaultdict

from forgeability import additions, anchor, classify, is_path_field
from detector import literals

TECH = re.compile(r'attack\.(t\d{4}(?:\.\d{3})?)$', re.I)
TACTIC = re.compile(r'attack\.([a-z][a-z0-9_-]+)$', re.I)


def _tags(lineage, tag_index):
    tags = tag_index.get(lineage, [])
    techs = sorted({m.group(1).upper() for t in tags if (m := TECH.match(t))})
    tactics = sorted({m.group(1) for t in tags
                      if (m := TACTIC.match(t)) and not TECH.match(t)})
    return techs, tactics


def build(sup2, results_dir=None, sample_size=180, seed=42):
    here = pathlib.Path(__file__).resolve().parent
    results = pathlib.Path(results_dir) if results_dir else here.parent / "results"
    tag_index = json.load(open(results / "lineage_attack_tags.json", encoding="utf-8"))

    rows = []
    for s, field, pred in additions(sup2):
        cid, _ = classify(field)
        if cid != 1 or not is_path_field(field):
            continue                       # path-valued exclusions only, for L2 v1
        techs, tactics = _tags(s["lineage_id"], tag_index)
        for v in literals(pred):
            rows.append({
                "lineage": s["lineage_id"],
                "rule": s.get("rule_canonical", ""),
                "version_b": s["version_b"],
                "field": field,
                "literal": v,
                "anchor": anchor(v),
                "techniques": ";".join(techs),
                "primary_technique": techs[0] if techs else "",
                "tactic": tactics[0] if tactics else "",
            })

    # full frame
    cols = ["lineage", "rule", "version_b", "field", "literal", "anchor",
            "techniques", "primary_technique", "tactic"]
    full = results / "l2_working_set.csv"
    with open(full, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {full}  ({len(rows)} path literals)")

    # stratify by anchor x tactic; sample proportionally, min 1 per non-empty stratum
    strata = defaultdict(list)
    for r in rows:
        strata[(r["anchor"], r["tactic"] or "untagged")].append(r)
    total = len(rows)
    rng = random.Random(seed)
    sample = []
    for key, bucket in strata.items():
        take = max(1, round(sample_size * len(bucket) / total))
        take = min(take, len(bucket))
        sample.extend(rng.sample(bucket, take))
    rng.shuffle(sample)

    label_cols = ["reachable", "utility_retained", "non_neutralising",
                  "exploitable", "reason"]
    sheet = results / "l2_worksheet.csv"
    with open(sheet, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols + label_cols)
        w.writeheader()
        for r in sample:
            w.writerow({**r, **{c: "" for c in label_cols}})
    print(f"wrote {sheet}  ({len(sample)} sampled for labelling)")

    print("\nsample composition by anchor:")
    for k, n in Counter(r["anchor"] for r in sample).most_common():
        print(f"  {k:<24} {n}")
    print("\nsample composition by tactic:")
    for k, n in Counter(r["tactic"] or "untagged" for r in sample).most_common():
        print(f"  {k:<28} {n}")
    return rows, sample


if __name__ == "__main__":
    raise SystemExit("Import and call build(sup2) from the notebook session "
                     "where sup2 is already computed.")
