r"""Scan the CURRENT SigmaHQ Windows corpus for the tier-1 (name-only/user-writable)
exclusion pattern, synthesise an evasive name per matching rule, and report
by-category prevalence.
    git clone --depth 1 https://github.com/SigmaHQ/sigma.git /tmp/sigma
    python src/scan_current_corpus.py /tmp/sigma
"""
import os,re,sys,glob,yaml
from collections import defaultdict
base=(sys.argv[1] if len(sys.argv)>1 else "/tmp/sigma")+"/rules/windows"
name_only=re.compile(r"^\*?\\[^\\:/]+\.\w+$")
userwrite=re.compile(r"\\AppData\\|\\Temp\\|\\Users\\|%APPDATA%|%TEMP%",re.I)
vals=lambda x:[x] if isinstance(x,str) else ([v for e in x for v in vals(e)] if isinstance(x,list) else [])
tot=excl=pat=0; bycat=defaultdict(lambda:[0,0,0]); synth=[]
for f in glob.glob(base+"/**/*.yml",recursive=True):
    f=f.replace("\\","/")
    cat=f.split("/windows/")[1].split("/")[0]
    try: docs=list(yaml.safe_load_all(open(f,encoding="utf-8")))
    except Exception: continue
    for d in docs:
        if not isinstance(d,dict): continue
        det=d.get("detection")
        if not isinstance(det,dict): continue
        tot+=1; bycat[cat][0]+=1
        if "not" not in str(det.get("condition","")): continue
        fk=[k for k in det if k!="condition" and ("filter" in k.lower() or "exclu" in k.lower())]
        if not fk: continue
        excl+=1; bycat[cat][1]+=1; found=False; ev=None
        for k in fk:
            blk=det[k]; dicts=[blk] if isinstance(blk,dict) else [x for x in (blk or []) if isinstance(x,dict)]
            for bd in dicts:
                for field,v in bd.items():
                    if "image" in field.lower():
                        for s in vals(v):
                            if name_only.match(s.strip()): found=True; ev=ev or s.strip().lstrip("*\\")
                    if userwrite.search(" ".join(vals(v))): found=True
        if found:
            pat+=1; bycat[cat][2]+=1
            if ev and len(synth)<10: synth.append((os.path.basename(f),ev))
print(f"ALL windows rules {tot}; with-excl {excl}; tier-1 pattern {pat} ({100*pat/excl:.0f}% of excluded, {100*pat/tot:.0f}% of all)")
for c in sorted(bycat,key=lambda k:-bycat[k][2])[:8]: print(f"  {c:<20} {bycat[c]}")
print("synthesised evasive names:", synth[:6])
