r"""Refined scan: tier-1 exclusion in an acting-binary field, not gated by a protected
path in the same filter block. scan_naive.py gives the unrefined count mentioned in the paper.
Still includes rename-detection rules, reported separately.
    python src/scan_current_corpus.py <sigma-clone> [out.csv] [categories.csv] [--tree rules-threat-hunting]
Recognises Windows filenames and paths only.
"""
import sys,glob,yaml,re,collections,csv,json,os
name_only=re.compile(r"^\*?\\[^\\:/]+\.\w+$")
userwrite=re.compile(r"\\AppData\\|\\Temp\\|\\Users\\|%APPDATA%|%TEMP%",re.I)
protected=re.compile(r"system32|syswow64|\\windows\\|program files",re.I)
ACT=("image","sourceimage","originalfilename","processname")
vals=lambda x:[x] if isinstance(x,str) else ([v for e in x for v in vals(e)] if isinstance(x,list) else [])
tree="rules/windows"
if "--tree" in sys.argv:
  i=sys.argv.index("--tree"); tree=sys.argv[i+1]; del sys.argv[i:i+2]
root=sys.argv[1]; cat=collections.defaultdict(lambda:[0,0,0]); out=[]; c=collections.Counter()
for f in sorted(glob.glob(root+"/"+tree+"/**/*.yml",recursive=True)):
  rel=os.path.relpath(f,root).replace("\\","/"); k0=(rel.split("/")+["",""])[2]
  for d in yaml.safe_load_all(open(f,encoding="utf-8")):
    if not isinstance(d,dict) or not isinstance(d.get("detection"),dict): continue
    det=d["detection"]; cat[k0][0]+=1
    if "not" not in str(det.get("condition","")): continue
    ks=[k for k in det if k!="condition" and ("filter" in k.lower() or "exclu" in k.lower())]
    if not ks: continue
    cat[k0][1]+=1; names=[]; paths=[]; field=""
    for k in ks:
      b=det[k]
      for bd in ([b] if isinstance(b,dict) else [x for x in (b or []) if isinstance(x,dict)]):
        if protected.search(" ".join(v for x in bd.values() for v in vals(x))): continue
        for fl,v in bd.items():
          if fl.lower().split("|")[0] not in ACT: continue
          n=[s for s in vals(v) if name_only.match(s.strip())]; p=[s for s in vals(v) if userwrite.search(s)]
          if n or p: field=field or fl; names+=n; paths+=p
    if names or paths:
      cat[k0][2]+=1; ren="renamed" in os.path.basename(f)
      c["rules"]+=1; c["with_name"]+=bool(names); c["path_only"]+=not names; c["rename_detection"]+=ren
      out.append([rel,k0,d.get("title",""),field,(names or paths)[0],"bare-name" if names else "user-writable",names[0].strip().lstrip("*\\") if names else "","yes" if ren else "no"])
tot=[sum(v[i] for v in cat.values()) for i in range(3)]
print("rules, with exclusion, refined:",tot,dict(c))
if len(sys.argv)>2:
  w=csv.writer(open(sys.argv[2],"w",newline="",encoding="utf-8")); w.writerow(["rule_file","category","title","excluded_field","excluded_value","anchor","synthesised_name","rename_detection_rule"]); w.writerows(out)
if len(sys.argv)>3:
  w=csv.writer(open(sys.argv[3],"w",newline="",encoding="utf-8")); w.writerow(["category","rules","with_exclusion","refined"]); w.writerows([k,*v] for k,v in sorted(cat.items(),key=lambda x:-x[1][2]))
