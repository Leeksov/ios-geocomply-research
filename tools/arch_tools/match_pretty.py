"""Match __PRETTY_FUNCTION__ strings (-[OrigClass sel]) to renamed ObjC classes by selector overlap
and by code xrefs (function start == method IMP)."""
import json, re, sys
objc = json.load(open(sys.argv[1]))
strs = json.load(open(sys.argv[2]))["strings"]
pf = {}
for x in strs:
    m = re.match(r'^([+-])\[(\S+) ([^\]]+)\](.*)$', x["text"])
    if m:
        pf.setdefault(m[2], []).append({"kind": m[1], "sel": m[3], "suffix": m[4], "addr": x["addr"], "xf": x["xref_funcs"]})
imp2m = {}
for n, c in objc["classes"].items():
    for k, lst in (("+", c["cmethods"]), ("-", c["imethods"])):
        for mm in lst:
            if mm["addr"]:
                imp2m[int(mm["addr"], 16)] = (n, k, mm["sel"])
res = {}
for orig, lst in sorted(pf.items()):
    sels = {(e["kind"], e["sel"]) for e in lst}
    scores = []
    for n, c in objc["classes"].items():
        have = {("+", m["sel"]) for m in c["cmethods"]} | {("-", m["sel"]) for m in c["imethods"]}
        ov = sels & have
        # ignore trivial selectors
        ov2 = {s for s in ov if s[1] not in ("init", "dealloc", "description", "start", "cancel", "main")}
        if ov2:
            scores.append((len(ov2), n, sorted(s[1] for s in ov2)))
    scores.sort(reverse=True)
    xr = []
    for e in lst:
        for f in e["xf"]:
            if f.startswith("sub_"):
                a = int(f[4:], 16)
                if a in imp2m:
                    xr.append((e["sel"], imp2m[a]))
    res[orig] = {"n_strings": len(lst), "sels": sorted(f"{k}{s}" for k, s in sels), "candidates": scores[:4], "xref_imps": xr}
json.dump(res, open(sys.argv[3], "w"), indent=1)
for o, r in res.items():
    best = r["candidates"][0] if r["candidates"] else None
    print(f"{o:40} n={r['n_strings']:3} best={best[1] if best else '-'} ov={best[0] if best else 0}/{len(r['sels'])} "
          f"2nd={r['candidates'][1][1]+':'+str(r['candidates'][1][0]) if len(r['candidates'])>1 else ''} xr={set(x[1][0] for x in r['xref_imps'])}")
