"""Per-class profile: decoded methods, ivars, strings used, selectors sent, classes referenced."""
import json, re, sys, collections
S = sys.argv[1]
objc = json.load(open(f"{S}/objc.json")); maps = json.load(open(f"{S}/maps.json"))
strs = {x["addr"]: x for x in json.load(open("/Users/leeksov/Desktop/mvg/re/geo_strings.json"))["strings"]}
r2 = json.load(open(f"{S}/r2.json")); r3 = json.load(open(f"{S}/r3.json"))
refnames = {a: n for a, n in r2[-1]["res"]}
selmap = maps["selectors"]; rev = {v["renamed"]: k for k, v in maps["classes"].items()}
fstr = collections.defaultdict(set); fsel = collections.defaultdict(set); fcls = collections.defaultdict(set)
for x in r2[:-1]:
    t = strs[x["req"]["ea"]]["text"]
    for frm, f, ty in x["res"]:
        if f: fstr[f].add(t)
pool = json.load(open(f"{S}/poolstrs.json"))
for x in json.load(open(f"{S}/r6.json")):
    t = pool[x["req"]["ea"]]
    for frm, f, ty in x["res"]:
        if f: fsel[f].add(t)
for x in r3:
    n = refnames[x["req"]["ea"]]
    for frm, f, ty in x["res"]:
        if not f: continue
        if n.startswith("selRef_"):
            fsel[f].add(n[7:])
        else:
            fcls[f].add(n[9:])
def dsel(s):
    return selmap.get(s, s)
def dcls(c):
    return rev.get(c, c)
prof = {}
for cn, c in objc["classes"].items():
    if cn.startswith("GPB") or cn.startswith("RiskSentryInner"): continue
    p = {"name": cn, "orig": dcls(cn), "super": c["super"], "super_orig": dcls(c["super"]), "protocols": c["protocols"],
         "ivars": [i["decl"] for i in c["ivars"]], "props": [f'{x["type"]} {x["name"]}' for x in c["props"]],
         "methods": [], "strings": set(), "sends": set(), "classrefs": set()}
    for k, lst in (("+", c["cmethods"]), ("-", c["imethods"])):
        for m in lst:
            fn = f"{k}[{cn} {m['sel']}]"
            p["methods"].append(f"{k}{m['sel']}" + (f" ={dsel(m['sel'])}" if m['sel'] in selmap else "") + f" @{m['addr']}")
            p["strings"] |= fstr.get(fn, set()); p["sends"] |= {dsel(s) for s in fsel.get(fn, set())}
            p["classrefs"] |= {dcls(x) for x in fcls.get(fn, set())}
    for k in ("strings", "sends", "classrefs"): p[k] = sorted(p[k])
    prof[cn] = p
json.dump(prof, open(f"{S}/profile.json", "w"), indent=1)
# function-level for later
json.dump({"fstr": {k: sorted(v) for k, v in fstr.items()}, "fsel": {k: sorted(v) for k, v in fsel.items()},
           "fcls": {k: sorted(v) for k, v in fcls.items()}}, open(f"{S}/funcrefs.json", "w"))
print(len(prof), len(fstr), len(fsel))
