"""Build class/selector/block maps from pretty-function string xrefs (idaq xrefs_to results)."""
import json, re, sys
objc = json.load(open(sys.argv[1])); px = json.load(open(sys.argv[2])); out = sys.argv[3]
cls_votes, sel_map, blocks, cfuncs = {}, {}, {}, {}
for text, funcs in px:
    m = re.match(r'^([+-])\[(\S+) ([^\]]+)\](.*)$', text)
    kind, orig, sel, suf = m.groups()
    for f in funcs:
        fm = re.match(r'^([+-])\[(\S+) ([^\]]+)\]$', f)
        if fm and not suf:
            cls_votes.setdefault(orig, {}).setdefault(fm[2], 0)
            cls_votes[orig][fm[2]] += 1
            if fm[3] != sel:
                sel_map.setdefault(fm[3], set()).add(sel)
        elif f.startswith("sub_"):
            if suf:
                blocks.setdefault(f, set()).add(f"{kind}[{orig} {sel}]{suf}")
            else:
                cfuncs.setdefault(f, set()).add(f"{kind}[{orig} {sel}]")
clsmap = {}
for o, v in cls_votes.items():
    best = max(v, key=v.get)
    clsmap[o] = {"renamed": best, "votes": v}
conf = {k: sorted(v) for k, v in sel_map.items() if len(v) > 1}
res = {"classes": clsmap, "selectors": {k: sorted(v)[0] for k, v in sel_map.items()}, "selector_conflicts": conf,
       "blocks": {k: sorted(v) for k, v in blocks.items()}, "c_funcs": {k: sorted(v) for k, v in cfuncs.items()}}
json.dump(res, open(out, "w"), indent=1)
print(len(clsmap), "classes;", len(res["selectors"]), "selectors;", len(conf), "conflicts;", len(blocks), "blocks")
for o, v in sorted(clsmap.items()):
    print(f"  {o:40} -> {v['renamed']:14} {v['votes'] if len(v['votes'])>1 else ''}  super={objc['classes'][v['renamed']]['super']}")
print(conf)
