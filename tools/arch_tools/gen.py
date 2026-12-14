"""Generate the class appendix (markdown) and architecture_apply.py from objc.json, maps.json, class_roles.py."""
import json, sys, re, os
S = sys.argv[1]; OUT = "/Users/leeksov/Desktop/mvg/re/geo"
sys.path.insert(0, os.path.dirname(__file__))
from class_roles import ROLES
objc = json.load(open(f"{S}/objc.json")); maps = json.load(open(f"{S}/maps.json"))
SUBP = {  # subsystem for __PRETTY_FUNCTION__-mapped classes
 "GeoComplyClientInternal": "client", "GeoComplyClientHelper": "client", "GCSDKOperation": "ops", "GCLicenseOperation": "ops",
 "GCConfigurationOperation": "ops", "GCCheckingConfigurationOperation": "ops", "GCExtraInfoOperation": "ops", "GCLocationOperation": "ops",
 "GCMoreInfoOperation": "ops", "GCDeviceSignalsOperation": "ops", "GCDebuggerDetectionOperation": "rasp",
 "GCReverseEngineeringDetectionOperation": "rasp", "GCNetwork602ErrorOperation": "ops", "GCPackageSubmissionOperation": "ops",
 "GCGeoLocationRequestOperation": "ops", "GCWifiInfoOperation": "ops", "GCRSWifiInfoOperation": "risksentry",
 "GCLocationManager": "location", "GCTimeRecorder": "logging", "GCLogger": "logging", "GCRiskSentryLogger": "logging",
 "GCNearbyBeaconScanner": "beacon", "GCBluetoothManager": "beacon", "GCMyIPService": "myip", "GCLatencyBasedDetector": "latency",
 "GCLatencyCollector": "latency", "GCStunManager": "net", "GCSntpManager": "net", "GCNetworkStatusMonitor": "net",
 "GCInternetChecker": "net", "GCHttpTask": "net", "GCAuthChallengeDetector": "net", "GCGeoPacketProcessor": "packet",
 "GCConfigurationReader": "config", "GCCacheConfigurationManager": "config", "GCBootstrapLicenseManager": "risksentry",
 "GCBootstrapLicenseCDNLoader": "risksentry", "GCBarometerManager": "sensors", "GCAbsoluteBarometerManager": "sensors",
 "GCAccelerometerManager": "sensors", "GCGyroscopeManager": "sensors", "GCMagnetometerManager": "sensors"}
pretty = {v["renamed"]: k for k, v in maps["classes"].items()}
EXTRA_SEL = {  # tier-B selector names inferred from decompiled call sites (see architecture.md section 7)
 "dziqDq2Z": "sharedInstance", "obtbP6ZFDR6": "initWithVarsPool:", "ypGW5aZg": "log:level:line:function:",
 "EZC9qhz7S5": "logMessage:level:line:function:", "X5TK4xnCU": "logDelegate", "setX5TK4xnCU:": "setLogDelegate:",
 "TTRQEeTG": "configuration", "aEwd8kb9": "objectForVar:", "yvGl9SONUaz": "varsPool", "setYvGl9SONUaz:": "setVarsPool:",
 "Py1Qm847FN": "operationManager", "setPy1Qm847FN:": "setOperationManager:", "ix0GIxEmKeu": "logger", "setIx0GIxEmKeu:": "setLogger:",
 "f0IKZ1qUtU": "timeRecorder", "setF0IKZ1qUtU:": "setTimeRecorder:", "fJxsOnWv": "cacheConfigurationManager",
 "setFJxsOnWv:": "setCacheConfigurationManager:", "yhlNV0JngK": "clientHelper", "setYhlNV0JngK:": "setClientHelper:",
 "mFNHIkQGobPd": "latencyBasedDetector", "setMFNHIkQGobPd:": "setLatencyBasedDetector:",
 "K14Wh5e_uG": "enqueueGeolocationOperationsWithVarsPool:checkingConfigurationOperation:delegate:",
 "gvO7LpSd": "geolocationOperationsWithLicenseOperation:varsPool:delegate:", "g0M1TmfqZ": "licenseOperationWithVarsPool:delegate:",
 "Ps5DSRZIesyU": "isIdle", "QXUyuAQP283": "cancelAllOperations_", "iN1wlR70": "pendingRequestCount",
 "setIN1wlR70:": "setPendingRequestCount:", "HVX9xQ_X": "canSetLicense:", "C2xUeEhRuuA": "startGeolocationTransaction:",
 "R2ZrbcYUkD": "postPacket:withPackageDataService:retransmissionsCount:varsPool:",
 "t7b7pM43bKx": "postJSONRequest:completion:", "uUSdVh_Rx9g": "postXMLRequest:completion:",
 "DJDwbBB7KL": "geoLocationRequestOperationDidFailWithError:subCategory:serverError:",
 "JWi75_hG5qC": "metric", "Up_Z046Lafra": "initWithProtector:builder:",
}
for k, v in EXTRA_SEL.items():
    maps["selectors"].setdefault(k, v)
rows = []
for cn, c in sorted(objc["classes"].items(), key=lambda x: x[0].lower()):
    if cn in pretty:
        o = pretty[cn]; sub = SUBP.get(o, "risksentry" if "RiskSentry" in o else "?"); tier = "A*"
    elif ROLES.get(cn):
        o, sub, tier, _ = ROLES[cn]
    elif cn.startswith("GPB") or cn in ("G0fwXaf3So", "SUOn9mJEsJ"):
        o, sub, tier = (cn if cn.startswith("GPB") else "GPB*Root (protobuf file root)"), "protobuf", ""
    elif cn.startswith("RiskSentryInner"):
        o, sub, tier = cn, "protobuf", ""
    elif re.match(r'^(GC|GeoComply)', cn):
        o, sub, tier = cn, "public/model", ""
    else:
        o, sub, tier = "", "unclassified", ""
    sup = c["super"]; sup_o = pretty.get(sup) or (ROLES.get(sup) or (None,))[0]
    rows.append((cn, o, sup + (f" ({sup_o})" if sup_o else ""), len(c["ivars"]), len(c["cmethods"]), len(c["imethods"]), sub, tier))
with open(f"{S}/appendix.md", "w") as f:
    f.write("| class | original / proposed | superclass | ivars | +m | -m | subsystem | tier |\n|---|---|---|---:|---:|---:|---|---|\n")
    for r in rows:
        if r[6] == "protobuf" and r[0].startswith("GPB"): continue
        f.write("| `%s` | %s | `%s` | %d | %d | %d | %s | %s |\n" % (r[0], ("`" + r[1] + "`") if r[1] else "", r[2], r[3], r[4], r[5], r[6], r[7]))
import collections
print(collections.Counter(r[6] for r in rows)); print(sum(1 for r in rows if r[0].startswith("GPB")), "GPB")
# selector table
with open(f"{S}/selectors.md", "w") as f:
    for k, v in sorted(maps["selectors"].items(), key=lambda x: x[1].lower()):
        f.write(f"| `{k}` | `{v}` |\n")
# ---------------- apply script
renames = []  # (ea, name, cmt)
for cn, c in objc["classes"].items():
    o = pretty.get(cn) or (ROLES.get(cn) or (None,))[0]
    tier = "A" if cn in pretty else (ROLES.get(cn) or (0, 0, ""))[2]
    for k, lst in (("+", c["cmethods"]), ("-", c["imethods"])):
        for m in lst:
            if not m["addr"]: continue
            sel = maps["selectors"].get(m["sel"])
            if not o and not sel: continue
            if o and tier not in ("A", "B"): o2 = None
            else: o2 = o
            if not o2 and not sel: continue
            new = f"{k}[{o2 or cn} {sel or m['sel']}]"
            renames.append((int(m["addr"], 16), new, f"{k}[{cn} {m['sel']}]", tier if o2 else "sel"))
blocks = []
for f_, lst in maps["blocks"].items():
    a = int(f_[4:], 16)
    nm = lst[0]
    blocks.append((a, nm))
cls_cmts = []
for cn in objc["classes"]:
    if cn in pretty:
        cls_cmts.append((cn, pretty[cn], "A", "__PRETTY_FUNCTION__ strings referenced by its methods"))
    elif ROLES.get(cn):
        o, sub, tier, ev = ROLES[cn]; cls_cmts.append((cn, o, tier, ev))
with open(f"{OUT}/architecture_apply.py", "w") as f:
    f.write('''"""Proposed names for GeoComplySDK renamed ObjC classes/methods (see re/geo/architecture.md).
Generated by re/geo/arch_tools/gen.py. Do NOT run on the shared GUI DB without review.
- Methods of classes mapped via __PRETTY_FUNCTION__ log strings (tier A) are renamed to -[OrigClass sel].
- Obfuscated selectors whose clear name is known (same selector name is shared by all classes) are translated.
- Tier B class names (strong functional evidence) are applied only if APPLY_TIER_B is True.
- Block functions (sub_*) referencing a '..._block_invoke' pretty string get a readable name.
"""
import idc, ida_name
APPLY_TIER_B = True
FLAGS = idc.SN_NOWARN | idc.SN_FORCE | getattr(idc, "SN_NOCHECK", 0)
''')
    f.write("METHODS = [  # (ea, new_name, old_name, tier)\n")
    for a, n, old, t in sorted(renames): f.write(f"  (0x{a:x}, {n!r}, {old!r}, {t!r}),\n")
    f.write("]\nBLOCKS = [\n")
    for a, n in sorted(blocks): f.write(f"  (0x{a:x}, {n!r}),\n")
    f.write("]\nCLASSES = [  # (renamed, proposed, tier, evidence)\n")
    for x in sorted(cls_cmts): f.write(f"  {x!r},\n")
    f.write("]\n")
    f.write(r'''
def _ok(t):
    return t in ("A", "sel") or (t == "B" and APPLY_TIER_B)

def main():
    n = 0
    for ea, new, old, t in METHODS:
        if not _ok(t):
            continue
        if idc.get_name(ea) != old:
            print("skip (name changed)", hex(ea), idc.get_name(ea)); continue
        if idc.set_name(ea, new, FLAGS):
            idc.set_cmt(ea, "orig: " + old, 1); n += 1
    for ea, pf in BLOCKS:
        nm = pf.replace("-[", "").replace("+[", "").replace("]", "").replace(" ", "__").replace(":", "_")
        if idc.get_name(ea).startswith("sub_"):
            idc.set_name(ea, nm, FLAGS); idc.set_cmt(ea, pf, 1); n += 1
    for cls, prop, t, ev in CLASSES:
        if t in ("C",) or (t == "B" and not APPLY_TIER_B):
            continue
        ea = idc.get_name_ea_simple("_OBJC_CLASS_$_" + cls)
        if ea != idc.BADADDR:
            idc.set_cmt(ea, "%s [%s] %s" % (prop, t, ev), 1); n += 1
    print("architecture_apply: %d changes" % n)

main()
''')
print(len(renames), "method renames;", len(blocks), "blocks;", len(cls_cmts), "class comments")
