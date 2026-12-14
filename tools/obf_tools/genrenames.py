"""Build the GeoComplySDK rename map (classes, methods, blocks/bodies) from the collected evidence."""
import json, re, sys, collections, struct
sys.path.insert(0, "/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
S = sys.argv[1]
m = MachO("/Users/leeksov/Desktop/mvg/samples/geo/GeoComplySDK_deflat")
o = json.load(open(S + "/objc.json"))
pf = json.load(open(S + "/pfmap.json"))
C = {c["name"]: c for c in o["classes"]}

classes = {}   # obf -> (new, evidence, conf)
def setc(obf, new, ev, conf):
    if obf in classes or obf not in C:
        return
    classes[obf] = (new, ev, conf)

# 1. __PRETTY_FUNCTION__ strings left in plaintext (original names) ------------------------
for obf, orig in pf["classes"].items():
    setc(obf, orig, "__PRETTY_FUNCTION__ strings referenced from its methods", "S")
# 2. operation names set by the class itself (setCurT_GDiodpd:/queue labels) ---------------
OPN = {"X2G9QFR4Y": "GCTrueIpOperation", "htjng8p7bDwx": "GCWifiInfoOperation", "KH__vwwiWFwf": "GCExtraInfoOperation",
       "vxr_9ks5hfgA": "GCPingOperation", "mHCUxqUqxj": "GCDnsInfoOperation", "WEqPWMfCR": "GCCellularIPOperation",
       "ACfuKbHqkksK": "GCRunningProcessOperation", "j0qVaOvlhmIN": "GCNetworkServiceOperation",
       "qYi_9mnI": "GCEthernetIpOperation", "j4X28NK3lm6m": "GCLogSubmissionOperation",
       "YrXfKdXj5Tss": "GCJailbreakDetectionOperation", "pb5wRpZn": "GCDeviceSignalsOperation",
       "Zpqmd1MpX": "GCDNSValidationOperation", "WM9jWRbEw": "GCFAASInfoOperation", "XqI5ftSI": "GCSntpOperation",
       "J3WL4Hw0q": "GCCancelGeoLocationRequestOperation", "SQX9IBYpya": "GCDebuggerDetectionOperation",
       "QrOrh7Npq": "GCReverseEngineeringDetectionOperation", "rKHkPtxz7KAF": "GCMoreInfoOperation",
       "ozuTQaQBE": "GCCheckingConfigurationOperation", "VRshNmeAM": "GCConfigurationOperation",
       "gD1sFC81": "GCLicenseOperation", "k7f45eX2D9Y": "GCGeoLocationRequestOperation",
       "dcEs18oyiwkR": "GCPackageSubmissionOperation", "uD2jXpKoP": "GCLocationOperation"}
for k, v in OPN.items():
    setc(k, v, "operation name string passed to -[GCSDKOperation setCurT_GDiodpd:] / queue label", "S")
QN = {"Zm2veqHH2F9": "GCCodeInjectionManager", "ekX234stO": "GCCellIPCollector", "pJ06oVQn": "GCWifiInfoCollector",
      "pueVN8mLsROX": "GCDiagnosticsPhoneCollector", "s_TVIdbBji_1": "GCPubIPCollector", "UH0oeTHQ4II": "GCPingCollector",
      "xE7wXn5qqxhF": "GCNtpCollector", "yrkYJiNCTvS3": "GCDiagnosticsBatteryCollector", "izk5IkYJMt": "GCPCCCollector",
      "M04m5HQIr": "GCHCCCollector"}
for k, v in QN.items():
    setc(k, v, "derived from the NSOperationQueue name it creates (<Name>OperationQueue / <X>OpQueue)", "S")
# 3. NSError domain / log tags -------------------------------------------------------------
DOM = {"Mz8wkhL9": ("GCRiskSentryConfigDecryptor", "error domain com.geocomply.risksentry.config.decryptor"),
       "yTeyTYHk": ("GCRiskSentryConfigEncryptor", "error domain com.geocomply.risksentry.config.encryptor; SecRandomCopyBytes"),
       "S3Yq9Q0omE": ("GCBootstrapLicenseDecryptor", "error domain com.geocomply.bootstraplicense.decryptor"),
       "nxiDKPNV": ("GCRiskSentryConfig", "error domain com.geocomply.risksentry.config.model; config model ivars"),
       "trcmiIPazSw": ("GCBootstrapLicense", "error domain com.geocomply.bootstraplicense.model; publicKey ivar"),
       "P_CBpoR2ZT9": ("GCReachability", "domain com.geocomply.reachability; SCNetworkReachability ivar"),
       "P08bN_cnjjh": ("GCNetworkQualityPathMonitor", "queue com.geocomply.NetworkQualityCollector.pathMonitor; nw_path_monitor"),
       "wWXnP92pm3": ("GCAppMetricCollector", "queue/domain com.geocomply.appmetric.collector"),
       "gYBwyzb7": ("GCRiskSentryLogUploader", "'GCRiskSentryLog'; NSURLSession upload ivars (owned by GCRiskSentryLogger)")}
for k, (v, ev) in DOM.items():
    setc(k, v, ev, "S" if k not in ("gYBwyzb7", "P08bN_cnjjh") else "S/G")
# 4. RiskSentry feature classes: -featureType string (protocol pGietevld) -------------------
for c in o["classes"]:
    ms = {x["sel"]: x for x in c["imethods"]}
    if "jBcvrZsca" in ms:
        fp = ms["jBcvrZsca"].get("fp", {})
        t = (fp.get("cfstrings") or fp.get("dec") or ["?"])[0]
        tn = (ms.get("type", {}).get("fp", {}).get("cfstrings") or ["?"])[0]
        setc(c["name"], "GCRSFeature_" + re.sub(r"\W", "_", t),
             "RiskSentry feature: featureType returns '%s', type id %s" % (t, tn), "S")
# 5. hand-classified utility classes (descriptive names, not originals) --------------------
MAN = {"gtrLuv4udr": ("GCSysctlInfo", "all methods are sysctlbyname()/host_statistics64 wrappers (hw.*, kern.*, mem/swap stats)"),
       "YduilTFT": ("GCNetworkInterfaceInfo", "getifaddrs/inet_ntop, res_9_* DNS servers, CNCopyCurrentNetworkInfo, CFHost lookups, CTCellularData"),
       "KJ4HERlo": ("GCSecureEnclaveKeyHelper", "SecKeyCreateRandomKey+SecAccessControl, SecKeyCreateSignature/Verify, LAContext canEvaluatePolicy"),
       "ZZAXERknlw7N": ("GCRSAKeyHelper", "SecKeyCreateWithData from PEM text (strips header/newlines)"),
       "xLd2HhMPC": ("IXGuardRASP", "iXGuard-injected RASP routines (+z1MH5mNw, +UVA2sgG3ptn): dlsym table, raw svc, brk #1 traps"),
       "FvAr6SFVlXME": ("GCCryptoKitAESGCM", "Swift CryptoKit AES.GCM seal/open + SymmetricKey(256) bridge"),
       "yDsnBH5i": ("GCDispatchTimer", "dispatch_source timer wrapper (fire/invalidate/timeInterval/createdAt)"),
       "FXH2dGvpA": ("GCAsyncOperationBase", "NSOperation subclass with isExecuting/isFinished KVO plumbing only"),
       "VKF6CKAK": ("GCCloudSyncLoader", "string 'GCCloudSyncLoader' in its methods; NSUbiquitous/cloud state dict"),
       "UA3ECWd7ZJ": ("GCUbiquitousKVStore", "NSUbiquitousKeyValueStore ivar + lock"),
       "yLQlvuxx5uor": ("GCCallObserver", "CXCallObserverDelegate, CXCallObserver ivar"),
       "eiHS5Hr0EF": ("GCBluetoothManager", "CBCentralManagerDelegate"),
       "zDYyTnKSz89M": ("GCTelephonyInfo", "CTTelephonyNetworkInfo ivar"),
       "q2w2_98bUs2": ("GCURLSessionManager", "NSURLSession + NSURLSessionWebSocketDelegate, NSHashTable<GCURLSessionManagerDelegate>"),
       "G0baRAz449": ("GCMotionManager", "CMMotionManager subclass"),
       "zKUC8Wzot8": ("GCAltimeter", "CMAltimeter subclass"), "I0b4TLK1T": ("GCAltimeter2", "CMAltimeter subclass"),
       "qOZoiHwO": ("GCAltimeter3", "CMAltimeter subclass"),
       "Jxb67c3j": ("GCGyroData", "CMGyroData subclass"), "W2O8CFPZ": ("GCMagnetometerData", "CMMagnetometerData subclass"),
       "jOhdDSGQx_K": ("GCAccelerometerData", "CMAccelerometerData subclass"), "PWhQVCXZ": ("GCAltitudeData", "CMAltitudeData subclass"),
       "eevcqQl9": ("GCAbsoluteAltitudeData", "CMAbsoluteAltitudeData subclass"),
       "M6aVGmrd": ("GCBodyInputStream", "NSInputStream subclass + NSStreamDelegate"),
       "OS4q9WhuL": ("GCUdpSocket", "CFSocket ivars; 'GCUdpSocketError'"), "ObtFanF4D5": ("GCTcpSocket", "CFSocket ivars; 'GCTcpSocketError'"),
       "mqyLUtRdJx0": ("GCNtpAssociation", "GCNtpTime ivars (sntp)"),
       "BrYAVDlORyN": ("GCKeyPair", "publicKey/privateKey SecKeyRef ivars"),
       "G9ShDfkMg": ("GCKeychainItem", "service/label/data ivars; 'GCKeychain' error strings"),
       "iO9k8wIHqKH6": ("GCXMLDictParser", "NSXMLParserDelegate building NSMutableDictionary"),
       "dUmBzyZk_": ("GCSDKOperation", "PF strings"), }
for k, (v, ev) in MAN.items():
    setc(k, v, ev, "S-desc")

# ---- methods -------------------------------------------------------------------------------
imp2 = {}
for c in o["classes"]:
    for k, p in (("imethods", "-"), ("cmethods", "+")):
        for mt in c[k]:
            if mt["imp"]:
                imp2[mt["imp"]] = (p, c["name"], mt["sel"], mt["types"])
methods = {}   # imp -> (newname, old, evidence)
selmap = {}
for x in pf["methods"]:
    a = int(x["imp"], 16)
    p, cn, sel, _ = imp2[a]
    orig = re.match(r"^[-+]\[[^ ]+ ([^\]]+)\]", x["orig"]).group(1)
    methods[a] = (orig, "PF", "S")
    if sel != orig:
        selmap.setdefault(sel, set()).add(orig)
selmap = {k: v.pop() for k, v in selmap.items() if len(v) == 1}
# accessor-derived property renames: setA: -> setB:  => getter A -> b
prop = {}
for k, v in list(selmap.items()):
    if k.startswith("set") and v.startswith("set") and k.endswith(":") and v.endswith(":") and k.count(":") == 1:
        a, b = k[3:-1], v[3:-1]
        prop[a[0].lower() + a[1:] if False else a] = b[0].lower() + b[1:]
for a, (p, cn, sel, ty) in imp2.items():
    if a in methods:
        continue
    if sel in selmap:
        methods[a] = (selmap[sel], "selector shared with a PF-named method (iXGuard renames selectors globally)", "S")
    elif sel in prop:
        methods[a] = (prop[sel], "getter of a property whose setter was named by PF", "S")
    elif sel.startswith("set") and sel.endswith(":") and sel[3:-1] in prop:
        methods[a] = ("set" + prop[sel[3:-1]][0].upper() + prop[sel[3:-1]][1:] + ":", "setter of a PF-named property", "S")
# protocol pGietevld/HL6akkYMgDQ/jRcYg71MlwJJ (RiskSentry feature protocol) – descriptive
FEAT = {"jBcvrZsca": "featureType", "dwr4xcrVX": "fillRequest:", "rEZvBT_okVT": "isEqualToFeature:typeConfig:",
        "Y_sgfEZ9": "collectionOperations", "fBQ8NfvrmZv": "updateWithResult:"}
for a, (p, cn, sel, ty) in imp2.items():
    if a not in methods and sel in FEAT and "jRcYg71MlwJJ" in C[cn]["protocols"] + ["jRcYg71MlwJJ"]:
        if sel == "rEZvBT_okVT" and "selmap" and "rEZvBT_okVT" in selmap:
            continue
        methods[a] = (FEAT[sel], "RiskSentry feature protocol method (descriptive; behaviour: %s)" % sel, "S-desc")
# hand-named utility methods
HM = {("gtrLuv4udr", "rF6dAhCagj"): "sysctlString:", ("gtrLuv4udr", "vM32Z6w7dbO"): "sysctlInt32String:",
      ("gtrLuv4udr", "HODI53Gk"): "sysctlInt64String:", ("gtrLuv4udr", "YkWrudSQZe"): "sysctlUInt64String:",
      ("gtrLuv4udr", "G8YKhIygWd"): "cpuArchitecture", ("gtrLuv4udr", "o15R6typiW"): "sysctlLoadAvgString:",
      ("gtrLuv4udr", "rhWCMD6b"): "memoryStatistics", ("gtrLuv4udr", "oD5OumnBahh"): "swapUsage",
      ("gtrLuv4udr", "eEnp9J3m"): "kernelAndNetInfo", ("gtrLuv4udr", "ATJCCap19R"): "hardwareAndCpuInfo",
      ("YduilTFT", "DIu0mJq3wf5"): "interfaceNamesWithPrefix:", ("YduilTFT", "ZLHywLhMm0sc"): "addressOfInterface:ipv6:",
      ("YduilTFT", "Dll2R7uRIcm7"): "addressInfoFromIfaddr:", ("YduilTFT", "cbnVVpcCZ"): "flagsStringFromIfaddr:",
      ("YduilTFT", "r_p4yr8VpwJ"): "cellularInterfacePrefix", ("YduilTFT", "yqMGeIoQ"): "wifiInterfaceName",
      ("YduilTFT", "YN9yI9uFtu"): "currentWiFiInfo", ("YduilTFT", "gqaSsfvJRPh"): "supportedInterfaces",
      ("YduilTFT", "I_pbnHMCgu"): "networkInfoForInterface:", ("YduilTFT", "weprVQqNNM"): "dnsServers",
      ("YduilTFT", "ZyY7Hzrt"): "resolveHost:family:", ("YduilTFT", "axSVROJz6wcS"): "gethostbyname:outCount:",
      ("YduilTFT", "PBg7AAwq0"): "dnsQuery:type:", ("YduilTFT", "qDK0xnD5ItAn"): "dnsQuery:server:type:",
      ("YduilTFT", "o1oa9i60ucaj"): "dnsQuery2:server:type:", ("YduilTFT", "TVx6zgBP"): "cellularDataRestricted",
      ("YduilTFT", "fgwqfMcQOK"): "observeCellularDataRestriction:",
      ("YduilTFT", "x210Mw0Jgr"): "isIPv4Address:", ("YduilTFT", "WCXFAYwlj"): "isIPv6Address:",
      ("YduilTFT", "Bh2tVc0RrSg"): "setResolver:server:", ("YduilTFT", "sV8bKcOU"): "setResolver:servers:",
      ("JR65AVj_", "EC1SEbI9"): "proxyEntries", ("JR65AVj_", "VBXCHu0IypyH"): "interfaceAddressesIncludingIPv6:",
      ("JR65AVj_", "yDeyMLEKW"): "wifiInfoLegacy", ("JR65AVj_", "tQqYoxDsSS"): "networkSecurityInfo:",
      ("JR65AVj_", "MX4DioTpzO"): "connectionInfo:", ("JR65AVj_", "UV5PJ1o4B"): "addressString:family:",
      ("KJ4HERlo", "No6qCQrd4coT"): "createSecureEnclaveKey", ("KJ4HERlo", "j1PhAitFCA"): "createKeyWithTag:outPrivate:error:",
      ("KJ4HERlo", "y71iOeLCS9A_"): "loadKeyWithTag:error:", ("KJ4HERlo", "WLujFad1Uf"): "sign:withKey:error:",
      ("KJ4HERlo", "GeKcAqYBbu"): "verify:signature:withKey:error:", ("KJ4HERlo", "wBDHKUshmE"): "deleteKeyWithTag:error:",
      ("KJ4HERlo", "aIU9QGuGcsTW"): "biometryStatus:error:", ("KJ4HERlo", "vaapBRa4Za5_"): "attestationInfo",
      ("SQX9IBYpya", "TWqsrfefe"): "isTracedPid:", ("SQX9IBYpya", "oCqRcvoX"): "stdoutIsTTY",
      ("SQX9IBYpya", "APDm_I8TxiOL"): "stdoutHasWinSize",
      ("xLd2HhMPC", "z1MH5mNw"): "raspCheckA", ("xLd2HhMPC", "UVA2sgG3ptn"): "raspCheckB",
      ("FvAr6SFVlXME", "kfrbXBzmp6"): "generateKey256", ("FvAr6SFVlXME", "x0N3yhoyWGOP"): "generateNonce",
      ("FvAr6SFVlXME", "sSmXcBEli8iE"): "seal:key:nonce:aad:error:", ("FvAr6SFVlXME", "W_h9J8Zz"): "open:key:aad:error:",
      ("yDsnBH5i", "zIO2SMBnMN"): "timerWithInterval:repeats:block:"}
for a, (p, cn, sel, ty) in imp2.items():
    if (cn, sel) in HM and a not in methods:
        methods[a] = (HM[(cn, sel)], "hand-classified from API usage", "S-desc")

# ---- blocks / outlined bodies --------------------------------------------------------------
blocks = {}
for a, t in pf["blocks"].items():
    blocks[int(a, 16)] = t
for t, f in pf["unresolved"]:
    a = int(f[4:], 16)
    blocks.setdefault(a, set() if False else None)
merged = collections.defaultdict(list)
for t, f in pf["unresolved"]:
    merged[int(f[4:], 16)].append(t)
for a, ts in merged.items():
    blocks[a] = " + ".join(sorted(set(ts))) + "__body"
# remaining CFF/RASP bodies
EXTRA = {0x660a7c: "GCEncryptionHelper_keyIvDerivation__body", 0x6fe12c: "GCEncryptionHelper_crypt__body",
         0x503080: "IXGuardRASP_check_C__body", 0x740f6c: "IXGuardRASP_swift_check__body",
         0x739764: "IXGuardRASP_init_check"}
for a, n in EXTRA.items():
    blocks.setdefault(a, n)

# ---- class/metaclass symbol addresses -------------------------------------------------------
def u64(a):
    return m.u64(a) & 0x7FFFFFFFFFF
out_classes = []
for obf, (new, ev, conf) in sorted(classes.items(), key=lambda x: x[1][0]):
    c = C[obf]
    meta = u64(c["addr"])
    out_classes.append({"obf": obf, "new": new, "conf": conf, "evidence": ev, "cls": hex(c["addr"]), "meta": hex(meta)})
out_methods = []
for a, (new, ev, conf) in sorted(methods.items()):
    p, cn, sel, ty = imp2[a]
    cnew = classes.get(cn, (cn,))[0]
    out_methods.append({"imp": hex(a), "old": "%s[%s %s]" % (p, cn, sel), "new": "%s[%s %s]" % (p, cnew, new),
                        "conf": conf, "evidence": ev})
# methods of renamed classes that are still unnamed: rename class part only
for a, (p, cn, sel, ty) in sorted(imp2.items()):
    if a in methods or cn not in classes:
        continue
    out_methods.append({"imp": hex(a), "old": "%s[%s %s]" % (p, cn, sel), "new": "%s[%s(%s) %s]" % (p, classes[cn][0], cn, sel),
                        "conf": classes[cn][2], "evidence": "class renamed; selector unknown"})
out_blocks = [{"ea": hex(a), "name": n} for a, n in sorted(blocks.items()) if n]
json.dump({"classes": out_classes, "methods": out_methods, "blocks": out_blocks, "selmap": selmap},
          open(S + "/renames.json", "w"), indent=1)
print(len(out_classes), "classes;", sum(1 for x in out_methods if "selector unknown" not in x["evidence"]), "named methods;",
      sum(1 for x in out_methods if "selector unknown" in x["evidence"]), "class-only;", len(out_blocks), "blocks/bodies;",
      len(selmap), "selectors")
print(collections.Counter(x["conf"] for x in out_classes))
