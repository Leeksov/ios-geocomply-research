"""Compact one-block-per-class summary for manual role assignment."""
import json, re, sys
S = sys.argv[1]
prof = json.load(open(f"{S}/profile.json")); maps = json.load(open(f"{S}/maps.json"))
words = set(w.strip().lower() for w in open("/usr/share/dict/words"))
words |= {"url", "urls", "json", "ssid", "bssid", "uuid", "ip", "nw", "gc", "ns", "cl", "ui", "http", "https", "wifi", "vpn", "id",
          "api", "sdk", "dns", "ntp", "stun", "ttl", "jwt", "aes", "rsa", "pem", "bo", "geo", "config", "ack", "info", "init",
          "utf", "str", "app", "apps", "os", "ios", "dict", "num", "int", "objc", "rssi", "ble", "mac", "tcp", "udp", "async"}
def clear(tok):
    parts = [p for p in tok.split(":") if p]
    if not parts: return False
    for p in parts:
        ws = re.findall(r'[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+', p)
        if not ws or re.search(r'\d', p) and not re.search(r'(1970|64|32|8|16|Int\d)', p): return False
        good = sum(1 for w in ws if w.lower() in words or len(w) == 1)
        if good < len(ws) * 0.8 or "_" in p.strip("_"): return False
    return True
COMMON = set("""alloc init new copy count length objectForKey: setObject:forKey: dealloc description isEqualToString: stringWithFormat:
 numberWithBool: numberWithInteger: boolValue integerValue setObject:forKeyedSubscript: objectForKeyedSubscript: mutableCopy
 countByEnumeratingWithState:objects:count: dictionary array arrayWithObjects:count: dictionaryWithObjects:forKeys:count:
 isEqual: class respondsToSelector: addObject: removeAllObjects date timeIntervalSince1970 numberWithDouble: doubleValue
 numberWithLongLong: longLongValue numberWithUnsignedInteger: unsignedIntegerValue init: initWithFormat: stringWithString:""".split())
out = []
for cn, p in sorted(prof.items(), key=lambda x: (x[1]["orig"] == x[0], x[0])):
    sends = [s for s in p["sends"] if clear(s) and s not in COMMON]
    strs = [s for s in p["strings"] if re.match(r'^[\x20-\x7e]{4,}$', s) and not s.startswith(("-[", "+["))]
    clsr = [c for c in p["classrefs"] if not c.startswith(("NS", "GPB"))]
    ivt = sorted({re.sub(r'\s*\*?_\w+$', '', i) for i in p["ivars"]})
    out.append(f"## {cn}" + (f" = {p['orig']}" if p['orig'] != cn else "") + f" : {p['super_orig']}  <{','.join(p['protocols'])}>"
               f"  iv={len(p['ivars'])} m={len(p['methods'])}\n"
               f"  ivt: {'; '.join(ivt)[:400]}\n  sends: {', '.join(sends)[:700]}\n  cls: {', '.join(clsr)[:300]}\n"
               f"  str: {' | '.join(strs)[:900]}\n")
open(f"{S}/summary.txt", "w").write("\n".join(out))
print(len(out))
