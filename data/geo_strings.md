# GeoComplySDK — string recovery

iOS arm64 Mach-O `GeoComplySDK`, sha256 `080d61b988db9b2ee0e0027806c4fb688846a105ee81839c87223e0b32b57e76`
(Guardsquare **iXGuard**, same obfuscator family as Riot MVG).
Produced offline with capstone over the thin Mach-O (no IDA).
Machine-readable map: `re/geo_strings.json`. Tool: `re/geo_tools/geo_strings.py`.

## Verdict: NO runtime string-encryption scheme

**The strings are not encrypted.** Unlike MVG (where `__cstring` was nearly empty and
~2,500 strings were XOR/ARX-decrypted at runtime into global buffers behind one-shot
flags), GeoComplySDK ships **every string as plaintext** in the normal literal sections.
There is no per-string decrypt stub and no encrypted string pool.

### Evidence checked (all negative for string encryption)
1. **`__TEXT,__cstring` is 98.6 % printable** — 6,597 NUL-delimited chunks, 6,342 are
   readable text. The 255 non-printable chunks are short (10–20 byte) binary **crypto
   constants** (keys / IVs / salts / test vectors), not ASCII that decrypts from anything.
2. **Every sensitive string is already in the clear** — endpoints, VPN/proxy detection
   keys, jailbreak paths, `LocationFakerX`, LLDB-bypass messages, 399 `ios_*` config keys,
   error text, ObjC selectors. There is nothing left to decrypt.
3. **No decrypt-to-ASCII routine exists.** The only "decryptor" code
   (`[RS Decryptor] AES-GCM decryption failed`, `-[…LicenseManager fetchAndDecryptLicense…]`,
   dispatch queues `com.geocomply.bootstraplicense.decryptor` @ `sub_4f41ec`,
   `com.geocomply.risksentry.config.decryptor` @ `sub_50ed34`,
   `com.geocomply.risksentry.config.encryptor` @ `sub_6950ac`,
   `com.geocomply.aesgcm` @ `sub_735c18`/`sub_73acd8`) decrypts the **remote bootstrap
   license and operator config fetched from the CDN** — i.e. network payloads — not static
   literals. AES-GCM here protects downloaded config, not strings in the binary.
4. **High-entropy blobs are crypto material, not string pools.** Entropy-flagged regions in
   `__TEXT,__const` (0x7782c0…, 20 code xrefs) and `__DATA` (0x8a4000…, the key-global /
   crypto-constant area) are BoringSSL/crypto tables and keys; the PEM markers
   (`-----BEGIN RSA PRIVATE KEY-----`, `-----BEGIN PUBLIC KEY-----`, `CERTIFICATE`) are the
   standard library boundary **templates**, not embedded private keys.

### Obfuscation that *is* present (and how xrefs were recovered)
iXGuard here applied, in decreasing analyst impact:
- **Control-flow flattening** — already handled by the supplied `GeoComplySDK.deob`.
- **`K - key` immediate encoding on string-POINTER addresses.** The *content* is plaintext,
  but the code never materialises a string's address with a plain `adrp+add`. Instead the
  address is computed from a per-function **key global** (`key`, a qword in `__DATA`, 61 of
  them in the map's `key_globals`) and a `movz/movk` immediate, e.g.
  `addr = imm ± *key`. Confirmed: the `__cfstring` struct address
  `0x82af18` (`https://cdn.risksentry.prod.geocomply.com/bootstrap/v1`) never appears as a
  literal or `adrp+add` anywhere; it is produced arithmetically. `geo_strings.py` folds the
  61 key values + `movz/movk` + ALU to recover these references.
- **ObjC class/selector metadata renaming** — ~447 of 1,007 class names are renamed to
  garbage (`uM3nPxPyW`, `ozuTQaQBE`); the human `GC*` names survive only as plaintext
  cstrings (log/`__PRETTY_FUNCTION__` text). So a detection op's log name is readable
  (`GCJailbreakDetectionOperation`) while its runtime class is renamed. Function xrefs are
  reported as the un-obfuscated `-[Class sel]` where the metadata survived, else the
  address-navigable `sub_<addr>` (matching `out/geo_iter/GeoComplySDK_deflat`).

## Counts

| section | strings |
|---|---|
| `__cstring` | 6,597 |
| `__cfstring` (NSString literals → underlying text) | 5,431 |
| `__objc_methname` (selectors) | 12,768 |
| `__objc_classname` | 1,007 |
| `__objc_methtype` | 1,374 |
| `__ustring` (UTF-16) | 77 |
| **total** | **27,256** (21,377 unique texts) |
| with a recovered code xref | 17,440 (9,413 of 12,028 C/CF strings) |
| **encrypted / decrypted** | **0 / 0** |

## Method (`re/geo_tools/geo_strings.py`)
1. Load the thin arm64 Mach-O with `mvgdeob.macho` (rebases applied, imports stubbed),
   parse `LC_FUNCTION_STARTS` (13,311 funcs) and the symbol table.
2. Enumerate all literal sections; resolve each `__cfstring` struct to its underlying
   `__cstring`/`__ustring` text via the rebased `data_ptr`.
3. Single linear capstone pass over all of `__text` (skipping literal-pool gaps — the naive
   `cs.disasm()` otherwise stops at the first non-instruction, which truncated an early
   draft to 269 k of 1.9 M instructions). A concrete register evaluator folds
   `adrp/adr/movz/movk/movn/mov/add/sub/and/orr/eor` and file-backed `ldr` (incl. key
   globals and `__objc_selrefs`). Whenever a register equals a known string / cfstring /
   selref address, the containing function is recorded as an xref.
4. For `K - key`-encoded references split across flattened blocks (key load reordered after
   its use), fold the known operand against each of the 61 key-global values (`±`, `^`) and
   accept only exact string-address matches.
5. ObjC method-list parse (classlist → `class_ro_t` → relative/absolute method lists) maps
   selector/classname strings to their implementing functions and gives readable `-[…]`
   names where the class survived renaming.

All deterministic (keys are file-backed constants, immediates are in code); no
multi-seed emulation was needed because nothing is data-dependent.

## Most security-relevant strings (grouped)

### Endpoints / URLs
| string | used by |
|---|---|
| `https://cdn.risksentry.prod.geocomply.com/bootstrap/v1` | `sub_5d9344` (bootstrap-license CDN loader) |
| `https://logger.geocomply.net/logs` (+ `?type=risksentry` / `myiplog` / `latencydata` / `beaconscanninglog`) | `sub_d448`, `sub_335e34`, `sub_498ef4` |
| `https://www.google.com` / `…/favicon.ico`, `https://www.bing.com/favicon.ico`, `https://www.apple.com` | connectivity / captive-portal / cert-collection probes |
| `%@/%@.wkt`, `https://%@`, `akey: %@, config_host: %@`, `MyIP host is unreachable`, `The GeoEngine host is unreachable`, `The Configuration Service host is unreachable` | RiskSentry config/geolocate/MyIP clients |

Subsystem dispatch queues (reveal architecture): `com.geocomply.risksentry.config.{network,manager,model,decryptor,encryptor,parser}`, `com.geocomply.bootstraplicense.{loader,manager,decryptor,model}`, `com.geocomply.{aesgcm,crashmonitor,mach_exception,reachability,appmetric.collector,NetworkQualityCollector.pathMonitor}`.

### Detection — VPN / proxy
`ios_detect_vpn_by_path_monitor` (`sub_4a18c0`/`sub_56f31c`/`sub_5b7cb0`), `ios_enable_vpn_info`,
`ios_vpn_info`, `is_vpn_connected`/`system_vpn`/`nw_vpn`/`vpn_connection`/`vpn_connection_2`/
`vpn_settings`/`reverse_detected_ports`/`reverse_detected_libs` (all in **`sub_5fffcc`** — the
VPN/proxy signal collector), `is_proxy`/`proxy_conn` (`sub_12e1ac`,`sub_494824`,`sub_68cae0`),
`proxy_valid`/`proxy_settings` (`sub_1715c0`,`sub_23a858`,`sub_340b14`), `FindProxyForURL`,
`kCFProxyType`, `HTTPProxyUsername`, `VPN inactive`, protobuf msg `RiskSentryInnerRequest_VpnData`.

### Detection — jailbreak / root / hooking
`GCJailbreakDetectionOperation` (`sub_333588`), `gc_latest_jailbreak_status`
(`sub_479664`,`sub_49dc48`), `kGCRootDetectedMethod`, `gc_rtp_detected_paths`
(`sub_187048`,`sub_481b80`), `/Library/MobileSubstrate/DynamicLibraries` (`sub_66bd50`),
`/usr/lib/substitute-inserter.dylib` (`sub_18e65c`), `cydia` (`sub_192518`,`sub_6d37f4`),
`/sandboxReceipt`, `Sandbox`, `dyLib name: %@`/`detected libpath %@`/`imagename detected %s`
(`sub_65c2ec` — loaded-image scanner), `detected port %@` (`sub_5f1050`).

### Detection — debugger
All in **`-[GCDebuggerDetectionOperation start]` = `sub_49cee0`**:
`Failed/Bypassed check LLDB attached by ioctl`, `… by isatty`, `… debugging process %d`.

### Detection — mock / fake location
`.com.apple.LocationFakerX.plist`, `LocationFakerX`, `LocationFakerX.plist`,
`Failed to encrypt due to mocking!` (`sub_382378`), `setLocation:`/`setLocationsArray:`,
protobuf `RiskSentryInnerRequest_LocationIntegrityScan`. `RDP activity detected via touch
pattern analysis` (`sub_418a08`), `Suspicious activity detected - triggering automatic
regeolocation` (`sub_14e45c`), `RiskSentry server detected suspicious activity (ResID: %@)`.

### Config / feature flags
**399 `ios_*` RiskSentry remote-config keys** (e.g. `ios_216_detect_resign_ipa_v2`,
`ios_216_suspicious_activity*`, `ios_216_ne_hotspot_network*`, `ios_216_nw_ifs_*`,
`ios_216_collect_network_quality`, `ios_enable_http_ca_integrity`, `ios_215_boundary_data_url`)
plus 64 `gc_*` keys. Full list in the JSON.

### Crypto / keys
`com.geocomply.aesgcm`, `[RS Decryptor] AES-GCM decryption failed - Error: %@`,
`fetchAndDecryptLicenseWithCompletion:`, BoringSSL PEM templates (`RSA PRIVATE/PUBLIC KEY`,
`CERTIFICATE`), `HMAC`, and 255 short binary crypto constants embedded in `__cstring`.
These protect/parse the **downloaded** bootstrap license + operator config; no plaintext
private key or API secret is embedded as a literal.

## Component identity (from plaintext class/queue names)
GeoComply **RiskSentry** iOS client (v2.1.5 / 2.1.6 config generation): bootstrap-license
CDN loader, RiskSentry config manager (AES-GCM encrypted operator config), geolocation +
MyIP + beacon/WiFi + network-quality collectors, and an anti-spoofing suite
(`GC{Jailbreak,Debugger,DeviceSignals,…}DetectionOperation`). Statically links Google
protobuf (`GPB*`) and BoringSSL.

## Files
- `re/geo_strings.json` — every string: `{addr, kind, section, text, xref_funcs[]}` (+ `underlying` for cfstrings).
- `re/geo_tools/geo_strings.py` — the recovery tool (run with `.venv/bin/python -I`; args: `<macho> <out.json> [mvgmap.json]`).
