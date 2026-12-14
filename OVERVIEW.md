# GeoComplySDK (iOS) — how it works

Consolidated from the per-area reports in `re/geo/`. Target is the iOS arm64 Mach-O dylib
`samples/geo/GeoComplySDK`, analysed on the de-flattened copies `GeoComplySDK_deflat[2].i64`
(deflattening patches in place, so VAs == file offsets == original addresses). Confidence tags are
preserved from the source docs: **[S]** static/decompiled, **[E]** emulated (Unicorn, bit-exact),
**[G]** guess/name-inferred. Where two reports disagreed on a number, the later emulation-grounded
result is used (noted inline).

---

## 1. Identity & scope

* **GeoComply "RiskSentry" / GeoGuard Location Validator SDK, version 2.17.0** [S] (string in the
  `GeoComplyClient` facade; build stamp `2026-06-24T07:11:30` in class `NtyYRxFdBQQ7`). The RiskSentry
  operator-config generation strings are **2.1.5 / 2.1.6** [S]; a handful of protobuf descriptors are
  carried but unreferenced "as of this build" (noted in §5), consistent with an SDK that ships ahead of
  the features its operators have enabled.
* Vendor is **GeoComply**, whose product validates that a mobile device is physically where it claims to
  be (regulated online gambling / sports-betting geofencing). The companion consumer app is the **GeoGuard
  Location Validator**. The embedded protobuf namespace is `risksentry`.
* **The GeoEngine model**: the client is an *evidence collector*, not a decision-maker. It gathers a very
  large bundle of location + device + network + anti-spoof signals, seals it, and POSTs it to a
  server-side **GeoEngine**; the engine returns the verdict (pass / fail / step-up / ban). Nearly every
  threshold, path list and policy lives in server config, not in the binary — so the "is this location
  genuine?" decision itself is **static-undecidable** (§10).
* **Two independent pipelines** share one license: (a) the **geolocation request** pipeline (an
  `NSOperation` DAG that builds the big XML/JSON "geo packet" for the GeoEngine), and (b) **RiskSentry**, a
  continuous background telemetry pipeline that bootstraps from a CDN, fetches an encrypted operator
  config, and submits protobuf snapshots to a separate RiskSentry endpoint. Three optional sibling
  products (MyIP, beacon scanner, latency detector) also share the license.
* Statically links Google protobuf-objc 4.x (`GPB*`, clear names) and BoringSSL; the Swift crypto path
  uses CryptoKit. Obfuscated with **Guardsquare iXGuard** (same obfuscator family as Riot MVG, but a very
  different configuration — see §2).

**Public API** — `GeoComplyClient : NSObject <GeoComplyClientProtocol, GeoComplyMyIpServiceProtocol,
GeoComplyBeaconScannerProtocol>` [S]. It is a thin facade over `currentSDK` = `gwDMgNszWQfE`
(**GCClientProxy**), which fans out to `GeoComplyClientInternal`, `GCMyIPService`,
`GCNearbyBeaconScanner`, `GCLatencyBasedDetector`. Surface:

* lifecycle: `+instance`, `+handleLaunchOptions:`, `+touchesBegan:withEvent:onView:` (feeds the touch
  pattern detector).
* identity/context: `userId`, `geolocationReason`, `userPhoneNumber`, `customFields`,
  `setReasonCode:` (`GCReasonCode`, 54 named codes), session id, `currentRequestUUID`, `version`.
* license: `setLicense:error:`.
* geolocation: `requestGeolocation:[timeout:]`, `startUpdating:` / `stopUpdating` / `isUpdating`,
  `isGeolocationInProgress`, `cancelCurrentGeolocationReason:details:completion:`.
* time: `getTimeDrift:`, `getCurrentNetworkTime:` (SNTP).
* MyIP: `startMyIpServiceWithSuccess:failure:`, `stopMyIpService`, `ackMyIpSuccess`.
* beacons: `startBeaconUpdatingWithDelegate:`, `stopBeaconUpdating`.

Host callbacks (recovered from decrypted selector pools; `GCClientDelegate` is itself renamed) [S]:
`didGeolocationAvailable:`, `didGeolocationFailed:`, `didStopUpdating:`, `didLocationServiceDisabled`,
`didTurnOffBluetooth:`, `updateLog:`; beacon delegate `didFindBeacons:` / `didNotFindBeacon` /
`didStartBeaconUpdating` / `didStopBeaconUpdatingWithError:`. Errors: domain `com.geocomply.iosclient`,
`GCError` (`gcCode`, `gcDescription`, `gcRetry`), `GCMyIpError`.

---

## 2. Obfuscation (iXGuard) and how it was removed

iXGuard renamed the ObjC metadata but applied its transforms **selectively** — the opposite of Riot
MVG, where almost everything is flattened and every call goes through an XXTEA'd runtime API table.
The practical consequence: on GeoComply, imports resolve directly and most code decompiles once the
string pools are decrypted.

| Transform | Riot MVG | GeoComplySDK | Extent here |
|---|---|---|---|
| `K − key` immediates | per-function key globals | **present** | 61 key qwords, 24,376 loads [S]; string *addresses* are computed arithmetically even though the string content is plaintext |
| Control-flow flattening (CFF) | almost everywhere | **selective** | 58 dispatchers (75 after patch) in ~50 functions; 4 huge "base"-mode bodies; the giant XML serializer `gG5t7Q3sy` stays flattened |
| `br`/`blr` through pointer / jump-table cells | yes (via API table) | yes, but no table | 3,524 `br` sites; imports resolve directly (3,050 import `blr`); only RASP uses a small dlsym table |
| csel-ladder dispatch | not reported | **present** | 10 sites |
| MBA / opaque predicates | yes | yes | 128–167 Z3-proven opaque edges; every string guard has an MBA flag test |
| Direct `svc #0x80` | 1,555 (TFT) | **few** | 15 live in the RASP core + 28 dead unreferenced gateway stubs |
| Runtime API table (XXTEA dlsym names) | yes (3,269 slots) | **no** | only RASP has a 34-name ObjC dlsym table @ `0x8b3550` and a 37-name Swift/CryptoKit one @ `0x8cd290` |
| String encryption | XXTEA → global buffers | **6 lazy in-place pool decryptors** | §2.1 |
| ObjC class/method/protocol renaming | n/a (C++) | **present** | 436/610 classes, 236/259 protocols, ~9.7k methods; selectors renamed globally |
| Selector hiding | n/a | **present** | sends go through `sel_registerName(decrypted)`, many via `performSelector:` |
| Prologue integrity hash (`movk #0xa901`) | yes (3,741) | **absent** (0 matches) | GeoComply has **no** MVG-style prologue hash checks |
| `brk #1` traps | RASP | 61 total | 19 in the iXGuard RASP bodies (§9); rest are Swift runtime / exception traps |

### 2.1 How the obfuscation was removed (the two enablers)

1. **The original names were still in the binary.** iXGuard left ~397 plaintext `__PRETTY_FUNCTION__`
   strings (`"-[GCLocationOperation start]"`) that the SDK logger passes on every log call. Mapping each
   string to its referencing IMP recovers **52 original classes with zero xref conflicts** [S]; the
   global selector map (one obfuscated selector ↔ one original, 228 pairs), operation/queue names, NSError
   domains and RiskSentry feature-type strings bring the total to **136 classes** named in
   `renames_apply.py`. Every recovered arity and ±kind matches the method type encoding.
2. **String-pool encryption is fully broken** [E]. Each `sel_registerName(&blob)` points into one of
   ~780 `__data` pools decrypted once behind a spin-lock + MBA flag by one of **six** routines —
   `sub_4643AC`/`sub_40A6FC` (RC4 / string-key + length), `sub_2EC048`, `sub_5EA23C`, `sub_4854AC`,
   `sub_2A3294` (32-bit seed) — signature `(buf, len, key[, keylen])`. Back-slicing the constant args at
   all ~18,800 call sites and running each decryptor once in Unicorn yields **~6,600–7,300 strings**
   (`geo_decrypted_strings.json`, `arch_tools/pool_strings.json`). This makes every `objc_msgSend`
   readable. (The `re/geo_strings.json` pass reported "encryption: none-found" because these pools live in
   `__data`, not the literal sections — that file is correct that *string content* is plaintext; the
   pools are the exception and are covered by the dedicated decryptors.)

Beyond these, CFF was removed by **mvgdeob** (an emulator-bug fix plus 3 new patterns: dynamic `br`
130→… , dispatchers 58→75; patch in `mvgdeob_patch/`). Residual gaps are mostly legitimate: of the 130
remaining `br`, **105 are ObjC block / IMP tail calls** and 14 are Swift async/value-witness tails; 28 of
30 remaining `svc` are **dead unreferenced gateway stubs**. The only true unhandled obfuscation is the
state in the 4 "base"-mode merged bodies (cell loads from `[x19,#k]`). RASP uses its own inline
decryption not included in the pool output (§9).

### 2.2 Call-hiding / merged "VM" bodies

iXGuard also *merged* several RiskSentry crypto methods into giant residual state machines reached only
through computed `blr` (same `T = off_8AA888()` idea as MVG, but only for crypto): `sub_A3F54`,
`sub_1B5A00`, `sub_58D5B0`, `sub_382378`, `sub_5FFFCC`. The call-hiding table `T = 0x8B1EC0` (resolved by
`sub_3766AC`) fills 34 slots with `dlsym`'d `CCCrypt`, `SecKeyCreate{Encrypted,Decrypted}Data`,
`SecKey{IsAlgorithmSupported,GetBlockSize,CopyPublicKey}`, etc. — so the RSA calls never appear as
imports. `api_slots.py` resolved the wrapper→body bindings [E] (e.g. `-[jvgwQf4WZgyT hzJAVEQh2t]` → slot
115 → `sub_A3F54` = RSA encrypt for geo V2). Behaviour of the merged bodies is reconstructed from strings
+ imports + the un-merged geo code that calls the same helpers.

---

## 3. Architecture

```mermaid
graph LR
  Host[Host app] -->|GeoComplyClient API| Facade["GeoComplyClient → GCClientProxy (gwDMgNszWQfE)"]
  Facade --> Client["GeoComplyClientInternal (i5TgNxcJ1c6w)"]
  Facade --> MyIP["GCMyIPService (t_uZEvS6x)"]
  Facade --> Beacon["GCNearbyBeaconScanner (GrYXg18rTNq)"]
  Facade --> Latency["GCLatencyBasedDetector (mjLgs4juSWO)"]
  Client --> OpMgr["GCOperationManager (gA9A9p7ojY)"]
  Client --> Vars["GCVarsPool (gC9IBVHtXfn1)"]
  Client --> CacheCfg["GCCacheConfigurationManager (fUj3u035HIS)"]
  Client --> RS["GCRiskSentryManager (uj4MXtp7)"]
  Client --> Susp["GCSuspiciousActivityDetector (glYvJjh3)"]
  OpMgr --> Ops["~20 NSOperations: License/Config/Collect/RASP"]
  Ops --> LocMgr["GCLocationManager (mKT4aqHKmk)"]
  Ops --> Sensors["baro/accel/gyro/mag + CMAltimeter"]
  Ops --> NetCol["STUN/SNTP/DNS/ping/traceroute/IP/Wi-Fi/certs"]
  Ops --> RASP["RASP: jailbreak/RE/debugger/hooks/dylibs"]
  Ops --> Submit["GCPackageSubmissionOperation (dcEs18oyiwkR)"]
  Submit --> Builder["GCGeoPacketBuilder (gCHo20Xj, XML)"]
  Submit --> Proc["GCGeoPacketProcessor (pcJR1sfDZ) + protector (gCHo20Xj/ZOt01iQCpTT7)"]
  Proc --> Cloud["GCCloudService (x15RL8wm9) → GCHttpTask (YLgAP5nbc) → URLSession (q2w2_98bUs2)"]
  Cloud --> Engine[(GeoEngine<br/>URL from license/config)]
  Ops --> GeoReq["GCGeoLocationRequestOperation (k7f45eX2D9Y)"]
  GeoReq --> Client
  RS --> RSInit["Initializer → BootstrapLicenseManager → CDN loader"]
  RS --> RSCol["DataCollector + CollectionScheduler + ~28 feature builders"]
  RS --> RSPool["GCRiskSentryDataPool (PkOIwo9PJu)"]
  RS --> RSSub["DataSubmitter + SubmissionScheduler"]
  RSInit --> CDN[(cdn.risksentry.prod.geocomply.com)]
  RSSub --> RSSrv[(RiskSentry endpoint from config)]
  Client --> Log["GCLogger / log uploaders"]
  Log --> Logger[(logger.geocomply.net)]
  Client --> Store["GCDataStorage (iKOrTElh), keychain, iCloud-KVS"]
```

**Inventory**: 610 ObjC classes (112 are GPB runtime, 43 are `RiskSentryInnerRequest_*` messages, 19 are
clear `GC*`/`GeoComplyClient` API classes, 436 renamed). Base classes: `ZCbDh04_7e` (empty NSObject root
of ~150 SDK classes, "GCBaseObject" [G]), `dUmBzyZk_` = **GCSDKOperation** [S] (NSOperation base with
`varsPool`, `timeRecorder`, `logDelegate`), `FXH2dGvpA` (async NSOperation base). Clear protocols:
`GeoComplyClientProtocol`, `GeoComplyMyIpServiceProtocol`, `GeoComplyBeaconScannerProtocol`,
`GCURLSessionManagerDelegate`, `GCNetworkChangeManagerDelegate`.

**Class-map highlights** (renamed → recovered, all [S] unless marked): `i5TgNxcJ1c6w`
GeoComplyClientInternal · `XZAEh2mdoaa` GeoComplyClientHelper · `gA9A9p7ojY` GCOperationManager ·
`gC9IBVHtXfn1` GCVarsPool · `mKT4aqHKmk` GCLocationManager (87 ivars, 243 methods) · `uD2jXpKoP`
GCLocationOperation · `dcEs18oyiwkR` GCPackageSubmissionOperation · `pcJR1sfDZ` GCGeoPacketProcessor ·
`gCHo20Xj` GCGeoPacketBuilder/PackageDataService · `x15RL8wm9` GCCloudService · `YLgAP5nbc` GCHttpTask ·
`k7f45eX2D9Y` GCGeoLocationRequestOperation · `B7ky_3p3` GCConfiguration (389 ivars) · `uj4MXtp7`
GCRiskSentryManager · `iKOrTElh` GCDataStorage (460 methods). `gwDMgNszWQfE` (GCClientProxy) is **not
renamed** — it directly implements the three public protocols.

### 3.1 Geolocation operation DAG (`-[GCOperationManager gvO7LpSd]` 0x49e8c4) [S]

One geolocation = one `NSOperation` DAG on two queues (OperationQueue + CallbackQueue, QoS 25). Every op
is `initWithVarsPool:`, delegate = GeoComplyClientInternal, logDelegate = client; collection/RASP sub-ops
that only publish into the pool get logDelegate only. `setQueuePriority:8` (VeryHigh) on config, extra-info,
location, package-submission and geo-request.

```mermaid
graph TD
  L["GCLicenseOperation gD1sFC81 (optional)"]
  CC["GCCheckingConfigurationOperation ozuTQaQBE (optional)"]
  C["GCConfigurationOperation VRshNmeAM • prio8"]
  X["GCExtraInfoOperation KH__vwwiWFwf • prio8"]
  LO["GCLocationOperation uD2jXpKoP • prio8"]
  MI["GCMoreInfoOperation rKHkPtxz7KAF"]
  JB["GCJailbreakDetectionOperation YrXfKdXj5Tss"]
  DI["GCDnsInfoOperation mHCUxqUqxj"]
  DV["GCDNSValidationOperation Zpqmd1MpX"]
  CI["GCCellularIPOperation WEqPWMfCR"]
  EI["GCEthernetIpOperation qYi_9mnI"]
  SN["GCSntpOperation XqI5ftSI"]
  RE["GCReverseEngineeringDetectionOperation QrOrh7Npq"]
  DB["GCDebuggerDetectionOperation SQX9IBYpya"]
  DS["GCDeviceSignalsOperation pb5wRpZn"]
  NS["GCNetworkServiceOperation j0qVaOvlhmIN"]
  RP["GCRunningProcessOperation ACfuKbHqkksK"]
  N6["GCNetwork602ErrorOperation dmiDnjiR"]
  LS["GCLogSubmissionOperation j4X28NK3lm6m"]
  PS["GCPackageSubmissionOperation dcEs18oyiwkR • prio8"]
  GR["GCGeoLocationRequestOperation k7f45eX2D9Y • prio8"]
  L --> NS & C & CC
  C --> X & MI & JB & DI & DV & CI & EI & SN & RE & DB & DS
  X --> LO
  N6 --> LS
  LO & MI & JB & DI & DV & CI & EI & SN & RE & DB & DS & NS & RP & N6 --> PS
  PS --> GR
```

`GCWifiInfoOperation` (Wi-Fi is event-driven via notifications) and `GCCancelGeoLocationRequestOperation`
are **not** in the DAG. `GCVarsPool` (`gC9IBVHtXfn1`) is the shared int-keyed slot map that carries the
transaction context between operations: slot 2 = license, 3 = GCLicense, 4 = GCConfiguration, 7 = userId,
8 = phone, 9 = reason, 11 = engine-response holder, 21 = submit-time counter, 25 = session id, 47 =
reasonCode. `-[gC9IBVHtXfn1 aEwd8kb9:]` (0x3cf700, *objectForVar:*) is a `@synchronized` key→getter switch.

---

## 4. How geolocation is verified (the centerpiece)

GeoComply verifies a location with a **two-layer model**:

* **Layer 1 — the device collects evidence, not a verdict.** The client gathers CoreLocation fixes plus a
  very large anti-spoof / device / network bundle, each flagged with raw signals (`isSimulatedBySoftware`,
  `isProducedByAccessory`, VPN/proxy interface prefixes, jailbreak/hook/debugger results, sysctl
  fingerprint, barometer, Wi-Fi/BSSID, latency to known hosts). It does **not** decide whether the
  location is real.
* **Layer 2 — the GeoEngine decides.** The sealed packet is POSTed to the engine URL (from the
  license/config). The engine cross-correlates all of it against its own policy and the operator's rules
  and returns a verdict: a `serverErrorCode` (0/1 = clean), an `error_message`, a `geolocation_data`
  block, `geolocate_in` (when to re-geolocate), `buffer_time`, `ban`, `safe_zone`/`local_safe_zone`, and
  `ios_adaptive_config_level`. The client maps the code to a client code (§8) and fires
  `didGeolocationAvailable:` or `didGeolocationFailed:`.

Two things make the client's evidence *hard to fake*: (1) many signals are **cross-checked against each
other** on-device before they even reach the engine (§4.2); and (2) the location fix carries kernel-level
provenance flags that a pure GPS spoofer cannot clear. RiskSentry (§7) runs in parallel and can raise an
`IsSuspicious` verdict out-of-band, which the client turns into an **automatic re-geolocation**
(`ios_217_riskSentry_suspicious_activity*`) — so a fresh evidence packet is forced the moment the server
smells something, independent of the host app's own cadence.

### 4.1 End-to-end verification flow

```mermaid
flowchart TD
  A["Host: setLicense: → requestGeolocation:timeout:"] --> B["GeoComplyClientInternal.executeRequestGeolocation:<br/>snapshot userId/reason/phone/customFields/session/reasonCode → GCVarsPool"]
  B --> C["GCOperationManager enqueue DAG"]
  C --> D["License → Config (399 ios_* keys) → collectors"]
  D --> E1["GCLocationManager: CoreLocation fix<br/>drop isSimulatedBySoftware / isProducedByAccessory"]
  D --> E2["Anti-spoof ops: JB / RE / Debugger / DeviceSignals / RunningProcess"]
  D --> E3["Network ops: DNS/DNSVal/CellIP/EthIP/SNTP/NetworkService + event-driven Wi-Fi, latency, barometer"]
  D --> E4["Native iXGuard RASP core → rtp_list / app_attest"]
  E1 & E2 & E3 & E4 --> F["GCPackageSubmissionOperation.buildSubmitPacket<br/>GCPackageDataService model + HV/hashValue (kdimYiB6 / PawT42GK6C)"]
  F --> G["GCGeoPacketProcessor.R2ZrbcYUkD → postPacketV2 (JSON) | V1 (XML)"]
  G --> H["GCCloudService → GCHttpTask<br/>seal: V2 {enc_rs,enc_req,enc_iv,algo_ver,pubkey_md5}; license-CA pinning; Bearer/&h= hmac"]
  H --> I[(GeoEngine)]
  I --> J["response {enc_res, enc_iv} → AES-CBC(per-request key) → XML"]
  J --> K["GCGeoLocationRequestOperation.KiFCHyv00RK: ts/drift check (→600)<br/>+ serverErrorCode → client-code map"]
  K -->|code 0| L["didGeolocationAvailable:<br/>+ step-up / schedule re-geolocate (geolocate_in)"]
  K -->|mapped error| M["didGeolocationFailed: (SERVER_ERROR)"]
  RS["RiskSentry IsSuspicious verdict"] -. auto re-geolocate .-> B
```

### 4.2 Anti-spoof signal cross-checks

The strength of the scheme is that signals corroborate or contradict one another; the engine (and some
on-device logic) looks for *inconsistency*, not just a single bad flag.

```mermaid
flowchart LR
  subgraph L["Location provenance"]
    GPS["CLLocation fix"] --> SIM["isSimulatedBySoftware<br/>isProducedByAccessory (LOC-1/3)"]
    GPS --> JUMP["jump vs last-known & last-simulated:<br/>dist/speed_to_simulated_location (LOC-5)"]
    GPS --> SPEED["speed sanity vs ios_possible_max_speed<br/>→ minus_speed/minus_max_speed (LOC-9)"]
    BARO["CMAltimeter pressure+altitude (LOC-11)"] --> ALT["altitude vs ellipsoidalAltitude<br/>(consistency, server-side)"]
  end
  subgraph N["Network truth vs claimed location"]
    VPN["__SCOPED__ utun/ipsec/ppp (VPN-1/2)"] --> VERD
    PATH["nw_path interface type (VPN-3/4)"] --> VERD
    PROXY["CFProxy + PAC FindProxyForURL (PRX-1..5)"] --> VERD
    HTTPM["URLSession metrics isProxyConnection (PRX-8)"] --> VERD
    IPS["cell_ip (pdp_ip0) vs pub_ip (en0) vs my_ip"] --> VERD
    LAT["ping/STUN/WebSocket RTT to known hosts"] --> VERD
    DNS["DNS answers vs well-known servers"] --> VERD
    WIFI["connected SSID/BSSID (CN + NEHotspot)"] --> VERD
    NTP["SNTP offset per host (clock tamper)"] --> VERD
  end
  subgraph E["Environment integrity"]
    JBK["jailbreak engine 0-7 (JB-*)"] --> VERD
    HOOK["CLLocationManager IMP owner / dyld map (LOC-10, HK-1)"] --> VERD
    DBG["P_TRACED / TIOCGWINSZ / isatty / cryptid (DBG-*)"] --> VERD
    RASP["native iXGuard RASP: sandbox/AMFI/Mac (§9)"] --> VERD
    SYS["sysctl kern.bootargs/secure_kernel (SYS-1)"] --> VERD
    SE["Secure Enclave probe → tamper (HK-8)"] --> VERD
    ATT["App Attest attestation/assertion"] --> VERD
  end
  SIM --> VERD; JUMP --> VERD; SPEED --> VERD; ALT --> VERD
  VERD[(GeoEngine cross-correlation → verdict)]
  RSV["RiskSentry snapshot: LocationIntegrityScan.isSpoofed,<br/>interaction/touch, file-system, latency"] --> VERD
```

Representative on-device cross-checks (the rest is engine policy): a mock fix is *dropped from the
trusted set* by `-[mKT4aqHKmk pUJqhnyizF]` before it is even reported (LOC-3); two fixes count as "equal"
only if their `isSimulatedBySoftware`/`isProducedByAccessory` flags also match (LOC-8); the jump test
(`-[MvGq98WUPp9 dq7hK3kdT]`, LOC-5) computes `speed = dist/|Δt|` against both the last-known and last-*
simulated* fix; a hooked `CLLocationManager` IMP is caught by resolving each method's implementation image
(LOC-10); and the packet carries both cellular (`pdp_ip0`) and Wi-Fi/ethernet (`en0`) public IPs plus the
STUN/latency fingerprint, so a VPN that hides one path still leaves the others to contradict the claimed
country.

---

## 5. Evidence packet — V1 XML and V2 JSON

The geo packet is built by `GCPackageDataService`/`GCGeoPacketBuilder` (`gCHo20Xj`). It exists in two
serializations chosen by `GCGeoPacketProcessor.R2ZrbcYUkD` (`ios_support_config_flow_v2`): **V2** (JSON
body, `Content-Type: application/json`) when the protected flow is enabled, else **V1** (XML,
`application/xml`). Note V1 *content* is XML and V2 *content* is JSON, but both are POSTed as
`application/xml`/`application/json` respectively; the inner geo data is XML in both cases (V2 wraps the
encrypted XML).

### 5.1 V1 XML tree (reconstructed) [S]

`-[gCHo20Xj gG5t7Q3sy]` (0x5fffcc–0x646040, ~286 KB / 71,709 insns) is the **one function whose full
Hex-Rays crashes IDA** and is **still CFF-flattened** (its own state lives at `[x19,#0x614]`, dispatched
through a 1630-entry jump table at 0x646040). It was reconstructed by a capstone pass that walked
1624/1630 states and tracked the element-stack writer `CwvymC01` (verbs: `rBm8jnBu5D:`=startElement,
`A_5Z8DOM7:`=writeLeaf, `fRh4ZPaW:`=writeText, `O5AgWLlmJ`=endElement) with a `level` fixpoint for
nesting. Result: 868 leaf + 252 start + 249 end + 66 text writes, **563 distinct tags**, **128 distinct
top-level section elements**.

The packet root is implicit (a flat top-level set of scalars + section containers). Top-level scalars:
`ts` (epoch `%.0f`), `config_flow` (=2), `config_ver`, `license_ver`, `flow`. The 128 sections group as:

| group | representative sections / leaves |
|---|---|
| location + anti-spoof | `location`{`lat lon long acc alt speed course floor ellipsoidalAltitude vertical_accuracy speed_accuracy course_accuracy age`}, `simulated_location`, `simulation`, `invalid_locations`, `location_history`, `dist_to_simulated_location`, `speed_to_simulated_location`, `dist_to_last_known_location`, `last_known_location`, `minus_speed`, `minus_max_speed`, `absolute_alt`, `heading`, `geolocate_in`, `geolocation_timeout` |
| detection / integrity | `jailbreak`, `rooted`, `anti_spoof`→`debug`{`lldb_attached process_debugged process_id`}, `app_encrypted_status`, `app_hooked`, `hooked_id`, `tamper`, `rtp`/`rtp_list`/`rtp_list_{data,hv,ts}`, `rtk`/`rtk_list`, `challenge`, `attestation`, `app_attest`, `host_certs`, `invalid_certs` |
| network / VPN / proxy | `ip`, `cell_ip`/`cell_ips`, `pub_ip`/`pub_ips`, `my_ip`, `vpn_connection`/`vpn_connection_2`, `nw_vpn`, `system_vpn`, `proxy`/`proxy_settings`, `pac_url`/`pac_url_valid`, `dns`/`dns_servers`/`dns_validation`, `network_interface(s)`, `interface_addresses`, `device_connection_type`, `http_metric(s)`, `httpca` |
| wifi / beacon | `connected_wifi`{`bssid ssid s_type`}, `wifi`/`converted_wifi`, `SSID_info`, `beacons`/`beacon`{`kBeaconUUID/Major/Minor/RSSI/Distance`}, `bluetooth_adapter` |
| device / screen / sensors | `os`/`os_vers`, `machine`, `uname`, `hw_info`, `chip`, `cache_root_volume_names`, `sdk`, `app_bundle`, `integration`, `audio_session`, `windows`/`screens`/`scenes`, `uiscreen_is_captured`, `battery`, `locale`/`lang_dict`/`objc_words`(learned words) |
| session / flow / timing | `session_id`, `user_session_id`, `custom_fields`, `reason_code`, `akey`, `ub_id_token`, `hv`/`hv2`, `engine_roundtrip`, `geolocation_roundtrip`, `ntp`, `latencies`/`ping_datas`, `prev_engine_response`, `adaptive_config_level`, `auto_regeo`, `fallback`, `suspicious_events`, `device_uuid`(first/second/third), `app_process`/`processes`, `faas_fields`, `risk_sentry`, `boundary` |

A per-leaf predicate is not individually decodable (each leaf sits behind the CFF `csel` state machine);
the meaningful gate is the **section-level config flag** plus "collector produced data" (a nil blob ⇒ the
leaf is skipped). The full field→detector→config-gate cross-link is in `packet_structure.md` §4 and
`builder_fields.md` (773 distinct keys). `PACKET_RETRY_TEMPLATE` is a placeholder later replaced by the
retransmission counter.

### 5.2 V2 JSON envelope

V2 is the same XML geo data, AES-encrypted and wrapped (see §8.3):
`{ "enc_rs": b64(RSA-OAEP(server_pub, seed)), "enc_req": b64(AES-256-CBC(KDF(seed), iv, xml)),
"enc_iv": hex(iv), "algo_ver": 2|2.1, "pubkey_md5": "aa:bb:…" }`. The response is
`{ "enc_res": b64, "enc_iv": hex }` decrypted with the kept per-request key.

### 5.3 RiskSentry packet (V2 of a different kind)

The RiskSentry pipeline ships a parallel, structured copy of much of this evidence as one protobuf
`RiskSentryInnerRequest` (41 messages, `proto/risksentry.proto`, recovered exactly from GPB descriptors).
Top-level fields 1–23 include `general_info` (os/device/app/sdk), `latency_data` (stun/websocket/ping/link),
`ntp_data`, `location_history`, `interaction_data` (touch/pointer/mouse with `is_suspicious`,
`is_window_obscured`), `file_system_info`, `encryption_info`, `location_integrity_scan` (`is_spoofed`,
`timeout_count`, `denied_count`, `same_timestamp_count`), `connected_wifi_data`, and `rs_metric`.
`LocationData` carries the same `is_simulated_by_software` / `is_produced_by_accessory` / precise flags as
the XML. Response is `RiskSentryInnerResponse{res_id, is_suspicious, should_reload_config, solution}`.

---

## 6. Detections catalog

The full catalog is **`re/geo/detections.csv` — 101 entries** across 10 areas (built from
`det_tools/catalog.py`; `ea 0x0` = resolved by name in `detections_apply.py`). Every row records
`reads / condition / reports / conf`. Area counts:

| area | n | what it covers |
|---|---:|---|
| JB (jailbreak/root) | 25 | engine `k5gV41tvv2D` methods 0–8 (access/exists/symlink/write/spawn/dyld-lib/URL-scheme/FS-API-hook) + `ql49JSh_0F1` dlib/version/bundle probes + `rKHkPtxz7KAF` MobileSubstrate/tweak + container metadata + cached status |
| SYS (fingerprint) | 13 | `+[gtrLuv4udr …]` every `sysctlbyname` (hw/cpu/vm/kern incl. tamper keys `kern.bootargs`/`secure_kernel`/`securelevel`), `uname`, `hw.model`, `KERN_PROC_ALL` process list |
| HK (hook/RE/tamper) | 12 | dyld/dlsym/IMP image map `D8vpKXa3`, RE libs+ports `QrOrh7Npq` (frida/debugserver 127.0.0.1), Secure-Enclave probe → `tamper`, codesign/CodeResources, native RASP core, crypto-mock guard |
| LOC (mock/motion) | 11 | CLLocation serialize + `isSimulatedBySoftware`/`isProducedByAccessory`, jump-vs-last/simulated (LOC-5), CLLocationManager IMP-owner hook check (LOC-10), barometer consistency |
| PRX (proxy) | 9 | `CFNetworkCopySystemProxySettings`/`CopyProxiesForURL`, PAC fetch `FindProxyForURL`, URLSession `isProxyConnection` |
| NET (interfaces/IP/wifi) | 9 | `getifaddrs` tables + `if_data` counters, `en0`/`pdp_ip0`/`anpi0`(USB-NCM tether) IPs, SSID/BSSID CN+NEHotspot |
| DBG (debugger/encrypt) | 7 | `SQX9IBYpya` P_TRACED (`sysctl KERN_PROC_PID`), `ioctl(1,TIOCGWINSZ)`, `isatty(1)`, LC_ENCRYPTION_INFO cryptid |
| RS (RiskSentry builders) | 6 | protobuf `dwr4xcrVX` builders → LocationData / ConnectedWifi / latency / FileSystem / Ntp; descriptors with no builder |
| SIM (simulator/mac) | 5 | arch x86_64/i386, receipt path `CoreSimulator`/`/sandboxReceipt`, iOS-on-Mac, `GCCrashMonitor` env |
| VPN | 4 | `__SCOPED__` `utun`/`ipsec`/`ppp`, `nw_path` interface type |

Detection *data* (jailbreak paths, lib lists, URL schemes) is **not** in the binary — it arrives from
server config (`ios_path_list_for_jailbreak_detection`, `ios_get_dlib_info`, `ios_get_bundle_for_ids|paths`,
…) or from blobs decrypted at runtime by `nu5lPvPr`. The jailbreak engine caches its last status in
NSUserDefaults `gc_latest_jailbreak_status`; rootless-JB `/private/preboot/` hits are stored as
`gc_rtp_detected_paths`. Results flow into the geo packet (and RiskSentry protobuf); the SDK does **not**
crash on a jailbroken device — only the iXGuard RASP guard-tamper path crashes (§9).

---

## 7. RiskSentry pipeline + ancillary services

RiskSentry is the second, independent telemetry pipeline. On `setLicense:`, `GeoComplyClientInternal`
async-calls `-[GCRiskSentryManager restartWithOperatorLicenseData:completion:]`.

```mermaid
sequenceDiagram
  participant CI as GeoComplyClientInternal
  participant M as GCRiskSentryManager
  participant B as BootstrapLicenseManager/CDNLoader
  participant CM as ConfigManager/NetworkLoader
  participant SCH as Collection+Submission schedulers
  participant P as GCRiskSentryDataPool
  participant SU as GCRiskSentryDataSubmitter
  CI->>M: restartWithOperatorLicenseData: (akey + host)
  M->>B: fetch+decrypt bootstrap license (cdn.risksentry.prod.geocomply.com/bootstrap/v1)
  B-->>M: GCBootstrapLicense {config-url, log-url, public-key, root-certs, jwt-expiry}
  M->>CM: RSA-encrypt operator-config request → POST (Bearer JWT)
  CM-->>M: AES-GCM-decrypt → GCRiskSentryConfig (enabled types + intervals + endpoints)
  M->>SCH: start collection (initial + per-type timers) + submission scheduler
  SCH->>P: ~28 feature collectors store features
  SCH->>SU: FULL (first/snapshot) | DELTA (changed only) → protobuf → AES+RSA → POST
  SU-->>M: RiskSentryInnerResponse {is_suspicious, should_reload_config}
  M-->>CI: suspicious → auto re-geolocation; reload → re-fetch config
```

### 7.1 The ~28 feature collectors

Each `GCRS*Feature` implements the `jRcYg71MlwJJ` protocol (`type` numeric code, `jBcvrZsca` key name,
`Y_sgfEZ9` collect, `dwr4xcrVX` build, `hasDataChangedComparedTo:` delta equality). The factory
`-[GCRiskSentryDataCollector createFeatureWithType:]` (0x31f16c) is the authoritative code→class switch.

| code | feature | key → protobuf message | collects |
|---:|---|---|---|
| 0 | NetworkLatency (`K0dnfizZBos`) | `latency` → LatencyData | aggregates stun/websocket/ping/link-quality/location/cellular |
| 1 | Traceroute | `traceroutes` | UDP/ICMP per-hop |
| 2 | Dns | `dnss` | DNS resolution of configured hosts |
| 3 | DeviceConnectionType | `device_connection_type` → DeviceConnectionType | wifi/cellular/wired reachability |
| 4 | DeviceUUID | `device_uuid` | keychain + iCloud-KVS UUIDs |
| 5 | OsInfo | `os` → OsInfo | OS/kernel/build |
| 7 | Vpn (`W5LrgKF0P`) | `vpn` → VpnData | interface prefixes, tunnel protocols |
| 8 | HttpRequestMetrics | `reqs` → HttpMetrics | per-request transaction metrics |
| 9 | LinkQuality | `nwq` → LinkQualityData | network link quality |
| 10 | NetworkRoutes | `nets` → NetworkInfo | routing table |
| 11 | ConnectedWifi (`pOXK2vBgyhJ`) | `wifi` → ConnectedWifiData | SSID/BSSID via NEHotspot |
| 12 | CellIPs | `cllIPs` | cellular interface IPs |
| 13 | PublicIPs | `pubIPs` | public IP via HTTP echo |
| 15 | Ping | `ping_hosts` → PingMetrics | ICMP ping, rtt min/avg/max/mdev, loss |
| 16 | Ntp (`myyfZyZNqt`) | `ntp` → NtpData | SNTP offset per host (clock tamper) |
| 17 | Location (`blmjnC9sLKx`) | `location` → LocationData | CoreLocation fix + precise/auth flags |
| 18 | LearnedWords | `iden` → LearnedWords | learned keyboard dictionary |
| 19 | DeviceInfo | `device_info` → DeviceInfo | name/timezone/language |
| 20 | AppInfo | `app_info` → AppInfo | bundle id/version/permissions |
| 21 | SdkInfo | `sdk_info` → SdkInfo | SDK version/build |
| 22 | EncryptionInfo | `encryption_info` → EncryptionInfo | crypto self-check state |
| 23 | FileSystem | `file_system_info` → FileSystemInfo | file scan |
| 24 | Interaction | → InteractionData | touch/pointer/mouse behaviour |
| 25 | Proxy | `proxy` | system proxy + traffic certs |
| 26 | SocketMetrics | `socket_metrics` → WebSocketMetrics | WebSocket RTT |
| 27 | HttpMetrics (`kaCDolHC`) | → RsMetricData | drains the SDK's own request metrics |

(Codes 6, 14 unused in this build.) Scheduling: `GCRiskSentryDataCollectionScheduler` parses
`ios_rs_data_types_and_changes_checking_intervals` (`type:intervalMs` pairs), runs an initial collection
+ per-group interval timers, and also recollects on `gc_ios_collect_data_for_events_notification`
(app-state / IP / network change). `GCRiskSentryDataSubmissionScheduler`: first submission = **FULL**,
periodic delta via `ios_rs_submission_interval`, periodic **FULL** snapshot via
`ios_rs_snapshot_submission_interval`. Delta diffing compares each feature to its previously-submitted
copy; a feature that does not implement `hasDataChanged…` is always included.

**Config lifecycle** [S]: bootstrap license cached under `com.geocomply.bootstraplicense` (TTL
`ios_rs_license_cache_ttl`); operator config cached per `akey` + version (`ios_rs_config_cache_ttl`).
`ios_rs_enabled == 0` → clears cache and stops (error 9603). Missing akey/host → error 9600. Response
handling: `IsSuspicious` → SDK auto re-geolocation; `shouldReloadConfig` → reload; HTTP 401 → JWT refresh;
**SSL-pinning failure STOPS RiskSentry entirely**.

**Ancillary services** (each shares the license via the proxy, bootstraps its own config, logs to
`logger.geocomply.net`): **MyIP** (`GCMyIPService`, public-IP watcher; on change posts the collect-data
notification, feeding RiskSentry), **beacon scanner** (`GCNearbyBeaconScanner`, iBeacon ranging), **latency
detector** (`GCLatencyBasedDetector`, standalone, disabled on app extensions). **Logging**: operational
logs POST to `https://logger.geocomply.net/logs?type={risksentry|myiplog|beaconscanninglog|latencydata}`
with an `apikey:` header, distinct from the encrypted RiskSentry feature payload.

---

## 8. Crypto & protocol

### 8.1 Primitives

| primitive | API | where |
|---|---|---|
| AES-256-CBC/PKCS7 | `CCCrypt` (GCCrypto `ZOt01iQCpTT7`) | geo V1/V2 bodies + responses, latency |
| AES-256-GCM (12-B nonce, 16-B tag) | CryptoKit (`GCAESGCM`, domain `com.geocomply.aesgcm`) | RiskSentry requests/responses, bootstrap license |
| RSA-OAEP-SHA1 | `SecKeyCreateEncryptedData` (dlsym'd) | `enc_rs` seed wrap |
| HMAC-SHA256 | `CCHmac` ×4 | URL `&h=`, packet `hashValue`, boundary auth, words hashing |
| MD5 | `CC_MD5` | `pubkey_md5` (colon-hex of the PEM string) |
| ECDSA P-256 / ECIES + Secure Enclave | `SecKeyCreateRandomKey`, `SecKeyCreateSignature`, `kSecKeyAlgorithmECIES…AESGCM` | device key / App Attest / keychain integrity |
| CSPRNG | `SecRandomCopyBytes`, `arc4random` | seeds, IVs, nonces |

### 8.2 KDFs (`algo_ver`) [E] — verified on 20 seeds against the original methods

Seed = 214 random bytes (`SecRandomCopyBytes`), expanded to 256 bytes, split into eight 32-byte blocks
`B0..B7`, folded to a 32-byte AES key:

| algo_ver | class | expansion `E[n]` | fold |
|---|---|---|---|
| `2` | `CAARzexzHmLX` | `seed[(x·x) mod 214]` | `B0⊕…⊕B7` |
| `2.1` | `SmXatAfJ` | `seed[(x³) mod 214]` | `(B3∨B1∨B5∨B7) ⊕ B0⊕B2⊕B4⊕B6` |
| `3.0` | `JIN4kff0i` | `seed[(((n−190)(n−188)(n−184))>>6 mod 2¹⁶) mod 192]` | `¬(B1⊕B3⊕B5⊕(B2∨B0∨B4∨B6)⊕B7)` |

Geo V2 uses `2`/`2.1` (`ih8jEEac` selects 2.1); `3.0` is the RiskSentry/bootstrap KDF [G].

### 8.3 Key chain

```mermaid
flowchart TD
  subgraph Embedded["Embedded in binary (static_keys.json)"]
    V1K["geo V1 key 4rf5KyEjw8cjdisnGieJIUhjjhj5f6z\0 + IV gd74jRE90vVD351R<br/>(hidden as shuffled arr/idx, rebuilt by arr_idx_keys.py)"]
    LATK["latency key 6uf4xyEyw8cyvkenGkeHkxhabhy2f6z\0 + IV gn79yuE90vDV761u"]
    WORDK["words HMAC key 1023456789bedcfa"]
  end
  subgraph CDN["Bootstrap license (CDN, self-keyed AES-GCM)"]
    BL["GCBootstrapLicense: public-key (RSA PEM), root-certs (TLS anchors), config-url, log-url, jwt"]
  end
  subgraph LicCfg["License / GeoEngine config XML"]
    SRV["server_pub_key (varsPool.dL2z4Czf)"]
    HMK["packet HMAC key (packet.yJ5pbO2yURy)"]
    BND["boundary_api_secret_key"]
    ROOT["engine pinning rootCerts"]
    JWT["jwt token (rV_fM3uMM)"]
  end
  SRV -->|RSA-OAEP| SEED["per-request seed (214 B, enc_rs)"]
  SEED -->|KDF algo_ver 2/2.1| REQK["per-request AES-256 key"]
  REQK -->|AES-256-CBC| REQ["enc_req (geo V2)"]
  REQK -->|AES-256-CBC| RES["enc_res (response, kept key)"]
  BL -->|RSA-OAEP + AES-GCM| RSREQ["RiskSentry enc_req + enc_rs + nonce + tag"]
  V1K -->|AES-256-CBC| V1B["V1 body / V2 fallback"]
  ROOT --> PIN["GCHttpTask.shouldTrustProtectionSpace:<br/>SecTrustSetAnchorCertificates (anchor pinning)"]
  BL --> PIN
```

Nothing is embedded except the V1/latency/words keys above; the server RSA key, TLS anchors, packet HMAC
key, boundary secret and JWT are all license/config-provided. The V1 key is never a literal — it is
assembled from three shuffled alphabets (`arr`/`idx`) and copied into a 33-byte buffer.

### 8.4 Transport, pinning, protobuf

* Engine URL comes from `GCConfiguration.ePqykYfMGLqc` (license/config), with query
  `?s=1&encrypted=1&plain=0&detectip={0,1}` and `&h=<hmac>` when `ios_enable_hmac`; `Authorization: Bearer
  <jwt>` when `ios_217_support_jwt_auth_enable`; `X-Trace-Req-ID`/`-ID2` trace headers.
* **Anchor pinning** (`-[GCHttpTask shouldTrustProtectionSpace:]` 0x6a9090 / `GCAuthChallengeDetector`):
  only the license/bootstrap-supplied `rootCerts` are trusted (`SecTrustSetAnchorCertificates` +
  `SecTrustEvaluateWithError`). The *server chain itself is copied into HTTP metrics* (`host_certs`,
  `invalid_certs`) and reported to the server (MITM detection). RiskSentry refuses to connect without
  roots. **No certificate or key is embedded.**
* **protobuf**: `proto/risksentry.proto` is the exact wire schema (41 messages, no enums).

### 8.5 Error-code table (geolocation flow) [S]

Server→client mapping is `+[fJZOkVYLQ GNN_bflWmHFQ:]` (0x134c88), bit-exact:

| code | where | meaning |
|---:|---|---|
| 0 | map (server 0/1) | success → `didGeolocationAvailable:` |
| 77 | `d2J0tCqYIRLR` (`<error_code>77</error_code>`) | engine flow error → fallback-to-V1 + retry |
| 600 | `KiFCHyv00RK` ts-drift + map default (server 4/7/8/9/11/12/16/501/…) | unexpected engine response / timestamp drift |
| 602 | map (NSURLError −1005/−1009) | network / no connection (also collected by GCNetwork602ErrorOperation) |
| 603 | `Byo7Y9lOv` empty body + map (server 5/14/15/99/403/5xx; NSURLError −1001/−1003/−1004) | empty / invalid response |
| 604/605/607/608/609/640 | map (server 10/6/2/13/3/17) | engine conditions (numeric only; host-facing text host-defined [G]) |
| 1400 / 1403 | `GCCloudError` (cloud post + URL builders) | invalid/missing engine URL / hmac / configuration |
| TOO_LONG_FROM_GEOLOCATION_{START_TO_END,END} / FROM_REQUEST_START_TO_END | expiry guards in submit path | elapsed exceeds `ios_max_time_*` |

Timestamp-drift logic (`KiFCHyv00RK`, error 600): config `AiUyPrJdZ4U` = ts-check mode (0/1/2);
`GCDataStorage` ts-state values 1=ok(mode2), 2=drift(mode2), 3=drift(mode1), 4=ok(mode1); only mode2+drift
fails the op inside the method.

---

## 9. Native RASP core

iXGuard's own RASP ("runtime application self protection") lives in **three bodies plus a mod_init**, all
CFF-flattened, all calling their APIs through private dlsym tables (no sensitive imports) and making raw
`svc #0x80` syscalls whose numbers are `const − key` MBA forms [E/S].

| body | VA | role |
|---|---|---|
| `+[xLd2HhMPC z1MH5mNw]` | 0x520b94 (~200 KB, 1371 CFF edges) | main ObjC RASP: all checks, 34-API table, 13 raw svc, 16 `brk` |
| `+[xLd2HhMPC UVA2sgG3ptn]` | 0x4ff274 | dispatch-once trigger **inlined into ordinary getters**, so checks run repeatedly |
| `sub_503080` | 0x503080 | ObjC RASP helper C: 1 `__mac_syscall`, 2 `brk` |
| `sub_740F6C` | 0x740f6c | Swift RASP: CryptoKit AES-GCM table @ 0x8cd290, 1 `__mac_syscall`, 1 `brk` |
| `InitFunc_0` | 0x739764 | mod_init load-time integrity compare (MBA-keyed, cmp vs `0xFA6B660924041686 − key`) |

**What it checks** (API set [E], svc numbers/args [E/S], string assignment [S/G]): Mac detection
(`fopen("/opt/homebrew/bin/brew")` + `SystemVersion.plist`); AMFI developer-mode via two `sysctl`
name2oid lookups (`security.mac.amfi.developer_mode_status`, `…launch_env_logging`); sandbox/MAC policy
(`__mac_syscall(policy,2,arg)` ×3, policy name decrypted at runtime, "Sandbox"/"AMFI" [G]); jailbreak
write/unmount test (8× `unlink`, 1× `unmount` — a sandboxed app must fail these); `readlink` (`syscall 58`);
Mach exception-port/debugger (`task_get_special_port` + `mach_port_*` + `mach_msg`); injected dylibs
(`_dyld_image_count`/`_dyld_get_image_header` + `getenv` for `DYLD_*`); swizzle/IMP hooking
(`class_getInstanceMethod` + `method_setImplementation`); and App Attest (`GCAppAttest*Info` + SecKey*).

**Raw `svc` tally (corrected by rasp.md over earlier docs)**: **15 live** = 8× `unlink` + 1× `unmount` +
3× `__mac_syscall` (2 in z1, 1 in body C) + 2× `sysctl` AMFI name2oid + 1× Swift `__mac_syscall`; plus the
dlsym'd `syscall(58)`. The other ~28 `svc` are dead generic gateway stubs.

**How results are reported — two outcomes, no third:**

1. **Crash** — 19 `brk #1` traps (16 in z1, 2 in sub_503080, 1 in Swift) are **anti-patching landmines**:
   each sits after an opaque "good" edge that is always taken in a clean run; flipping a guard drops into
   the adjacent `brk`. The core does **not** crash merely for running on a jailbroken device.
2. **Geo packet** — the detection results are serialized by `gG5t7Q3sy` into the `rtp*` cluster
   (`rtp_list`, `rtp_list_data/hv/ts`, `rtp` — iXGuard runtime-tamper-protection output, PCs 0x604430…
   0x60e4e4) and the App Attest channel (`app_attest` 0x624590, `challenge` 0x604df0, `attestation`
   0x63d66c). The SDK's own vendor detectors separately feed `tamper` (SE probe), `app_hooked`/`hooked_id`
   (dyld/IMP map), `process_debugged`/`lldb_attached`/`debug` (DBG ops), `app_encrypted_status` (cryptid),
   `jailbreak`/`rooted` (the `k5gV41tvv2D` engine). So RASP state leaves the device **only inside the geo
   packet** — there is no separate beacon.

---

## 10. What is static-undecidable, and residual gaps

**Static-undecidable (lives server-side):**

* **The geolocation verdict itself.** The engine's cross-correlation policy, the pass/fail/ban thresholds,
  the step-up rules and the `safe_zone` geometry all live in the GeoEngine and operator config, not the
  binary. The client only ships evidence and maps a returned code (§8.5).
* **The 399 `ios_*` config keys + `GCRiskSentryConfig`.** Every detector's path/lib/scheme list, every
  threshold (`ios_possible_max_speed`, barometer thresholds, port ranges), which detectors run, collection
  intervals, endpoints (engine URL, RiskSentry submit URL, App Attest / boundary URLs) all come from the
  XML config / bootstrap license at runtime.
* **License/JWT/keys.** server RSA pubkey, TLS anchors, packet HMAC key, boundary secret, JWT — all
  license/config-provided; nothing to extract from the binary.

**Residual analysis gaps:**

* `gG5t7Q3sy` (geo-packet XML serializer, ~72k insns) is **disasm/state-walk only** — full Hex-Rays
  crashes IDA; 112 tag names remain dynamic (`(dyn)`), and deep nesting (level ≥3) under the biggest
  aggregate containers (`anti_spoof`, `store_receipt`, `simulation`) is [S-partial] (a few sub-sections may
  be shown one level too shallow).
* RiskSentry `algo_ver` exact value and base64/JSON field order live inside the merged VM bodies
  (`sub_1B5A00`, `sub_A3F54`, `sub_58D5B0`) — strings fix the field *set*, not the order; a single Frida
  hook on `SecKeyCreateEncryptedData`/CryptoKit seal would confirm.
* Native RASP per-`BLR` API identity is a runtime index through `sub_3766AC`; `__mac_syscall` policy names
  are runtime-decrypted ("Sandbox"/"AMFI" [G]).
* 604/605/607/608/609/640 human-readable meaning is host-defined [G] (numeric only in the binary); 121
  renamed classes remain unclassified; the `DecryptData` static userInfo message dicts
  (off_83AD18/AF48/B240) are not cleanly dereferenced.
* Some protobuf descriptors (`VpnData`, `LocationIntegrityScan`, `NetworkInfo`, `WifiApsData`) exist but
  **no code references their classes** in this build — carried schema ahead of enabled features.

---

## Appendix — key files

* **Reports**: `architecture.md`, `obfuscation.md`, `protocol.md`, `detections.md` (+ `detections.csv`),
  `risksentry.md`, `pipeline.md`, `response.md`, `rasp.md`, `packet_structure.md`, `builder_fields.md`,
  `../geo_strings.md`.
* **Schema**: `proto/risksentry.proto` (41 messages); keys `keys/README.md` + `keys/static_keys.json`.
* **Recovered data**: `geo_decrypted_strings.json` (787 blobs / ~7.3k strings), `arch_tools/pool_strings.json`
  (6,587 identifiers), `arch_tools/pretty_maps.json`, `gpb_descriptors.json`.
* **Tooling** (none run on the real DB): `*_apply.py` IDAPython rename/comment maps; `obf_tools/strdec.py`,
  `det_tools/`, `protocol_tools/{geo_crypto.py,kdf.py,arr_idx_keys.py,objc_emu.py}`, `arch_tools/`,
  `mvgdeob_patch/`, `rasp/slice2.py`.
