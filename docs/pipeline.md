# GeoComplySDK — geolocation request pipeline (operation by operation)

Target: `samples/geo/GeoComplySDK_deflat` (iOS arm64, iXGuard, CFF removed). Builds on
`re/geo/architecture.md` (class/selector map, lifecycle). Confidence: **[S]** static/decompiled,
**[E]** emulated, **[G]** guess. Addresses are file offsets in the deflattened DB.
Selector names resolved from `arch_tools/pool_strings.json` (iXGuard pool decryption).

Scope: the geolocation NSOperation DAG built by `GCOperationManager` and its ~20 operations, the
packet build/protect/submit path and `{enc_res,enc_iv}` response handling, and the `GCVarsPool`
int-keyed slots. Detection/anti-spoof op internals (RE / debugger / jailbreak / device-signals /
running-process) are owned by the detections agent — only their pipeline role, dependencies and I/O
are given here (see `re/geo/detections.md` when present). Crypto/protocol details → `re/geo/protocol.md`.

---

## 1. Operation DAG — construction (`-[GCOperationManager gvO7LpSd]`, 0x49e8c4) [S]

Entry points on `GCOperationManager` (`gA9A9p7ojY`):
* `g0M1TmfqZ` (0x6eef94) builds the optional **GCLicenseOperation** (`alloc/initWithVarsPool:`,
  `setDelegate:`, `setLogDelegate:`, `setQueuePriority:8`).
* `gvO7LpSd(licenseOp, checkingConfigOp, varsPool, delegate)` (0x49e8c4) builds **all other ops**,
  wires dependencies, and returns the ordered `NSMutableArray` of operations.
* `K14Wh5e_uG(varsPool, checkingConfigOp, delegate)` (0x1b3f90) = *enqueueGeolocationOperations*:
  `licenseOp = g0M1TmfqZ(...)`, `ops = gvO7LpSd(licenseOp, checkingConfigOp, varsPool, delegate)`,
  then `[operationQueue addOperations:ops waitUntilFinished:0]`.
* `qPGFK4s3(varsPool, checkingConfigOp, delegate)` (0x14ce60) = same but `licenseOp = nil`
  (cached-config fast path, no fresh license op).

Common wiring applied to every op: `initWithVarsPool:` (`obtbP6ZFDR6`), `setDelegate:` =
GeoComplyClientInternal, `setLogDelegate:` (`setX5TK4xnCU:`) = client. Collection/RASP sub-ops that
only post into the vars pool get **only** `setLogDelegate:` (no `setDelegate:`): jailbreak, dnsinfo,
dns-validation, cellIP, ethernetIP, sntp, device-signals. `setQueuePriority:8`
(`NSOperationQueuePriorityVeryHigh`) is set on config, extra-info, location, debugger-detection(*),
package-submission and geo-request. Dependencies are `addDependency:` (`addDependency:`).

### Dependency edges (verified in `gvO7LpSd`)
* **License** → NetworkService, Configuration, CheckingConfiguration (only if licenseOp != nil)
* **Configuration** → ExtraInfo, MoreInfo, Jailbreak, DnsInfo, DNSValidation, CellularIP,
  EthernetIP, Sntp, ReverseEngineering, Debugger, DeviceSignals
* **ExtraInfo** → Location
* **Network602Error** → LogSubmission
* **PackageSubmission** depends on: Network602Error, RunningProcess, Location, ReverseEngineering,
  Debugger, MoreInfo, Jailbreak, CellularIP, Sntp, NetworkService, EthernetIP, DnsInfo,
  DNSValidation, DeviceSignals  (NOT directly on Configuration/ExtraInfo — those are transitive
  via Location; NOT on LogSubmission)
* **GeoLocationRequest** → PackageSubmission

`GCWifiInfoOperation` (`htjng8p7bDwx`) and `GCCancelGeoLocationRequestOperation` (`J3WL4Hw0q`) are
**not** part of this DAG — Wi-Fi is event-driven (collected via notifications), cancel is a separate
one-shot op (§cancel). The `GCSntpOperation` and `GCNetworkServiceOperation` take an extra helper in
their init (`j0wGkbtWc8o` / `K6vuut2UUJ7` contexts).

```mermaid
graph TD
  L["GCLicenseOperation<br/>gD1sFC81 (optional)"]
  CC["GCCheckingConfigurationOperation<br/>ozuTQaQBE (optional)"]
  C["GCConfigurationOperation<br/>VRshNmeAM • prio8"]
  X["GCExtraInfoOperation<br/>KH__vwwiWFwf • prio8"]
  LO["GCLocationOperation<br/>uD2jXpKoP • prio8"]
  MI["GCMoreInfoOperation<br/>rKHkPtxz7KAF"]
  JB["GCJailbreakDetectionOperation<br/>YrXfKdXj5Tss"]
  DI["GCDnsInfoOperation<br/>mHCUxqUqxj"]
  DV["GCDNSValidationOperation<br/>Zpqmd1MpX"]
  CI["GCCellularIPOperation<br/>WEqPWMfCR"]
  EI["GCEthernetIpOperation<br/>qYi_9mnI"]
  SN["GCSntpOperation<br/>XqI5ftSI"]
  RE["GCReverseEngineeringDetectionOperation<br/>QrOrh7Npq"]
  DB["GCDebuggerDetectionOperation<br/>SQX9IBYpya"]
  DS["GCDeviceSignalsOperation<br/>pb5wRpZn"]
  NS["GCNetworkServiceOperation<br/>j0qVaOvlhmIN"]
  RP["GCRunningProcessOperation<br/>ACfuKbHqkksK"]
  N6["GCNetwork602ErrorOperation<br/>dmiDnjiR"]
  LS["GCLogSubmissionOperation<br/>j4X28NK3lm6m"]
  PS["GCPackageSubmissionOperation<br/>dcEs18oyiwkR • prio8"]
  GR["GCGeoLocationRequestOperation<br/>k7f45eX2D9Y • prio8"]
  L --> NS & C & CC
  C --> X & MI & JB & DI & DV & CI & EI & SN & RE & DB & DS
  X --> LO
  N6 --> LS
  LO & MI & JB & DI & DV & CI & EI & SN & RE & DB & DS & NS & RP & N6 --> PS
  PS --> GR
```

---

## 2. `GCVarsPool` (`gC9IBVHtXfn1`) — int-keyed slot map [S]

The pool is a `GCBaseObject` holding a `NSMutableDictionary _CfRcu7aI` of raw string-keyed values plus
63 typed properties. `-[gC9IBVHtXfn1 aEwd8kb9:(NSInteger)key]` (0x3cf700, *objectForVar:*) is a
`@synchronized` switch: each int key maps to a property getter (sent to self) and boxes scalars
(`numberWithInteger:` / `numberWithBool:`). The slot→getter map (and arch-confirmed meanings):

| slot | getter selector | type | meaning |
|---:|---|---|---|
| 0 | `customFields` | id | GCCustomFields (transaction customFields) |
| 1 | `DoK7XFhTz0` | int64 | counter [G] |
| 2 | `NOciSIepP` | id(NSString) | **license string** (arch: `varsPool[2]=license`) |
| 3 | `y8D9sWmhEQu` | id | **GCLicense** parsed object (`KI5D1W9b6E`) |
| 4 | `QE89AK8jGAoA` | id | **GCConfiguration** (`B7ky_3p3`); nil'd on license change |
| 5 | `RXfH077vzm_` | id | cached-config companion; nil'd on license change |
| 6 | `fCJo1LLEcrK` | id(dict) | keyed dictionary read in packet build (encrypted key) |
| 7 | `N9ghpqjlqo` | id(NSString) | **userId** |
| 8 | `userPhoneNumber` | id(NSString) | **userPhoneNumber** |
| 9 | `jddgaM9x` | id(NSString) | **geolocationReason** |
| 10 | `yZX8kr3mqB` | bool | flag [G] |
| 11 | `wy4A6u2H` | id | |
| 12 | `CfRcu7aI` | id(dict,copy) | the raw string-keyed vars dictionary |
| 13 | `of5TyVHi3lKE` | bool | op-gate flag read by `GCSDKOperation start` |
| 14 | `VnggicGV8` | bool | |
| 15 | `aMmGy4FHcId` | bool | |
| 16 | `Jpm4gglAjQy` | int64 | |
| 17 | `amT0BxiyYDS` | int64 | |
| 18 | `yDNLi8dpQ` | id | date formatter / string [G] |
| 19 | `HWUdWy4zyJ` | int64 | |
| 20 | `SBU5ajwn` | int64 | |
| 21 | `PBozkHavF` | int64 | submit-time transaction counter (read in postGeoPacket: `AT_SUBMIT_TIME=%ld`) |
| 22 | `VbzgWmw8djhj` | int64 | |
| 23 | `ymlgBmhut` | id | |
| 24 | `EvbYZXNb1y1` | bool | |
| 25 | `I9wBiIUx6IF` | id(NSString) | **userSessionID** (arch: `varsPool[25]=session`) |
| 26 | `R2llz9kWYf6` | int64 | |
| 27 | `F2kewjtyX` | id | |
| 28 | `f0IKZ1qUtU` | id | **GCTimeRecorder** (read by `GCSDKOperation initWithVarsPool:`) |
| 29 | `ZPdrsUzF` | id | |
| 30 | `edyPRxPe` | id | |
| 31 | `WbIpnaizsp` | id | |
| 32 | `VobIhkeO0EeO` | id | |
| 33 | `yyMgEXUJqo6T` | bool | |
| 34 | `yWpKVmEWMJIa` | id | |
| 35 | `bX1yIbM_XX` | id | |
| 36 | `JC85g9wrNr` | id | |
| 37 | `rtFJwup1fJp` | id | |
| 38 | `SXt70kxP3A` | id | |
| 39 | `Hwpkuqfsvw6` | id | |
| 40 | `Px1TgYFoZLkg` | id | SNTP result holder [G] |
| 41 | `e1guX7l12` | id | |
| 42 | `x6hJyEC75a` | id | |
| 43 | `ayFxUOf_G4Q` | id | |
| 44 | `V072FRgPVeI` | bool | |
| 45 | `m9c_89Hp` | id | |
| 46 | `MOtIpDRs` | id | |
| 47 | `reasonCode` | id | **GCReasonCode** (arch: `varsPool[47]=reasonCode`) |
| 48 | `nyWfj9tVx7J` | id | |
| 49 | `h0DHOAiKnz` | id | |
| 50 | `yYbZuW2mCFow` | id | |
| 51 | `mr6Cwesxbmv` | id | |
| 52 | `UvtVJTmDVDl` | id | |
| 53 | `mEf3itlytzOh` | id | |
| 54 | `ghXKFJsKvr1` | id | |
| 55 | `WonHEtgloj` | id | |
| 56 | `o63gC2K4vr_Y` | id | |
| 57 | `bMsLeQS2` | id | |
| 58 | `YP3eGD8Pnsx_` | id | |
| 59 | `bZGnJza6Qnf` | id | |
| 62 | `JsnfTvie` | id | |
| 63 | `c0plhJgGs` | id | |

Writers: `-[gC9IBVHtXfn1 setValue:forKey:]` (0x163be0) and the 63 typed setters. The client's
`JfbN6BqI116` seeds slots 0/7/8/9/25/47 at transaction start (arch §5.2). `setLicense:` sets slot 2
and nils 4/5.

---

## 3. Packet build — `GCPackageSubmissionOperation` (`dcEs18oyiwkR`) [S]

ivars: `delegate`, `F7WbZbwl5iIO`(the live `GCGeoPacketProcessor`), `es5BSF0gKo`(int, retries),
`CWub583Q`(NSString), `uu1pzDsZHf`(processor factory `FjKfX7rqK`), `n7R8ynCT`, `hThe7JE_`,
`VbL7nfVeixqY`(NSArray, recorded locations).

### `-[dcEs18oyiwkR start]` (0x82db8)
1. KVO `isExecuting=1`; `[GCDataStorage sharedInstance scp928KU:0]`; stop the `CLLocationUpdater`
   collector (`OS2eAsHJYG pbVsB71Db`).
2. `EqpsczkVDHSH` — block until sensor/collection data is ready.
3. Expiry guard: reads `[varsPool NyuVZ0BI8d]`; if elapsed > `ios_max_time_from_geolocation_start_to_end`
   → `dD2UTrybUBxh(JMvAs2Qejz errorFor "TOO_LONG_FROM_GEOLOCATION_START_TO_END")` and abort.
4. `vk5yTy66q9` (buildSubmitPacket) then `mNYSYDLds` (postGeoPacket).

### `-[dcEs18oyiwkR vk5yTy66q9]` buildSubmitPacket (0x6dda9c)
* Builds **`MvGq98WUPp9` = GCPackageDataService** (the packet model, §3.1).
* `config = [varsPool TTRQEeTG]`; `slot6 = [varsPool objectForVar:6]` then `objectForKey:<enc>` —
  a per-request keyed blob.
* Hash value / HV2: `kdimYiB6` HV-generator compares the stored vs recomputed hash
  (`ios_add_hash_value`, `ios_trim_space_before_calculating_hv2`); logs "HVGenerator is changed!"
  on mismatch. Inconsistent-solution check (`PawT42GK6C`, `ios_submit_inconsistent_solution`).
* Reads `GCDataStorage` (`iKOrTElh`) collected blobs and the `PX1tspLT` dictionary, folds them into
  the data service via a chain of internal fill selectors (pool-encrypted, not recovered).
* Ends by calling `mNYSYDLds` (postGeoPacket).

### 3.1 Geo-packet field model — `GCPackageDataService` (`MvGq98WUPp9`) [S]
This object is the full V1(XML)/V2(JSON) request payload; `GCGeoPacketBuilder`/processor serialize its
properties. Clear-named fields and their source:

| field (ivar) | source / meaning |
|---|---|
| `userId` | varsPool slot 7 (host `userId`) |
| `userPhoneNumber` | varsPool slot 8 |
| `geolocationReason` | varsPool slot 9 |
| `customFields` | varsPool slot 0 (`GCCustomFields`) |
| `userSessionID` | varsPool slot 25 |
| `reasonCode` (`GCReasonCode`) | varsPool slot 47 |
| `akey` | license akey (from GCLicense) |
| `timeZone` | device TZ |
| `batteryState` (ll) | device signals / MoreInfo |
| `transactionCount` (ll) | per-session counter (varsPool slot 21 `AT_SUBMIT_TIME=%ld`) |
| `hashValue`, `hzJtPVcaB` | HV / HV2 integrity hashes (`kdimYiB6`) |
| `FHs9JUSxwPy3`,`uWzRNIp8m9S`,`TVONwMSSU5x` (`T6eDTxBCF`) | best / warm-up / after-geoloc **location records** |
| `CHfuFw6WFVA`,`VbL7nfVeixqY` (arrays) | location history / recorded locations (LocationOperation) |
| `generalInfo`,`processInfo`,`BWdBtU9mtXK`(GCBundleInfo),`deviceInfo` | ExtraInfo / MoreInfo / DeviceSignals |
| `Vaa0urVztWAs` (NSError) | flow/collection error |
| dictionaries `gqI3RRndJlO`,`GilxHse5vKKo`,`IS5kzFWX`,`P1BtBw8vjTd`,`t9PjMyQHrihF`,`gSfjaCehvY`,`DiDGnz_B`,`nIetxWfYhH`,`bU6JRDZIV`,`zrT9eADi`,`vJrfG_JJw`,`PX1tspLT`,`CfRcu7aI` | per-subsystem collector blobs: DNS, cell/pub IP, Wi-Fi, SNTP/NTP, sensors, network-change, RASP/device-signals, running-processes, HTTP/cert metrics (keyed from `GCDataStorage`) |
| arrays `Zr9ASTebAL`,`dkVlMnbb9un`,`IxGUADlc1iUw`,`kU9KZZ8HvJ_`,`iaVaF3jZwm_m`,`svb67BLvNhU5` | IP lists, interface lists, ping/traceroute points, etc. |

### 3.2 XML tag emission — `GCGeoPacketBuilder` (`gCHo20Xj`) [S, partly disasm-only]
`gCHo20Xj` is both the request XML builder and an `NSXMLParser` delegate
(`parser:didStartElement:…`, `parser:foundCharacters:`, `parser:didEndElement:…`) for responses,
holding `oYxvOvFXQY` (`xQhEJpmr91` response model). The top-level serializer
**`-[gCHo20Xj gG5t7Q3sy]` (0x5fffcc) is ~287 KB / ~72 000 instructions — full Hex-Rays crashes IDA**,
so it is **disasm-only**; it drives small per-section emitter helpers
(`eA7g9p2a` 0x33460, `PHFBpnCHgSz` 0x15bc3c, `sEJoVlHur` 0x311168, `kS8fCc3UT7s` 0x81f14,
`nVxBzhqahl` 0x6d2e54, `cts1nrsG` 0x5e468c, `khvZe22RdN` 0x369c5c, `KJtSpOsid2q` 0x49a760,
`GJWRuKzDUR` 0x110070). Sampled XML tags recovered from those helpers: `faas_cache`, `app_metric`,
`code_signature`, `encryption_info`, `nwq` (+`ts`,`value`), with hex (`%02x`) and numeric formatters.
The complete tag set is the serialization of §3.1; remaining tag spellings are in the disasm-only driver.

---

## 4. Submit — `-[dcEs18oyiwkR mNYSYDLds]` → processor → cloud [S]

### postGeoPacket (`mNYSYDLds`, 0x40dd28)
* Second expiry guard (`w8Zqagz0R1_B`) → error "TOO_LONG_FROM_GEOLOCATION_END" (`Ur3HgubfF6RU`).
* Builds the processor via the factory: `[FjKfX7rqK Xiq6lF3E:(varsPool, packet, …)]` (0x56bba0) →
  `alloc pcJR1sfDZ`, `JS8YRLDspJNX(…)`, retries `FVrdi5oyRR = [config mt7wwqF971]`
  (`ios_maximum_retry_time`, default 3). Stored in `F7WbZbwl5iIO`.
* Logs `AT_SUBMIT_TIME=%ld` (varsPool slot 21+1), `AT_START_SUBMIT`, fallback-info traces
  (`FallbackInfo before/after encrypting`, `<DB_LG_TEST>[Req]%@</DB_LG_TEST>`).
* Calls processor `R2ZrbcYUkD` (choose V1/V2).

### V1/V2 choice — `-[pcJR1sfDZ R2ZrbcYUkD:packet dataService:retries:varsPool:]` (0x6d46e8)
`if ([varsPool HVEU_fEv7G] & 1)==0  →  postPacketV2 (ucjNJCY0)  else  postPacketV1 (jCwpQTw16)`.
`HVEU_fEv7G` is the legacy/flow selector tied to `ios_support_config_flow_v2`.

### postPacketV2 (`ucjNJCY0`, 0x40c58c, JSON) and postPacketV1 (`jCwpQTw16`, 0x57ad54, XML) [S]
Both have the same shape (log "Start Post packet V2/V1"):
1. `req = GCCloudRequest (glrfdjyp)`; `[req setBody: [packet aT_5]]`; `[req aBxe:YES]` (encrypted flag);
   from `GCDataStorage byte_8C8AA0` set the detect-ip flag `[req byte_8B04E3:@(…)]`;
   `[req aP_10:[packet aP_9]]`; `[req asc_8C7F0C:[self aC_7:packet,varsPool]]` (headers/trace).
2. `[self aT_6:req,varsPool]` finalize.
3. If elapsed too long and delegate responds → error "TOO_LONG_FROM_GEOLOCATION_END".
4. Else `[cloudService <send>:req completion:block]` — V2 via `aK_1`, V1 via `byte_8C8668`;
   completion blocks `sub_43DFE8`/`sub_414EE8`/`sub_6B4EB4` (V2), `sub_37B3D8`/`sub_6E1C1C`/`sub_458794` (V1).

### GCCloudService post — V2 `t7b7pM43bKx` (0x5d2ad4) / V1 `uUSdVh_Rx9g` (0x5173a0) [S]
(`GCCloudService` ivars: logDelegate, `QE89AK8jGAoA`=GCConfiguration, `YYffTBBE`=GCLicense,
`Nu39QBv8Dw`, `yvGl9SONUaz`=varsPool.)
1. Pre-checks `byte_8A9259`/`aO_6`.
2. **Headers** (`NSDictionary → mutableCopy`):
   * V2: `Content-Length:%ld`, `Accept:*/*`, `Content-Type:application/json`
   * V1: `Content-Length:%ld`, `Content-Type:application/xml`
   * `Authorization: Bearer <jwt>` — only when `[config aH_3]` (`ios_217_support_jwt_auth_enable`)
     **and** `[license aL_4]` token is non-empty.
   * trace header (`byte_8BEF6F`) when the request carries a trace id (`X-Trace-Req-ID`).
3. **URL** from `[self byte_8BC770 / aHt2F : request &err]` (built from config:
   `'?%@encrypted=1&plain=0&detectip=%@'`, `&h=<hmac>` when `ios_enable_hmac`). If the URL is nil or
   its host is empty → **error 1400** `GCCloudResponse(U0lPCp20EYoc)` with
   "Invalid engine URL" / "Require url for calling api." passed to the completion block.
4. Builds **`GCHttpTask` (`YLgAP5nbc`)** = `initWith(url, headers, body…)`; sets encrypted/plain flags,
   timeout from config (`byte_8AF1C0`), retry metrics `=2`; `[self aC_8:task request]` attaches the
   server-trust evaluator (license-CA pinning, `ios_enable_http_ca_integrity`) + metrics; sets the
   completion block and resumes the task.

---

## 5. Response handling `{enc_res, enc_iv}` [S]

The engine returns JSON `{enc_res, enc_iv}`. The cloud completion blocks hand the data to the
processor; `-[pcJR1sfDZ tryToParseToDictFromData:aesKeyData:packageDataService:]` AES-decrypts
`enc_res` with `enc_iv` using the **per-request AES key** carried by the packet/data-service (key
derivation and the RSA/`ios_protection_key` wrapping are in `re/geo/protocol.md`). Failure strings:
"Cannot decrypt to Json", "res/iv is nil", "Decrypting Response Failed"; empty response → **error 603**.

`-[pcJR1sfDZ d2J0tCqYIRLR]` (0x1b16a4) processes the **decrypted/unprotected** packet string:
* normalizes spaces, checks `containsString:"<error_code>77</error_code>"` → `GCFlowErrorInfo`
  (`EtdxmnMaB`) code **77** ("1.0") = engine flow error (wrapped as `NSError` domain "DecryptData").
* logs `unprotected packet: [%@]`, builds `GCCloudResponse` (`U0lPCp20EYoc`) {data, n0KIB36ElVZ, error}
  and fires delegate `OfBxHjia7p2Q` (didProcessPacketSuccessfully) or `uEmTzTOjq1RB` (failed).
* Fallback/retry (`fallBackToFlow1…`, `retryPostGeoPacket…`, `ios_retransmission_*`,
  `ios_retransmission_excluded_http_codes`) is driven from the processor retry count.

---

## 6. Response validation — `GCGeoLocationRequestOperation` (`k7f45eX2D9Y`) [S]

`-[k7f45eX2D9Y start]` (0x5ddef4): KVO isExecuting; `[GCDataStorage kWHbRwum]`; takes the engine
response from the delegate (`OkRMpGaJ9q` = server error code); `[self KiFCHyv00RK:response varsPool]`
(validate). 
* No server error and `fJZOkVYLQ GNN_bflWmHFQ(code)` maps clean → delegate `Q1BVh4u1U`
  (geoLocationRequestOperationDidFinishWithResponse:).
* Server error → `NSError` domain **com.geocomply.iosclient** + delegate `DJDwbBB7KL`
  (…DidFailWithError…) tagged **SERVER_ERROR**; generic failure uses `JMvAs2Qejz dlBYA2Jdl0Cs`.

`-[k7f45eX2D9Y KiFCHyv00RK:response varsPool]` (0x124d70): reads config `AiUyPrJdZ4U` (timestamp-check
mode) and `AUBpuyr9wG7Y`; computes response timestamp `GRe43En0OYQ` vs local (`XbxA4qwxOo`,
`om0jHgtr`); on drift/mismatch builds `NSError` domain **com.geocomply.iosclient** code **600**
("Geolocation Service response received. ts=…"), stores it in varsPool `DwDv6Cp1E9f` and persists the
engine ts in `GCDataStorage hnWBuO5zC` (modes 1/2).

---

## 7. Per-operation table [S]

`role` = what it contributes; `reads`/`writes` at the resolution recovered (slots = `GCVarsPool`
int-keys from §2; most collectors publish their blobs into `GCDataStorage` (`iKOrTElh`), which the
packet build folds into the data-service dictionaries of §3.1). Detection-op internals are owned by
`re/geo/detections.md`.

| op class (renamed) | role | depends on | reads | writes | errors |
|---|---|---|---|---|---|
| GCLicenseOperation `gD1sFC81` | parse license string → GCLicense (version, host/engine, log_endpoint, akey) | — | slot2 (license) | slot3 (GCLicense) | licenseOperationDidFinishWithResult: failure |
| GCConfigurationOperation `VRshNmeAM` | fetch+parse engine `conf_resp` → GCConfiguration (399 `ios_*`) | License | slot2/3 | slot4 (GCConfiguration), slot5 | config fetch/parse error |
| GCCheckingConfigurationOperation `ozuTQaQBE` | decide if cached config valid (else trigger config fetch) | License(opt) | slot3/4 (cached cfg, `ios_cached_config_valid_duration`) | slot4 | — |
| GCExtraInfoOperation `KH__vwwiWFwf` | device extra-info + bluetooth status (`ZX8dhZcUg3`) | Configuration | config | GCDataStorage extra-info dict | — |
| GCLocationOperation `uD2jXpKoP` | CoreLocation acquisition via `GCLocationManager`; best/history/warm-up location records | ExtraInfo | config, permission state | location records (`T6eDTxBCF`), history arrays | location service disabled / permission / precise-off |
| GCMoreInfoOperation `rKHkPtxz7KAF` | device signals (`ZkqXMDLiHpw`,`ZX8dhZcUg3`): battery, screen, locale, disk, OS history | Configuration | config | GCDataStorage device dicts | — |
| GCJailbreakDetectionOperation `YrXfKdXj5Tss` | jailbreak/RASP checks (detections.md) | Configuration | `ios_enable_rasp_jailbreak`, path lists | RASP verdict dict | — |
| GCDnsInfoOperation `mHCUxqUqxj` | DNS resolution (`YduilTFT` ifaces, `u7sYCQygD0S` resolver) | Configuration | `ios_check_dns*`, `ios_dns_resolving_hosts` | DNS dict (GCDataStorage) | — |
| GCDNSValidationOperation `Zpqmd1MpX` | validate DNS answers vs well-known servers | Configuration | `ios_well_known_dns_servers` | DNS-validation dict | — |
| GCCellularIPOperation `WEqPWMfCR` | cellular/true-IP over cellular (`YduilTFT`) | Configuration | `ios_trueip_over_cellular`, `ios_cell_ip_max_record` | cell-IP array | — |
| GCEthernetIpOperation `qYi_9mnI` | wifi/ethernet IP (`ZX8dhZcUg3`) | Configuration | `ios_trueip_over_wifi_or_ethernet`, `ios_pub_ip_max_record` | pub-IP array | — |
| GCSntpOperation `XqI5ftSI` | SNTP network time (`u7sYCQygD0S`, helper `j0wGkbtWc8o`) | Configuration | `ios_enable_sntp`, `ios_sntp_hosts/timeout` | SNTP/time blob, varsPool slot40 [G] | — |
| GCReverseEngineeringDetectionOperation `QrOrh7Npq` | RE/tamper detection (detections.md) | Configuration | `ios_enable_rasp`, RE artifacts | RE verdict | — |
| GCDebuggerDetectionOperation `SQX9IBYpya` | debugger detection (detections.md) | Configuration | `ios_enable_debugger_detection` | debugger verdict | — |
| GCDeviceSignalsOperation `pb5wRpZn` | device signals aggregate (detections.md) | Configuration | `ios_collect_device_signals` et al. | device-signals dict | — |
| GCNetworkServiceOperation `j0qVaOvlhmIN` | start network-status monitor (`JR65AVj_`), proxy/VPN/interfaces | License | config | network/VPN/proxy dict | — |
| GCRunningProcessOperation `ACfuKbHqkksK` | enumerate running processes → `running_processes` | (none / PS only) | `ios_collect_app_process` | `running_processes` field | — |
| GCNetwork602ErrorOperation `dmiDnjiR` | collect prior 602 network errors (set) | — | stored 602 errors | 602-error set | — |
| GCLogSubmissionOperation `j4X28NK3lm6m` | submit collected logs to logger.geocomply.net | Network602Error | `ios_submit_non_error_logs`, log store | log upload | — |
| GCPackageSubmissionOperation `dcEs18oyiwkR` | build packet (§3) + protect/post (§4) + response (§5) | all collectors + Location + RASP | slots 6/21 + config + GCDataStorage blobs | engine request; GCCloudResponse | 1400 (URL), 603 (decrypt), 77 (flow), TOO_LONG_* |
| GCGeoLocationRequestOperation `k7f45eX2D9Y` | validate engine response (§6), finish/fail transaction | PackageSubmission | response, config ts-mode | slot `DwDv6Cp1E9f` (error), GCDataStorage ts | 600 (ts/drift), SERVER_ERROR |
| GCWifiInfoOperation `htjng8p7bDwx` | Wi-Fi info (event-driven, NOT in DAG) | — (notification) | `ios_wifi_info` | Wi-Fi dict | — |
| GCCancelGeoLocationRequestOperation `J3WL4Hw0q` | cancel in-flight transaction (separate path) | — | — | cancel | — |

---

## 8. Pipeline I/O graph

```mermaid
graph TD
  subgraph inputs[Host inputs → GCVarsPool]
    IN["slot2 license · 7 userId · 8 phone · 9 reason · 0 customFields · 25 session · 47 reasonCode"]
  end
  L["License gD1sFC81<br/>reads s2 → writes s3 GCLicense"]
  C["Configuration VRshNmeAM<br/>→ s4 GCConfiguration (399 ios_*)"]
  COL["Collectors: Location·MoreInfo·ExtraInfo·DNS·DNSVal·CellIP·EthIP·SNTP·NetService·RunningProc·RASP(RE/Dbg/JB/DevSig)·Net602"]
  DS[("GCDataStorage<br/>collected blobs")]
  PS["PackageSubmission dcEs18oyiwkR<br/>buildSubmitPacket → GCPackageDataService"]
  PR["GCGeoPacketProcessor<br/>postPacketV2(JSON)/V1(XML)"]
  CS["GCCloudService → GCHttpTask<br/>headers: Content-Type json/xml, Bearer jwt?, hmac&h=, pinned license-CA"]
  EN[(GeoComply engine<br/>URL from license/config)]
  RESP["response {enc_res,enc_iv}<br/>AES-decrypt (per-req key) → d2J0tCqYIRLR"]
  GR["GeoLocationRequest k7f45eX2D9Y<br/>validate ts/drift (600) / SERVER_ERROR"]
  CB["didGeolocationAvailable: / Failed:"]
  IN --> L --> C --> COL --> DS --> PS --> PR --> CS --> EN
  EN --> RESP --> PS
  PS --> GR --> CB
  PR -. 1400 invalid URL .-> CB
  RESP -. 603 decrypt / 77 flow .-> CB
```

---

## 9. Confidence / open items
* DAG edges, op ordering, vars-pool slot→getter map, submit header/URL/error logic, response & validate
  error codes: **[S]** (decompiled). Cloud posts `t7b7pM43bKx`/`uUSdVh_Rx9g` and `postPacketV1/V2`
  cross-checked against GUI pseudocode.
* `GCGeoPacketBuilder gG5t7Q3sy` (0x5fffcc, ~72k instrs) is **disasm-only** — full Hex-Rays crashes IDA;
  individual XML tag spellings beyond the sampled set are not exhaustively listed. The field *catalog*
  is complete from the `GCPackageDataService` model (§3.1).
* Per-op `reads`/`writes` of individual `GCDataStorage` keys and the dcEs18oyiwkR fill-selector names
  (pool-encrypted, not in the captured pool) are **[S-partial]**.
* AES key derivation / RSA / `ios_protection_key` wrapping → `re/geo/protocol.md`; RASP op internals →
  `re/geo/detections.md`.

