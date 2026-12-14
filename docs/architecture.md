# GeoComplySDK — architecture and public API

Target: `samples/geo/GeoComplySDK_deflat` (iOS arm64 dylib, iXGuard, CFF removed by mvgdeob).
Confidence marks: **[S]** static/decompiled, **[E]** emulated, **[G]** guess/name-inferred.
Tools and raw data: `re/geo/arch_tools/` (see §12). Proposed IDB names: `re/geo/architecture_apply.py`.

## 0. TL;DR

* **SDK version 2.17.0** [S] (string in the facade; build stamp `2026-06-24T07:11:30` in `NtyYRxFdBQQ7`).
* The public surface is tiny: `GeoComplyClient` (+ `GCCustomFields`, `GCReasonCode*`, `GCError`, `GCMyIpError`,
  a handful of `NSSecureCoding` models). `GeoComplyClient` forwards everything to `currentSDK` = **`gwDMgNszWQfE`
  (GCClientProxy)**, which fans out to **`i5TgNxcJ1c6w` = `GeoComplyClientInternal`**, `GCMyIPService`,
  `GCNearbyBeaconScanner` and `GCLatencyBasedDetector`.
* A geolocation is an **`NSOperation` DAG** built by **`gA9A9p7ojY` (GCOperationManager)**: license → configuration →
  ~15 parallel collection/RASP operations → `GCPackageSubmissionOperation` (build XML/JSON packet, encrypt, POST to
  engine) → `GCGeoLocationRequestOperation` (validate response) → client callbacks.
* A second, independent pipeline — **RiskSentry** — bootstraps from `https://cdn.risksentry.prod.geocomply.com/bootstrap/v1`,
  fetches an (encrypted) operator config, schedules ~30 protobuf "feature" collectors, keeps a data pool and submits
  full/delta snapshots as RSA/AES-encrypted JSON with a JWT.
* **Original class names recovered for 52 renamed classes and 228 renamed selectors** [S] from `__PRETTY_FUNCTION__`
  strings (`-[GCLocationManager startUpdating]` …) that every log call passes; xrefs pin each string to the renamed IMP.
* **iXGuard string-pool encryption was broken** [E]: 5 decryptor routines (RC4-like and 32-bit-key XOR variants) with
  18 778 call sites decrypt **676 pools / 102 KB**; emulating each pool once yields **6 587 identifiers** (the
  obfuscated and clear selector names passed to `sel_registerName`). This makes every `objc_msgSend` in the
  decompiler readable (`arch_tools/pool_strings.json`, `dec_pools.py`). The strings inventory (`geo_strings.json`)
  reported "none-found" — these pools are not covered there.
* 399 `ios_*` remote configuration keys (§9); plaintext endpoints are only the RiskSentry bootstrap CDN, the
  `logger.geocomply.net` log collector and probe hosts — the geolocation **engine URL comes from the license/config** (§10).

## 1. Method

1. `ipsw macho info -o -V` → full ObjC metadata (610 classes, 258 protocols, 2 categories) → `objc.json`
   (`arch_tools/parse_objc.py`).
2. 397 `__PRETTY_FUNCTION__` strings (`-[GCOrig sel]`, `…_block_invoke`) → headless `idaq` `xrefs_to` → the referencing
   function is `-[renamed renamedSel]` → class map (votes are unanimous, 0 conflicts) + selector map + 84 named blocks
   (`match_pretty.py`, `build_maps.py`).
3. Decryption of iXGuard string pools by unicorn emulation of the decryptor with constant args recovered from each call
   site (`dec_sites.py`, `dec_pools.py`) [E]; xrefs to every decrypted string give "selectors sent" per method.
4. Per-class profile = ivars + props + decoded methods + strings/cfstrings + selectors sent + class refs
   (`profile.py`, `summarize.py`) and targeted decompilation with a post-processor that substitutes decrypted selector
   strings and known names and strips the lazy-decrypt guards (`clean_dec.py`).

## 2. Inventory

| group | classes | note |
|---|---:|---|
| Google protobuf runtime `GPB*` | 112 (+2 renamed `GPBRootObject` subclasses) | |
| RiskSentry protobuf messages `RiskSentryInnerRequest_*` / `RiskSentryInnerResponse` | 43 | wire format of RiskSentry |
| clear SDK classes (`GeoComplyClient`, `GC*`) | 19 | public API + `NSSecureCoding` models + crash monitor |
| renamed (iXGuard) | 436 | **52** original names [S], **45** tier A (class name literally in a string), **142** tier B, **74** tier C, 121 unclassified |

Base classes: `ZCbDh04_7e` (empty `NSObject` subclass, root of ~150 SDK classes — "GCBaseObject" [G]),
`dUmBzyZk_` = **GCSDKOperation** [S] (`NSOperation`, ivars `varsPool`, `timeRecorder`, `logDelegate`, `isStarted`),
`FXH2dGvpA` = async `NSOperation` base for RiskSentry/collector operations [S], `xDPNjKyiinc` = base logger.

Clear protocols: `GeoComplyClientProtocol`, `GeoComplyMyIpServiceProtocol`, `GeoComplyBeaconScannerProtocol`,
`GCURLSessionManagerDelegate`, `GCNetworkChangeManagerDelegate`. All other 253 protocols are renamed.

The complete per-class table (superclass, ivar and method counts, proposed name, subsystem, tier) is in Appendix A.

## 3. Subsystems

```mermaid
graph LR
  Host[Host app] -->|GeoComplyClient API| Facade["GeoComplyClient → GCClientProxy (gwDMgNszWQfE)"]
  Facade --> Client["GeoComplyClientInternal (i5TgNxcJ1c6w)"]
  Facade --> MyIP["GCMyIPService (t_uZEvS6x)"]
  Facade --> Beacon["GCNearbyBeaconScanner (GrYXg18rTNq)"]
  Facade --> Latency["GCLatencyBasedDetector (mjLgs4juSWO)"]
  Client --> OpMgr["GCOperationManager (gA9A9p7ojY)"]
  Client --> Vars["GCVarsPool (gC9IBVHtXfn1)"]
  Client --> Helper["GeoComplyClientHelper (XZAEh2mdoaa)"]
  Client --> CacheCfg["GCCacheConfigurationManager (fUj3u035HIS)"]
  Client --> RS["GCRiskSentryManager (uj4MXtp7)"]
  Client --> Susp["GCSuspiciousActivityDetector (glYvJjh3)"]
  OpMgr --> Ops["Operations: License / Configuration / CheckingConfiguration / ExtraInfo / Location / MoreInfo / RASP / network ops"]
  Ops --> LocMgr["GCLocationManager (mKT4aqHKmk)"]
  Ops --> Sensors["Motion & env sensors (VTvUzEjy5rps + baro/accel/gyro/mag)"]
  Ops --> NetCol["Network collectors (STUN, SNTP, DNS, ping, traceroute, IPs, Wi-Fi, certs)"]
  Ops --> RASP["RASP: jailbreak / RE / debugger / hooks / dylibs"]
  Ops --> Submit["GCPackageSubmissionOperation (dcEs18oyiwkR)"]
  Submit --> Builder["GCGeoPacketBuilder (gCHo20Xj, XML)"]
  Submit --> Proc["GCGeoPacketProcessor (pcJR1sfDZ) + protector (ZOt01iQCpTT7)"]
  Proc --> Cloud["GCCloudService (x15RL8wm9) → GCHttpTask (YLgAP5nbc) → GCURLSessionManager (q2w2_98bUs2)"]
  Cloud --> Engine[(GeoComply engine<br/>URL from license/config)]
  Ops --> GeoReq["GCGeoLocationRequestOperation (k7f45eX2D9Y)"]
  GeoReq --> Client
  CacheCfg --> Cfg["GCConfiguration (B7ky_3p3) / GCConfigurationParser (iO9k8wIHqKH6) / GCLicense (KI5D1W9b6E)"]
  RS --> RSInit["GCRiskSentryInitializer → BootstrapLicenseManager → CDN loader"]
  RS --> RSCol["DataCollector + CollectionScheduler + ~30 feature builders"]
  RS --> RSPool["GCRiskSentryDataPool (PkOIwo9PJu)"]
  RS --> RSSub["DataSubmitter + SubmissionScheduler"]
  RSInit --> CDN[(cdn.risksentry.prod.geocomply.com)]
  RSSub --> RSSrv[(RiskSentry endpoint from config)]
  Client --> Log["GCLogger (I4S63NhiDbO6) / log uploaders"]
  Log --> Logger[(logger.geocomply.net)]
  Client --> Store["GCDataStorage (iKOrTElh), keychain, iCloud KVS, device UUIDs"]
```

| subsystem | main classes (renamed → name) | role |
|---|---|---|
| Public facade | `GeoComplyClient`, `gwDMgNszWQfE`→GCClientProxy [B] | singleton `+instance`; `currentSDK`; logs `"<api>.start"` marks into `g5dn5Ns0Lw_2` (tracking event store); forwards license to all services |
| Client core | `i5TgNxcJ1c6w`→**GeoComplyClientInternal** [S], `XZAEh2mdoaa`→**GeoComplyClientHelper** [S], `gA9A9p7ojY`→GCOperationManager [A], `gC9IBVHtXfn1`→GCVarsPool [B], `JMvAs2Qejz`→GCErrorFactory, `P5KOCRBEffQH`/`S6fOZFJevEk`/`ZmC4x5Dh` integration suggestions, `glYvJjh3` suspicious activity, `XhQH48Rvn`/`Eag2Pnx4Ax` touch monitor | state machine, operation DAG, callbacks, step-up/auto re-geolocation |
| Operations | `dUmBzyZk_`→**GCSDKOperation** and 20 subclasses (§5) | one transaction = one DAG |
| Location | `mKT4aqHKmk`→**GCLocationManager** [S] (87 ivars, 243 methods), `uD2jXpKoP`→**GCLocationOperation** [S], `q8TY1zcWxQ` warm-up scanner, `B2jEVwv4a`→GCGPSChipWarmer [A], `T6eDTxBCF` location record, `jTDUOxpfNw` best-location selector, `ZiaV6wDVYT` after-geolocation, `OS2eAsHJYG` `CLLocationUpdater` collector, `GCCircleLocationZone`, `GCAppGeolocateInHandler` | CoreLocation, timers (permission/locating/buffer/overall/beacon), safe zones |
| Beacon / BLE | `GrYXg18rTNq`→**GCNearbyBeaconScanner** [S], `eiHS5Hr0EF`→**GCBluetoothManager** [S], `rgWxnwH3L`/`fw5CAcUyHBr` beacon ranging | iBeacon scanning (public beacon API) |
| Sensors | `IqaJg5XI`→**GCBarometerManager**, `eRIZqoj0Siy`→**GCAbsoluteBarometerManager**, `vCUfCcpMw`→**GCAccelerometerManager**, `dI_KrLucl`→**GCGyroscopeManager**, `kSCfOj9ZCOR`→**GCMagnetometerManager** [S]; `VTvUzEjy5rps` aggregator; `sB3zew9id` heading; `ALLGnD4C4` audio session | CoreMotion/CMAltimeter samples for the packet |
| Network infra | `YLgAP5nbc`→**GCHttpTask** [S], `Q3z4YNvwmm`→**GCAuthChallengeDetector** [S], `q2w2_98bUs2` URL session manager, `JR65AVj_`→**GCNetworkStatusMonitor** [S], `o6K9bZgJUcEw`→**GCInternetChecker** [S], `r7SmYtde` network change manager, `P_CBpoR2ZT9` reachability, `xxnwXBk0pa2K` path monitor, `YduilTFT` interfaces, `yxzzhC4_l`→**GCStunManager**, `pA4qZIPiDxW`→**GCSntpManager** [S], `DCy2UlH9spO` STUN client, `OS4q9WhuL`/`ObtFanF4D5` UDP/TCP sockets, `pJY0GXw03e1p` SimplePing | |
| Network collectors | `M04m5HQIr` host-cert, `izk5IkYJMt` traffic-cert, `UH0oeTHQ4II` ping, `ekX234stO` cell IP, `s_TVIdbBji_1` public IP, `pJ06oVQn` Wi-Fi, `xE7wXn5qqxhF` NTP (all tier A from queue names), `eBO_J0bXu0` traceroute, `Gh2q1aKzyzD` WebSocket metrics | event-driven: listen to `gc_ios_collect_data_for_events_notification` |
| Geo packet | `gCHo20Xj` packet builder (XML), `MvGq98WUPp9` package data service, `pcJR1sfDZ`→**GCGeoPacketProcessor** [S], `FjKfX7rqK` processor factory, `QVECqYKbzkmJ` protected packet, `ZOt01iQCpTT7` protector, `xQhEJpmr91` response model, `EtdxmnMaB` flow error | build → protect → post V1/V2 → decrypt `enc_res`/`enc_iv` |
| Cloud API | `x15RL8wm9` GCCloudService (+`ui0RYQMhl`), `glrfdjyp` request, `U0lPCp20EYoc` response, `VKF6CKAK` GCCloudSyncLoader [A] | engine, boundary, app-attest calls |
| Config / license | `fUj3u035HIS`→**GCCacheConfigurationManager**, `SrPyuZT4hvF`→**GCConfigurationReader** [S], `B7ky_3p3` GCConfiguration (389 ivars), `iO9k8wIHqKH6` config XML parser, `KI5D1W9b6E` GCLicense, `ojZkZmEQfTqC` license parser, `SSmZBUgAq` adaptive config levels | |
| RiskSentry | `uj4MXtp7`→**GCRiskSentryManager**, `hZtzxbQSoV_`→**Initializer**, `uM3nPxPyW`→**BootstrapLicenseManager**, `t5aw4oOV5Cb`→**BootstrapLicenseCDNLoader**, `jFD0wOu9t`→**ConfigManager**, `YPrZy1qOriTX`→**ConfigNetworkLoader**, `IVNPUYQ4PF0`→**DataCollector**, `ADO3g5SOdJ`→**DataCollectionScheduler**, `PkOIwo9PJu`→**DataPool**, `JhMLSTzfB`→**DataSubmissionScheduler**, `qhXuw2ND3y6`→**DataSubmitter**, `yV4HX86vI4`→**DataConfigParser**, `vk5VVZSTT`→**GCRiskSentryLogger** [S]; models `nxiDKPNV` GCRiskSentryConfig, `oiuKfdKqCJa` DataTypeConfig, `trcmiIPazSw` GCBootstrapLicense (tier A, description strings); ~30 feature builders (§6) | |
| Latency / MyIP | `mjLgs4juSWO`→**GCLatencyBasedDetector**, `WbJlP_oLGXn1`→**GCLatencyCollector**, `t_uZEvS6x`→**GCMyIPService** [S], `JZJ6YYnaZxzC` latency file storage | optional products sharing the license |
| App Attest | `eVDwI2MpU` manager, `T6Np2LzJqU` `DCAppAttestService` wrapper, `ZPaO9SIn`/`OWweL14DNh` challenge/verification requesters, `JdfEzTqeI` storage + clear `GCAppAttest*Info` models | `ios_app_attest_*` |
| Boundary | `rKMMZ4ZKw` GCBoundaryService, `sTCcoJzOcsm` WKT parser, `fTpnN9_z434q`/`jeS5jQQl`/`ISMo6YD0yh` file cache, `Id4_yqpGS` meta | geofence polygons (`ios_215_boundary_*`) |
| RASP / device signals | `QrOrh7Npq`→**GCReverseEngineeringDetectionOperation**, `SQX9IBYpya`→**GCDebuggerDetectionOperation**, `pb5wRpZn`→**GCDeviceSignalsOperation**, `rKHkPtxz7KAF`→**GCMoreInfoOperation** [S], `YrXfKdXj5Tss` GCJailbreakDetectionOperation [A], `k5gV41tvv2D` jailbreak checks (hex-encoded paths), `vQyUo02gSQ4` runtime hook checks, `ql49JSh_0F1` dylib checks, `Zm2veqHH2F9` code injection manager, `KJ4HERlo` Secure Enclave probe, `gtrLuv4udr` sysctl, `dINl766Xj` window/screen-capture | |
| Logging | `I4S63NhiDbO6`→**GCLogger**, `wyixaADk`→**GCTimeRecorder** [S], `xDPNjKyiinc` base logger, `ETzi9oDfHrtu`/`gYBwyzb7`/`jZxcC1OzOo4f` uploaders, `wlSpofp7Kq0`/`Ss8qO_tT5`/`nMS6I9dn` file writers, `k7YQwy6oP` delegate forwarder (`updateLog:`) | |
| Storage / identity | `iKOrTElh` GCDataStorage (91 ivars, 460 methods, user defaults), `cfvYAoDjqs` device UUID manager, `pq9aGJi2ARPd` keychain ids, `yqjLdTRfbn` iCloud-KVS ids, `G9ShDfkMg` GCKeychain [A], `nu5lPvPr` service locator | |

## 4. Public API

`GeoComplyClient : NSObject <GeoComplyClientProtocol, GeoComplyMyIpServiceProtocol, GeoComplyBeaconScannerProtocol>`
(ivars `_currentSDK`, `_integrationSuggestionBlock`, `_activityHandler`) [S]:

* class: `+instance`, `+handleLaunchOptions:`, `+touchesBegan:withEvent:onView:` (feeds the touch-pattern detector).
* identity/context: `userId`, `geolocationReason`, `userPhoneNumber`, `customFields` (`GCCustomFields`, NSString/NSNumber
  only), `setReasonCode:`/`reasonCode` (`GCReasonCode`, 54 named codes), `setUserSessionID:`, `currentUserSessionID`,
  `invalidateUserSession`, `currentRequestUUID`, `version`.
* license: `setLicense:error:`.
* geolocation: `requestGeolocation:`, `requestGeolocation:timeout:`, `startUpdating:`, `stopUpdating`, `isUpdating`,
  `isGeolocationInProgress`, `cancelCurrentGeolocationReason:details:completion:`.
* time: `getTimeDrift:`, `getCurrentNetworkTime:` (SNTP-based).
* misc: `handleMemoryWarning`, `handleIntegrationSuggestionWithHandler:`, `onTrackActivityWithHandler:`, `invalidUserInput:`.
* MyIP: `startMyIpServiceWithSuccess:failure:`, `stopMyIpService`, `isMyIpServiceRunning`, `ackMyIpSuccess`.
* Beacons: `startBeaconUpdatingWithDelegate:`, `stopBeaconUpdating`, `isBeaconUpdating`.

Delegate callbacks (selectors recovered from decrypted pools; `GCClientDelegate` itself is not in the protocol list) [S]:
`didGeolocationAvailable:` (sent by `-[GeoComplyClientHelper IeuJoh4g]`), `didGeolocationFailed:`
(`-notifyDidGeolocationFailedDelegateWithGCError:`, `-handleMemoryWarning`), `didStopUpdating:`, `didLocationServiceDisabled`,
`didTurnOffBluetooth:`, `updateLog:` (`k7YQwy6oP`). Beacon delegate: `didFindBeacons:`, `didNotFindBeacon`,
`didStartBeaconUpdating`, `didStopBeaconUpdatingWithError:`.

Errors: domain `com.geocomply.iosclient`, `GCError` (`gcCode`, `gcDescription`, `gcRetry`), `GCMyIpError`
(`GCMyIpErrorDomain`); messages come from `JMvAs2Qejz` (52 class factories, e.g. "A geolocation request is already in
progress.", "App enters background", "Can't calculate time drift …").

## 5. Client lifecycle

### 5.1 Init and license
* `+[GeoComplyClient instance]` → `currentSDK = +[gwDMgNszWQfE instance]` which calls
  `+[GeoComplyClientInternal yM8vBr8Fs7ra]` and keeps `client` (= `GeoComplyClientInternal` singleton,
  `+instance`→`+AACYB0uTkm`) [S].
* `+[GeoComplyClientInternal instance]` builds the operation manager (`-[gA9A9p7ojY initWithProtector:builder:]` =
  `Up_Z046Lafra`: queues "OperationManagerOperationQueue" / "OperationManagerCallbackQueue", QoS 25, packet protector +
  packet builder) and calls `+AACYB0uTkm`; the designated init `-[GeoComplyClientInternal mITYJ3z48IL]` (3 args) stores
  the operation manager, creates two `NSOperationQueue`s, `GeoComplyClientHelper`, `GCVarsPool`
  (`+[gC9IBVHtXfn1 dvaejXeNAmO8]`), `GCTimeRecorder`, `GCLogger`, `GCCustomFields`, the integration-suggestion service
  and `GCCacheConfigurationManager` [S].
  App-state observers: `applicationDidEnterBackground` (`fFeaVFBcw3`, starts a background task when config allows),
  `applicationWillResignActive`, `applicationDidBecomeActive`, `applicationWillEnterForeground`.
* `setLicense:error:` [S]: must be a non-blank `NSString`; if different from `varsPool[2]` and
  `canSetLicense:` (`HVX9xQ_X`: not updating and operation manager idle) → `varsPool[2]=license`, `varsPool[5]=varsPool[4]=nil`,
  adaptive-config reset, then **async** `handleLicenseDataForRiskSentry:` (block `sub_40302C`) →
  `-[GCRiskSentryManager restartWithOperatorLicenseData:completion:]`. The proxy also pushes the license to
  `GCNearbyBeaconScanner`, `GCLatencyBasedDetector` and `GCMyIPService` (`setYYffTBBE:` = `setLicense:`).

### 5.2 Geolocation request
`requestGeolocation:timeout:` → error if a request is already in progress (`B6RCwegQ`) else
`executeRequestGeolocation:timeout:` (`voOb1AnBUJT`) [S]:
1. `@synchronized`: `pendingRequestCount` (`iN1wlR70`) ≥ 1 → integration suggestion "Your app requests geolocation
   multiple times simultaneously…" + error; else increment.
2. Run integration-suggestion checks (`QyKBSfRf`), refuse if `isUpdating`, log "Start requesting a geolocation...".
3. `JfbN6BqI116`: snapshot transaction context into the vars pool — `7`=userId, `9`=geolocationReason, `8`=phone,
   `0`=customFields, `47`=reasonCode, `25`=session id; reset counters.
4. `startGeolocationTransaction:YES` (`C2xUeEhRuuA`): if the cached configuration is missing/expired create a
   `GCCheckingConfigurationOperation`, then `-[GCOperationManager enqueueGeolocationOperations…]` (`K14Wh5e_uG`);
   without a fresh check the cached config is applied (`zVqOMlvY76`) and `qPGFK4s3` is used.

### 5.3 Operation DAG (`-[gA9A9p7ojY gvO7LpSd]`, [S])

```mermaid
graph TD
  L["GCLicenseOperation (gD1sFC81)<br/>optional, from g0M1TmfqZ"] --> C
  L --> NS
  CC["GCCheckingConfigurationOperation (ozuTQaQBE)<br/>optional"]
  C["GCConfigurationOperation (VRshNmeAM)<br/>prio high"] --> X["GCExtraInfoOperation (KH__vwwiWFwf)"]
  X --> LO["GCLocationOperation (uD2jXpKoP)<br/>→ GCLocationManager"]
  C --> MI["GCMoreInfoOperation"]
  C --> JB["GCJailbreakDetectionOperation (YrXfKdXj5Tss)"]
  C --> DI["GCDnsInfoOperation (mHCUxqUqxj)"]
  C --> DV["GCDNSValidationOperation (Zpqmd1MpX)"]
  C --> CI["GCCellularIPOperation (WEqPWMfCR)"]
  C --> EI["GCEthernetIpOperation (qYi_9mnI)"]
  C --> SN["GCSntpOperation (XqI5ftSI)"]
  C --> RE["GCReverseEngineeringDetectionOperation"]
  C --> DB["GCDebuggerDetectionOperation"]
  C --> DS["GCDeviceSignalsOperation"]
  NS["GCNetworkServiceOperation (j0qVaOvlhmIN)"]
  RP["GCRunningProcessOperation (ACfuKbHqkksK)"]
  N6["GCNetwork602ErrorOperation"] --> LS["GCLogSubmissionOperation (j4X28NK3lm6m)"]
  LO & MI & JB & DI & DV & CI & EI & SN & RE & DB & DS & NS & RP & N6 --> PS["GCPackageSubmissionOperation (dcEs18oyiwkR)"]
  PS --> GR["GCGeoLocationRequestOperation (k7f45eX2D9Y)"]
```

Every operation is `initWithVarsPool:` (`obtbP6ZFDR6`) with `delegate` = GeoComplyClientInternal and `logDelegate`
(`setX5TK4xnCU:`) = client; `GCLocationOperation` additionally gets the network-service delegate. Cancel
(`QXUyuAQP283`) completes running `GCLocationOperation`/`GCNetworkServiceOperation` and `cancelAllOperations`.

### 5.4 Packet build / protect / send / response [S]
* `-[GCPackageSubmissionOperation start]` waits for sensors (`EqpsczkVDHSH`), handles expiry (`ios_max_time_from_geolocation_start_to_end`)
  then `buildSubmitPacket` (`vk5yTy66q9`: session id, hash value, inconsistent-solution check via `kdimYiB6`,
  `GCGeoPacketBuilder` XML) → `postGeoPacket` (`mNYSYDLds`).
* `postGeoPacket` → `-[FjKfX7rqK Xiq6lF3E]` builds a `GCGeoPacketProcessor` (retransmissions = config value, default 3)
  → `R2ZrbcYUkD` picks **`postPacketV2:` (JSON, `Content-Type: application/json`) or `postPacketV1:` (XML,
  `application/xml`)** based on the configuration flow (`ios_support_config_flow_v2`).
* Both go through `GCCloudService` (`t7b7pM43bKx` / `uUSdVh_Rx9g`): headers `Content-Length`, `Accept`, optional
  `Authorization: Bearer <jwt>` (`ios_217_support_jwt_auth_enable`), `X-Trace-Req-ID`/`X-Trace-Req-ID2`, URL built from
  config (`'?%@encrypted=1&plain=0&detectip=%@'`, `&h=%@` hmac when `ios_enable_hmac`); error "Invalid engine URL" (1400).
  Transport = `GCHttpTask` with server-trust evaluation against license CA (`shouldTrustProtectionSpace:`,
  `ios_enable_http_ca_integrity`) and `URLSession:task:didFinishCollectingMetrics:` metrics.
* Response: JSON `{enc_res, enc_iv}` decrypted with the per-request AES key (`tryToParseToDictFromData:aesKeyData:packageDataService:`);
  failure paths: "Cannot decrypt to Json", "res/iv is nil", "Decrypting Response Failed", empty response → error 603.
  Fallback/retry: `fallBackToFlow1WithUnprotected_packet:currentFlow:cloudResponse:`,
  `retryPostGeoPacketWithFallBackInfo:cloudResponse:`, `retryPostingPackageWithCloudResponse:`
  (`ios_retransmission_*`).
* `GCGeoLocationRequestOperation start` → validates the engine response timestamp/drift (`KiFCHyv00RK`, error 600
  "Geolocation Service response received. Details: ts= %@") → delegate `geoLocationRequestOperationDidFinishWithResponse:`
  (`Q1BVh4u1U`) or `…DidFailWithError:shouldWaitFinishAllOperation:subCategory:serverError:`.
* Client success path: step-up handling (`suppressAndScheduleStepUpFollowUpForResponse:`, `ios_217_step_up_*`),
  `scheduleTimerForRegeolocateIn:` when updating, transaction counter, heading restart, then
  `GeoComplyClientHelper` dispatches `didGeolocationAvailable:` to the host delegate.

```mermaid
sequenceDiagram
  participant App as Host app
  participant GC as GeoComplyClient / GCClientProxy
  participant CI as GeoComplyClientInternal
  participant OM as GCOperationManager
  participant Ops as License/Config/Collect ops
  participant LM as GCLocationManager
  participant PS as GCPackageSubmissionOperation
  participant PP as GCGeoPacketProcessor
  participant CS as GCCloudService/GCHttpTask
  participant EN as Engine
  participant RS as GCRiskSentryManager
  App->>GC: setLicense:error:
  GC->>CI: setLicense:error: (varsPool[2])
  CI-->>RS: async handleLicenseDataForRiskSentry → restartWithOperatorLicenseData
  App->>GC: requestGeolocation:timeout:
  GC->>CI: executeRequestGeolocation:timeout:
  CI->>CI: snapshot userId/reason/phone/customFields/reasonCode → varsPool
  CI->>OM: enqueue DAG (license?, checking-config?, config, ...)
  OM->>Ops: GCLicenseOperation → licenseOperationDidFinishWithResult:
  OM->>Ops: GCConfigurationOperation → configuration (ios_* keys)
  Ops->>LM: GCLocationOperation start → startUpdating (CoreLocation, Wi-Fi, beacons)
  Ops-->>PS: dependencies done (RASP, DNS, IPs, SNTP, device signals ...)
  PS->>PS: buildSubmitPacket (XML builder, hash, session)
  PS->>PP: postGeoPacket → postPacketV1/V2
  PP->>CS: POST (XML | JSON, AES-protected, Bearer/hmac)
  CS->>EN: HTTPS (pinned CA)
  EN-->>CS: {enc_res, enc_iv}
  CS-->>PP: GCCloudResponse
  PP-->>PS: didProcessPacketSuccessfullyWithPackageResponse: / failed / retry
  PS-->>CI: packageSubmissionOperationDidFinishWithResult:recordedLocations:
  OM->>Ops: GCGeoLocationRequestOperation start
  Ops-->>CI: geoLocationRequestOperationDidFinishWithResponse:
  CI-->>App: didGeolocationAvailable: (via GeoComplyClientHelper)
  CI-->>App: didGeolocationFailed: (error path)
```

### 5.5 Continuous mode, cancel, background
`startUpdating:` → `internalStartUpdating:` (same transaction path, `isUpdating`), next interval from
`-[GeoComplyClientHelper calculateNextLocationRequestInterval:varsPool:logger:completion:]` (geolocate-in from the
engine, `ios_predict_regeolocation_via_geolocate_in`) and `scheduleTimerForRegeolocateIn:`/`timerExpired`.
`stopUpdating` → `internalStopUpdating:` → `didStopUpdating:`. Entering background while updating fails the request
("App enters background", unless `ios_enable_background_running`). `cancelCurrentGeolocationReason:` →
`internalCancelCurrentGeolocationReason:details:completion:` + `GCCancelGeoLocationRequestOperation` (`J3WL4Hw0q`).
Suspicious-activity re-geolocation: `suspiciousActivityDetectorRequestsGeolocation:forActivityType:` /
`attemptSDKAutoTriggerGeolocationForSuspiciousActivity:` (RDP touch pattern or RiskSentry verdict; `ios_216_suspicious_activity*`).

## 6. RiskSentry pipeline [S]

```mermaid
sequenceDiagram
  participant CI as GeoComplyClientInternal
  participant M as GCRiskSentryManager
  participant I as GCRiskSentryInitializer
  participant B as GCBootstrapLicenseManager/CDNLoader
  participant CM as GCRiskSentryConfigManager/NetworkLoader
  participant DC as DataCollector + CollectionScheduler
  participant P as GCRiskSentryDataPool
  participant SS as SubmissionScheduler
  participant SU as GCRiskSentryDataSubmitter
  CI->>M: restartWithOperatorLicenseData:completion:
  M->>I: initializeViaInitializer → initializeWithCompletion:
  I->>B: initializeWithCompletion: / fetchAndDecryptLicenseWithCompletion:
  B->>B: loadLicenseWithRetry (cdn.risksentry.prod.geocomply.com/bootstrap/v1), persistent cache + expiry
  I->>CM: getCommonConfig… / getOperatorConfigWithBootstrapLicense:licenseData:
  CM->>CM: encryptOperatorConfigRequest (RSA public key from bootstrap) → loadConfigWithURL:requestBody:jwtToken:
  CM-->>I: decryptConfigFromJSON:aesKey: → GCRiskSentryConfig
  M->>DC: startScheduledCollectionWithConfig: (Always / Interval(n s) / Static per data type)
  DC->>P: storeFeatures:forDataType:withConfig:
  M->>SS: startWithConfig: (first submission timer, interval timers)
  SS->>M: schedulerDidTriggerSnapshotSubmission / SubmissionInterval
  M->>P: generateFullPayload / generateDeltaPayloadWithConfigs:
  M->>SU: submitData:url:publicKeyPEM:jwtToken:timeout:retries: (protobuf → AES + RSA-wrapped key)
  SU-->>M: handleSubmissionResponse:httpStatusCode:error:isSnapshot: (retries, JWT expiry, suspicious verdict)
```

Bootstrap license fields (`<GCBootstrapLicense: …>`): `risksentry-config-url`, `risksentry-log-url`,
`risksentry-config-timeout-s`, `risksentry-config-retries`, `public-key`, `root-certs`, `service-dke-version`,
`jwt-expiry-timestamp`. Headers seen: `X-Operator-Akey`, `X-Env-Id`, `X-Timestamp`, `x-client-request-id`,
`Authorization: Bearer`. Feature builders (protocol `jRcYg71MlwJJ`, each fills one `RiskSentryInnerRequest_*`
message): sdk/app/device/os/encryption info, device UUIDs, learned words, VPN, routes, Wi-Fi/connected Wi-Fi,
location, touch interaction, file system, device connection type, NTP, HTTP metrics, link quality, latency/STUN,
socket metrics (WebSocket RTT), public IPs, cell IPs, DNS, traceroute, ping, proxy — see Appendix A (`GCRS*`).

## 7. Class diagram (main classes)

```mermaid
classDiagram
  class GeoComplyClient {
    +instance()
    +setLicense(license, error) bool
    +requestGeolocation(error, timeout) bool
    +startUpdating(error) bool
    -GCClientProxy currentSDK
  }
  class GCClientProxy["GCClientProxy (gwDMgNszWQfE)"] {
    GeoComplyClientInternal client
    GCMyIPService myIp
    GCNearbyBeaconScanner beacon
    GCLatencyBasedDetector latency
  }
  class GeoComplyClientInternal["GeoComplyClientInternal (i5TgNxcJ1c6w)"] {
    GCVarsPool varsPool
    GCOperationManager operationManager
    GeoComplyClientHelper clientHelper
    GCLogger logger
    GCTimeRecorder timeRecorder
    GCCacheConfigurationManager cacheConfigurationManager
    executeRequestGeolocation(error, timeout)
    geoLocationRequestOperationDidFinishWithResponse(response)
    packageSubmissionOperationDidFinishWithResult(result, locations)
  }
  class GCOperationManager["GCOperationManager (gA9A9p7ojY)"] {
    NSOperationQueue operationQueue
    NSOperationQueue callbackQueue
    enqueueGeolocationOperations(varsPool, checkingOp, delegate)
  }
  class GCSDKOperation["GCSDKOperation (dUmBzyZk_)"] {
    GCVarsPool varsPool
    GCTimeRecorder timeRecorder
    id logDelegate
    completeOperation()
  }
  class GCLocationOperation["GCLocationOperation (uD2jXpKoP)"]
  class GCLocationManager["GCLocationManager (mKT4aqHKmk)"] {
    CLLocationManager locationManager
    startUpdating()
    shouldUpdateBestLocation(location)
  }
  class GCPackageSubmissionOperation["GCPackageSubmissionOperation (dcEs18oyiwkR)"] {
    buildSubmitPacket()
    postGeoPacket()
  }
  class GCGeoPacketProcessor["GCGeoPacketProcessor (pcJR1sfDZ)"] {
    postPacketV1(packet, dataService, retries, varsPool)
    postPacketV2(packet, dataService, retries, varsPool)
    tryToParseToDictFromData(data, aesKey, dataService)
  }
  class GCCloudService["GCCloudService (x15RL8wm9)"]
  class GCHttpTask["GCHttpTask (YLgAP5nbc)"]
  class GCGeoLocationRequestOperation["GCGeoLocationRequestOperation (k7f45eX2D9Y)"]
  class GCVarsPool["GCVarsPool (gC9IBVHtXfn1)"] {
    objectForVar(int key)
    GCConfiguration configuration
  }
  class GCConfiguration["GCConfiguration (B7ky_3p3)"]
  class GCRiskSentryManager["GCRiskSentryManager (uj4MXtp7)"]
  GeoComplyClient --> GCClientProxy
  GCClientProxy --> GeoComplyClientInternal
  GeoComplyClientInternal --> GCOperationManager
  GeoComplyClientInternal --> GCVarsPool
  GeoComplyClientInternal --> GCRiskSentryManager
  GCVarsPool --> GCConfiguration
  GCOperationManager --> GCSDKOperation
  GCSDKOperation <|-- GCLocationOperation
  GCSDKOperation <|-- GCPackageSubmissionOperation
  GCSDKOperation <|-- GCGeoLocationRequestOperation
  GCLocationOperation --> GCLocationManager
  GCPackageSubmissionOperation --> GCGeoPacketProcessor
  GCGeoPacketProcessor --> GCCloudService
  GCCloudService --> GCHttpTask
```

Tier-B selector names used above and in the apply script (from call-site semantics, §5): `dziqDq2Z`=sharedInstance,
`obtbP6ZFDR6`=initWithVarsPool:, `ypGW5aZg`=log:level:line:function: (args msg, level, line, `__PRETTY_FUNCTION__`),
`EZC9qhz7S5`=logMessage:level:line:function: (log delegate protocol `oSRA04rnMO`), `setX5TK4xnCU:`=setLogDelegate:,
`TTRQEeTG`=configuration, `aEwd8kb9`=objectForVar:, `yvGl9SONUaz`=varsPool, `Py1Qm847FN`=operationManager,
`ix0GIxEmKeu`=logger, `f0IKZ1qUtU`=timeRecorder, `Ps5DSRZIesyU`=isIdle, `iN1wlR70`=pendingRequestCount.
Note: iXGuard strips the colons from renamed selectors (`EZC9qhz7S5` is called with 4 arguments).

## 8. Renamed-class mapping highlights

From `__PRETTY_FUNCTION__` (unanimous xrefs, [S]) — 52 classes:
`i5TgNxcJ1c6w` GeoComplyClientInternal · `XZAEh2mdoaa` GeoComplyClientHelper · `mKT4aqHKmk` GCLocationManager ·
`uD2jXpKoP` GCLocationOperation · `k7f45eX2D9Y` GCGeoLocationRequestOperation · `dcEs18oyiwkR` GCPackageSubmissionOperation ·
`pcJR1sfDZ` GCGeoPacketProcessor · `VRshNmeAM` GCConfigurationOperation · `ozuTQaQBE` GCCheckingConfigurationOperation ·
`gD1sFC81` GCLicenseOperation · `KH__vwwiWFwf` GCExtraInfoOperation · `rKHkPtxz7KAF` GCMoreInfoOperation ·
`pb5wRpZn` GCDeviceSignalsOperation · `SQX9IBYpya` GCDebuggerDetectionOperation · `QrOrh7Npq` GCReverseEngineeringDetectionOperation ·
`dmiDnjiR` GCNetwork602ErrorOperation · `htjng8p7bDwx` GCWifiInfoOperation · `g0b2dexnIg` GCRSWifiInfoOperation ·
`dUmBzyZk_` GCSDKOperation · `YLgAP5nbc` GCHttpTask · `Q3z4YNvwmm` GCAuthChallengeDetector · `o6K9bZgJUcEw` GCInternetChecker ·
`JR65AVj_` GCNetworkStatusMonitor · `yxzzhC4_l` GCStunManager · `pA4qZIPiDxW` GCSntpManager · `t_uZEvS6x` GCMyIPService ·
`GrYXg18rTNq` GCNearbyBeaconScanner · `eiHS5Hr0EF` GCBluetoothManager · `mjLgs4juSWO` GCLatencyBasedDetector ·
`WbJlP_oLGXn1` GCLatencyCollector · `IqaJg5XI` GCBarometerManager · `eRIZqoj0Siy` GCAbsoluteBarometerManager ·
`vCUfCcpMw` GCAccelerometerManager · `dI_KrLucl` GCGyroscopeManager · `kSCfOj9ZCOR` GCMagnetometerManager ·
`fUj3u035HIS` GCCacheConfigurationManager · `SrPyuZT4hvF` GCConfigurationReader · `I4S63NhiDbO6` GCLogger ·
`wyixaADk` GCTimeRecorder · `uj4MXtp7` GCRiskSentryManager · `hZtzxbQSoV_` GCRiskSentryInitializer ·
`uM3nPxPyW` GCBootstrapLicenseManager · `t5aw4oOV5Cb` GCBootstrapLicenseCDNLoader · `jFD0wOu9t` GCRiskSentryConfigManager ·
`YPrZy1qOriTX` GCRiskSentryConfigNetworkLoader · `IVNPUYQ4PF0` GCRiskSentryDataCollector · `ADO3g5SOdJ` GCRiskSentryDataCollectionScheduler ·
`PkOIwo9PJu` GCRiskSentryDataPool · `JhMLSTzfB` GCRiskSentryDataSubmissionScheduler · `qhXuw2ND3y6` GCRiskSentryDataSubmitter ·
`yV4HX86vI4` GCRiskSentryDataConfigParser · `vk5VVZSTT` GCRiskSentryLogger.

`GCRiskSentryRequestEncryptor` / `GCRiskSentryResponseDecryptor` have no ObjC IMP owning their strings (C helpers
`sub_A3F54`, `sub_1B5A00`, `sub_58D5B0`, `sub_382378`) — likely Swift/C functions [S].

Brief anchors re-identified: `JR65AVj_` (proxySettings, getifaddrs) = GCNetworkStatusMonitor; `gtrLuv4udr`
(all 9 sysctlbyname callers) = sysctl hardware fingerprint; `YduilTFT` (getifaddrs) = interface utils;
`yqjLdTRfbn` (getifaddrs) = iCloud-KVS identifier tracker; `ZX8dhZcUg3` / `OldYiF0d9CxD` / `W5LrgKF0P` / `Kb9t4KNii`
(CFNetworkCopySystemProxySettings) = device-info helper / proxy-check op / RS VPN feature / system proxy settings.

The full selector map (228 [S] + 37 [B]) is in Appendix B; tier A/B/C class names for the remaining 261 classes are in
Appendix A and `arch_tools/class_roles.py` (with the evidence string for each).

## 9. `ios_*` configuration keys (399)

Delivered in the XML configuration response (`conf_resp`, parsed by `iO9k8wIHqKH6` into the 389-ivar `GCConfiguration`;
cached per license with `ios_cached_config_valid_duration`, `ios_enable_config_caching`, adaptive levels
`ios_adaptive_config*`). Meanings are name-inferred [G] unless noted.

| area | keys |
|---|---|
| Location acquisition | `ios_desired_accuracy`, `ios_desired_accuracy_level`, `ios_initial_desired_accuracy`, `ios_rescan_desired_accuracy`, `ios_accuracy_level_desired_after_transaction`, `ios_locating_time_for_desired_accuracy[_ms]`, `ios_location_buffer_duration[_ms]`, `ios_max_time_location_request[_ms]`, `ios_max_location_age`, `ios_maximum_amount_recorded_locations`, `ios_min_determine_in_for_the_best_location`, `ios_logic_for_updating_the_best_location`, `ios_remove_duplicated_location`, `ios_216_filter_invalid_location`, `ios_217_require_valid_location`, `ios_pauses_location_updates_automatically`, `ios_continuously_scanning_location`, `ios_216_location_update_config/_duration_ms/_max_records` (CLLocationUpdater), `ios_possible_max_speed`/`ios_posible_max_speed`, `ios_converting_loc_age_to_acc_*`, `ios_accept_long_age_location`, `ios_accepted_*_for_long_age_location`, `ios_time_for_trigger_logic_accepted_long_age_location`, `ios_enable_last_known_location`, `ios_send_core_location_callbacks`, `ios_enable_sending_location_callback_records`, `ios_enable_sending_location_history`, `ios_required_location_history_count`, `ios_add_location_property_to_location_history_v2`, `ios_collect_location_property_of_location_manager`, `ios_get_cl_info` |
| Permissions / service | `ios_ask_users_turn_on_location_service`, `ios_turn_on_location_service_message`, `ios_disable_asking_location_permission`, `ios_should_request_permanent_permission`, `ios_wait_for_location_permission`, `ios_waiting_time_for_location_permission`, `ios_217_scan_location_if_permission_granted`, `ios_217_ignore_location_service_disabled_callback`, `ios_fail_geolocation_in_background_due_to_whileinuse`, `ios_return_precise_location_off_error`, `ios_216_force_permission_barometer` |
| GPS warm-up | `ios_should_warm_up_gps_chip_before_geolocating`, `ios_should_warm_up_gps_chip_once_app_opens`, `ios_should_use_warm_up_chip_location`, `ios_time_of_warming_up_gps_chip`, `ios_warm_up_gps_chip_desired_accuracy_level`, `ios_warm_up_gps_chip_when_ip_change`, `ios_warmup_gps_duration`, `ios_warmup_gps_index_duration`, `ios_warmup_gps_max_buffer_time`, `ios_warmup_gps_max_geolocate_in`, `ios_warmup_gps_time_before_geolocation`, `ios_enable_collect_log_warm_up_chip` |
| Safe zones / boundary | `ios_circle_safe_zones`, `ios_max_cached_safe_zones`, `ios_accept_age_for_safe_zone`, `ios_accept_location_in_history_for_safe_zone`, `ios_accepted_location_accuracy_for_safe_zone`, `ios_safe_zone_buffer_for_long_age_location`, `ios_safe_zone_versions_to_optimize_scanning_location`, `ios_close_to_inclusion_border_*`, `ios_215_boundary_api_min_time_between_calls`, `ios_215_boundary_data_calculation/url/version` |
| Indoor / beacons / BLE | `ios_enable_indoor_geolocation`, `ios_indoor_beacon_scanning_time`, `ios_indoor_enable_scan_location_data`, `ios_indoor_max_beacon_scanning_interval`, `ios_indoor_return_successful_response`, `ios_indoor_submit_with_no_data`, `ios_beacon_scanning_interval_ms/_time_ms/_uuids`, `ios_ibeacon_uuid_list`, `ios_beacons_accepted_age`, `ios_beacons_max_cached_number`, `ios_beacons_record_event`, `ios_beacons_should_scan_continuously_v2`, `ios_longest_time_for_getting_bluetooth_status` |
| Sensors | `ios_collect_{accelerometer,gyroscope,magnetometer,barometer}_data`, `ios_*_maximum_record`, `ios_*_update_frequency`, `ios_*_data_threshold`, `ios_barometer_data_{altitude,pressure}_threshold`, `ios_collect_barometer_duration`, `ios_216_collect_{barometer,absolute_altitude}_for_occasions`, `ios_216_absolute_altitude_maximum_record`, `ios_216_should_write_barometer_in_xml`, `ios_heading_filter/_max_record/_scanning_time`, `ios_216_collect_heading_via_event`, `ios_collect_device_orientation`, `ios_audio_detection` |
| Data-collection triggers | `ios_collect_data_for_{after_tnx,app_state_change,enter_bg,enter_fg,in_tnx,ip_change,nw_change,warm_up}`, `ios_pre_collected_data_types`, `ios_max_location_datas_for_each_app_state_change`, `ios_217_enable_optional_fw` |
| Network / IP | `ios_wifi_info`, `ios_enable_wifi_info`, `ios_216_ne_hotspot_network*`, `ios_vpn_info`, `ios_enable_vpn_info`, `ios_detect_vpn_by_path_monitor`, `ios_get_network_info_by_path_monitor`, `ios_filter_network_interfaces`, `ios_send_interface_addresses`, `ios_216_nw_ifs_*` (prefix include/exclude, checking interval, cell/pub ip records), `ios_217_add_more_nw_if_info`, `ios_cell_ip_max_record`, `ios_pub_ip_max_record`, `ios_216_http_{cell,pub}_ip_max_record`, `ios_216_pub_cell_ip_urls`, `ios_216_b_http_*`, `ios_trueip_over_cellular`, `ios_trueip_over_wifi_or_ethernet`, `ios_request_cell_info`, `ios_216_add_more_cell_info`, `ios_collect_network_change[_v2]`, `ios_network_change_max_record`, `ios_max_ip_changes_records`, `ios_add_latest_ip_change_info`, `ios_recollect_network_info_if_needed`, `ios_216_collect_network_quality` |
| DNS / ping / STUN / NTP / sockets | `ios_check_dns`, `ios_check_dns_info`, `ios_check_dns_timeout`, `ios_dns_resolving_hosts`, `ios_dns_resolving_max_record_v2`, `ios_use_well_known_dns_servers`, `ios_well_known_dns_servers`, `ios_clear_cache_ip_when_resolve_host`, `ios_ping_{domains,servers,timeout,repeat_times,minimum_interval_time,maximum_of_storage}`, `ios_215_collect_ping_latency`, `ios_traceroute_max_data_points`, `ios_stun_hosts[_latency]`, `ios_stun_timeout[_latency]`, `ios_enable_sntp`, `ios_sntp_hosts`, `ios_sntp_timeout`, `ios_216_add_ntp_host_ip_duration`, `ios_socket_endpoints`, `ios_socket_timeout` |
| HTTP / TLS | `ios_https_endpoints`, `ios_https_request_timeout`, `ios_enable_http_ca_integrity`, `ios_enable_log_server_cert`, `ios_invalid_cert_max_record`, `ios_collect_host_cert_urls`, `ios_215_collect_traffic_cert_urls`, `ios_216_add_more_data_for_host_cert`, `ios_collect_http_metric_of_network_check`, `ios_collect_more_http_metric`, `ios_reset_http_metrics_min_value_interval`, `ios_time_before_sending_body_for_reused_connection`, `ios_216_turn_on_inputstream_urlsession`, `ios_enable_hmac`, `ios_add_hv_to_req_header`, `ios_217_support_jwt_auth_enable`, `ios_dke_version_2_1`, `ios_protection_key`, `ios_support_config_flow_v2` |
| Retransmission / timing | `ios_maximum_retry_time`, `ios_retransmission_base_delay`, `ios_retransmission_exclude_errors`, `ios_retransmission_excluded_http_codes`, `ios_max_time_from_geolocation_start_to_end`, `ios_max_time_from_request_start_to_engine_start`, `ios_max_time_unknown_error`, `ios_enable_request_cancellation_capacity`, `ios_not_run_timer_on_main_thread`, `ios_handle_app_state_in_background_thread`, `ios_enable_background_running`, `ios_fix_stop_updating_when_enter_bg`, `ios_predict_regeolocation_via_geolocate_in` |
| Step-up / suspicious activity | `ios_217_step_up_adaptive_level_names`, `ios_217_step_up_auto_regeo_{mode,delay_ms,default_max,max_per_type}`, `ios_216_suspicious_activity*` (lookback, make_transaction, throttles, rdp_throttle, filter response to host), `ios_217_riskSentry_suspicious_activity*`, `ios_suspicious_history`, `ios_touch_on_screen_detection_v3`, `ios_touch_on_screen_detection_number_of_events`, `ios_collect_user_behavior` |
| RASP / tamper | `ios_enable_rasp`, `ios_enable_rasp_hooking`, `ios_enable_rasp_jailbreak`, `ios_enable_debugger_detection`, `ios_path_list_for_jailbreak_detection`, `ios_path_list_for_dynamic_lib_detection`, `ios_sym_link_paths`, `ios_root_disabled_method`, `ios_rt_method_1_path`, `ios_exclude_paths_for_method_0`, `ios_max_files_for_check_method_1`, `ios_improve_rt_methods`, `ios_exclude_rt_schemes`, `ios_217_rtk_keywords/_paths`, `ios_217_rtp_detection`, `ios_installed_apps`, `ios_installed_tweak[s]`, `ios_scan_tweak_name[s]`, `ios_app_hooked`, `ios_test_runtime_implementation`, `ios_reverse_engineer_artifacts/_open_ports`, `ios_reverse_engineering_detection_270`, `ios_check_provisioning_profile`, `ios_216_detect_resign_ipa_v2`, `ios_collect_app_store_receipt`, `ios_get_bundle_for_ids/_paths`, `ios_get_dlib_info`, `ios_get_version_for_libs`, `ios_217_collect_fwpts`, `ios_217_fwpts_*`, `ios_217_check_sec_info`, `ios_on_mac`, `ios_screen_detection`, `ios_217_screen_detection_for_scene`, `ios_217_add_window_info`, `ios_check_user_default_keys`, `ios_check_solution_mode` |
| Device signals | `ios_collect_{app_process,battery_info,capture_device,clsn,device_signals,disk_info,file_info,integration_info,integration_suggestions_log,kc_tid,locale_info,pfw_info,previous_available_data_sent,screen_brightness_info,storage_info}`, `ios_217_collect_{call_info,gpu,hw_info,proc_env,ui_access}`, `ios_217_exclude_process_env_names`, `ios_217_add_{ikc,ikv_store,more_screen_info,more_volume_info,ubiquity_id_token}`, `ios_217_max_time_for_checking_ikv_store`, `ios_add_more_os_info`, `ios_add_os_history_count`, `ios_217_get_os_version_plist`, `ios_add_more_file_info_attributes`, `ios_add_content_for_paths`, `ios_volume_directory_restrictions`, `ios_215_cache_root_volume_max_record`, `ios_enable_collect_{device_name,dyld_image_list_field,faas_data_fields,latency_metric,log_public_api}`, `ios_send_machine_name`, `ios_use_uuid_number_as_official_device_uuid`, `ios_add_hash_value[_v2]`, `ios_trim_space_before_calculating_hv2`, `ios_216_documents_directory_migration`, `ios_216_crashlytic[_collect_stacktrace]`, `ios_should_collect_os_error_while_scanning`, `ios_tracking_scanning_flow` |
| Input validation | `ios_enable_user_input_restrictions`, `ios_user_id_input_restrictions`, `ios_reason_input_restrictions`, `ios_phone_number_input_restrictions`, `ios_custom_field_input_restrictions`, `ios_requires_reason_code` |
| Logs | `ios_submit_non_error_logs`, `ios_submit_inconsistent_solution`, `ios_enable_logs_encryption`, `ios_myip_log_exclude_errors`, `ios_myip_ping_interval` |
| Latency product | `ios_collect_latency_data_types`, `ios_latency_collect_parallel_mode`, `ios_latency_collecting_min_ts`, `ios_latency_data_submission_mode`, `ios_limited_length_latency_data`, `ios_cache_clear_latency_mode` |
| App Attest | `ios_app_attest_enable_sdk_support`, `ios_app_attest_challenge_url`, `ios_app_attest_verify_url` |
| Config cache | `ios_cached_config_valid_duration`, `ios_enable_config_caching`, `ios_clear_cached_config_when_update_os`, `ios_keep_cached_config_for_special_errors`, `ios_217_cache_latest_license`, `ios_version_configurations`, `ios_adaptive_config_level`, `ios_adaptive_configuration_driven_by_engine_215_mode/_strict_levels`, `ios_adaptive_configuration_levels_json` |
| RiskSentry (`ios_rs_*`) | `ios_rs_enabled`, `ios_rs_https_endpoints`, `ios_rs_https_request_timeout`, `ios_rs_socket_endpoints/_timeout`, `ios_rs_sntp_hosts`, `ios_rs_stun_hosts_latency`, `ios_rs_stun_timeout_latency`, `ios_rs_ping_servers/_repeat_times/_maximum_of_storage`, `ios_rs_wifi_ne_hotspot_timeout_ms`, `ios_rs_collect_file_info`, `ios_rs_add_more_file_info_attributes`, `ios_rs_collect_latency_data_types`, `ios_rs_216_collect_network_quality`, `ios_rs_data_types_and_changes_checking_intervals`, `ios_rs_first_submission_timeout`, `ios_rs_submission_interval`, `ios_rs_snapshot_submission_interval`, `ios_rs_max_network_retries`, `ios_rs_max_snapshot_retries`, `ios_rs_config_cache_ttl`, `ios_rs_license_cache_ttl`, `ios_rs_valid_cache_latest_license_time`, `ios_rs_enable_logs_encryption`, `ios_rs_max_logs_records`, `ios_rs_min_submit_log_interval` |

Confirmed by code [S]: `ios_support_config_flow_v2` → V1/V2 packet choice (`R2ZrbcYUkD`); background-task start on
`applicationDidEnterBackground` gated by a config flag (`hLuSopxanZ8 == 1`); retransmission count default 3
(`Xiq6lF3E`); `GCRiskSentryConfigManager persistLicenseCacheTTLFromConfig:` / `persistValidCacheLatestLicenseTimeFromConfig:`
consume `ios_rs_license_cache_ttl` / `ios_rs_valid_cache_latest_license_time`.

## 10. Endpoints and hosts (plaintext)

| host / URL | use |
|---|---|
| `https://cdn.risksentry.prod.geocomply.com/bootstrap/v1` | RiskSentry bootstrap license (CDN loader) |
| `https://logger.geocomply.net/logs` and `?type=risksentry`, `?type=myiplog`, `?type=latencydata`, `?type=beaconscanninglog` | log upload (`apikey: %@`, POST JSON) |
| `https://www.google.com`, `https://www.google.com/favicon.ico`, `https://www.bing.com/favicon.ico`, `https://www.apple.com`, `google.com`, `youtube.com` | connectivity/proxy/HTTP-metric probes |
| `time.apple.com`, `time1.google.com` | SNTP defaults |
| `8.8.8.8` | DNS/ping default |
| `geocomply.com`, `wss://%@`, `https://%@` | WebSocket metric origin / dynamic hosts |
| `type.googleapis.com/` | protobuf `Any` prefix |

Not in plaintext: the engine/geolocation URL (`engine_url`, `engine_ip_url` keys in the license/config XML), the
RiskSentry config/submission URLs (from the bootstrap license / `ios_rs_https_endpoints`), App Attest URLs and boundary
API URL (config keys).

## 11. Open items
* Decrypt and catalogue the remaining binary-only constants (RC4 keys for the response AES path, `ios_protection_key` use).
* 121 renamed classes remain unclassified (mostly small models/protocol adapters); `GCClientDelegate`/beacon delegate
  protocols are renamed and not yet matched to their protocol objects.
* Block bodies (`sub_*`) are only named for the 84 blocks with `_block_invoke` pretty strings.

## 12. Files
* `re/geo/architecture_apply.py` — 7 797 method renames (`-[OrigClass sel]`, only when the IDA name still equals the
  original `-[renamed sel]`), 84 block names, 313 class comments (tier C skipped; tier B behind `APPLY_TIER_B`).
* `re/geo/arch_tools/`: `parse_objc.py`, `match_pretty.py`, `build_maps.py`, `dec_sites.py` + `dec_pools.py`
  (pool decryption, [E]), `pool_strings.json` (6 587 decrypted identifiers, address → string), `profile.py`,
  `summarize.py`, `clean_dec.py`, `class_roles.py`, `gen.py`, `pretty_maps.json` (class/selector/block maps), `objc.json` (parsed ObjC metadata).

## Appendix A — all ObjC classes (GPB runtime omitted)

Tier: `A*` = original name from `__PRETTY_FUNCTION__` xrefs; `A` = class name literally in its strings; `B` strong
functional evidence; `C` guess. Superclass shown with its mapped name in parentheses.

| class | original / proposed | superclass | ivars | +m | -m | subsystem | tier |
|---|---|---|---:|---:|---:|---|---|
| `a3IVB64zAQH` | `GCHexEncoder` | `NSObject` | 0 | 0 | 5 | util | C |
| `ACfuKbHqkksK` | `GCRunningProcessOperation` | `dUmBzyZk_ (GCSDKOperation)` | 1 | 0 | 8 | ops | A |
| `ADO3g5SOdJ` | `GCRiskSentryDataCollectionScheduler` | `NSObject` | 9 | 0 | 29 | risksentry | A* |
| `AfQjZT9ZNp` | `GCRSSdkInfoFeature` | `NSObject` | 4 | 0 | 15 | risksentry | B |
| `ALLGnD4C4` | `GCAudioSessionCollector` | `ZCbDh04_7e (GCBaseObject)` | 2 | 1 | 10 | sensors | B |
| `AX4ECjN5dGn4` | `GCIntegrationInfoKeys` | `NSObject` | 0 | 4 | 0 | device | C |
| `B2jEVwv4a` | `GCGPSChipWarmer` | `ZCbDh04_7e (GCBaseObject)` | 0 | 9 | 0 | location | A |
| `b3zSro6X` |  | `NSObject` | 0 | 1 | 0 | unclassified |  |
| `B7ky_3p3` | `GCConfiguration` | `ZCbDh04_7e (GCBaseObject)` | 389 | 2 | 798 | config | B |
| `b_KuudZOEE` | `GCScreenInfoProvider` | `NSObject` | 1 | 0 | 8 | device | C |
| `BaDAH8NW` | `GCDnsResolveOperation` | `FXH2dGvpA (GCAsyncOperation)` | 6 | 0 | 17 | netcol | B |
| `Bc5ds1iec14` |  | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 12 | unclassified |  |
| `bdJs3Ox3i` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `bl_y8id7sVEB` | `GCDeviceExtraInfo` | `ZCbDh04_7e (GCBaseObject)` | 10 | 0 | 26 | device | B |
| `bLAIRidl` | `GCBundleInfo` | `ZCbDh04_7e (GCBaseObject)` | 10 | 0 | 16 | device | C |
| `blBUlZXDZ` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `blmjnC9sLKx` | `GCRSLocationFeature` | `NSObject` | 6 | 0 | 21 | risksentry | B |
| `BrYAVDlORyN` | `GCPublicKey` | `ZCbDh04_7e (GCBaseObject)` | 2 | 0 | 11 | util | C |
| `c2ssDmVoB0` |  | `NSObject` | 1 | 1 | 19 | unclassified |  |
| `C9AQkz6pl` |  | `NSObject` | 2 | 0 | 13 | unclassified |  |
| `CAARzexzHmLX` |  | `NSObject` | 0 | 0 | 2 | unclassified |  |
| `cfvYAoDjqs` | `GCDeviceUUIDManager` | `ZCbDh04_7e (GCBaseObject)` | 0 | 58 | 0 | storage | B |
| `ckQ_kBBCeq` |  | `NSObject` | 2 | 0 | 5 | unclassified |  |
| `CnLPkYAj_` | `GCBeaconContinuousScanLog` | `NSObject` | 0 | 4 | 0 | beacon | C |
| `cRK91hwAE` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 4 | unclassified |  |
| `CrLImA1csM9` | `GCPubHttpIPCollector` | `NSObject` | 3 | 1 | 14 | netcol | B |
| `CSGqNIDNbAi` | `GCUserDefaultsStore` | `NSObject` | 1 | 0 | 8 | storage | C |
| `CwvymC01` |  | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 50 | unclassified |  |
| `d2SRL7JDD` |  | `NSObject` | 0 | 0 | 15 | unclassified |  |
| `D8vpKXa3` |  | `ZCbDh04_7e (GCBaseObject)` | 1 | 0 | 5 | unclassified |  |
| `dcEs18oyiwkR` | `GCPackageSubmissionOperation` | `dUmBzyZk_ (GCSDKOperation)` | 8 | 0 | 49 | ops | A* |
| `DCy2UlH9spO` | `GCStunClient` | `NSObject` | 3 | 0 | 31 | net | A |
| `dDEM9wSzRL` | `GCRSCellIPsFeature` | `NSObject` | 2 | 0 | 12 | risksentry | B |
| `dI_KrLucl` | `GCGyroscopeManager` | `ZCbDh04_7e (GCBaseObject)` | 9 | 0 | 32 | sensors | A* |
| `dINl766Xj` | `GCWindowInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 7 | rasp | B |
| `dLikIk49GcIH` |  | `NSObject` | 0 | 0 | 5 | unclassified |  |
| `dmiDnjiR` | `GCNetwork602ErrorOperation` | `dUmBzyZk_ (GCSDKOperation)` | 5 | 0 | 20 | ops | A* |
| `DPHAON4h` |  | `NSObject` | 0 | 0 | 18 | unclassified |  |
| `dRfy5Du3` | `GCRSWifiFeature` | `NSObject` | 2 | 0 | 10 | risksentry | B |
| `dUmBzyZk_` | `GCSDKOperation` | `NSOperation` | 7 | 0 | 23 | ops | A* |
| `E0FnkWP6e` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 1 | unclassified |  |
| `e6nbcAC1B` | `GCDateFormatter` | `NSObject` | 3 | 0 | 12 | util | C |
| `E7P7ASexZGaZ` |  | `NSObject` | 9 | 0 | 21 | unclassified |  |
| `Eag2Pnx4Ax` | `GCTouchGestureRecognizer` | `UIGestureRecognizer` | 1 | 0 | 4 | client | B |
| `eBO_J0bXu0` | `GCTracerouteOperation` | `FXH2dGvpA (GCAsyncOperation)` | 21 | 0 | 64 | netcol | B |
| `eD0G5GNn` | `GCDeviceConnectionTypeOperation` | `FXH2dGvpA (GCAsyncOperation)` | 4 | 0 | 14 | netcol | C |
| `eevcqQl9` |  | `CMAbsoluteAltitudeData` | 5 | 0 | 16 | unclassified |  |
| `eFxw1qYmU` | `GCBundleInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 7 | device | C |
| `eg9t09pp` | `GCNetworkInterfacesChecker` | `ZCbDh04_7e (GCBaseObject)` | 7 | 1 | 32 | net | B |
| `EHZNvzQ5eR` | `GCPlainHTTPRequest` | `ZCbDh04_7e (GCBaseObject)` | 0 | 13 | 2 | net | A |
| `eiHS5Hr0EF` | `GCBluetoothManager` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 14 | beacon | A* |
| `eJiiufoAO` |  | `WK9MuMzPae (GCAppFileLog)` | 2 | 0 | 7 | unclassified |  |
| `ekX234stO` | `GCCellIPCollector` | `NSObject` | 9 | 2 | 29 | netcol | A |
| `eRIZqoj0Siy` | `GCAbsoluteBarometerManager` | `ZCbDh04_7e (GCBaseObject)` | 14 | 1 | 48 | sensors | A* |
| `EtdxmnMaB` | `GCFlowErrorInfo` | `ZCbDh04_7e (GCBaseObject)` | 7 | 6 | 20 | packet | B |
| `EttXU1a_` | `GCHttpTaskResult` | `ZCbDh04_7e (GCBaseObject)` | 11 | 0 | 23 | net | C |
| `ETzi9oDfHrtu` | `GCLogUploader` | `xDPNjKyiinc (GCBaseLogger)` | 5 | 1 | 20 | logging | B |
| `eujtnd9OX` | `GCHttpMetric` | `ZCbDh04_7e (GCBaseObject)` | 35 | 0 | 82 | net | B |
| `eVDwI2MpU` | `GCAppAttestManager` | `ZCbDh04_7e (GCBaseObject)` | 13 | 1 | 54 | appattest | B |
| `EXuJOk3NXF2` |  | `NSObject` | 0 | 0 | 3 | unclassified |  |
| `f2q2Ovu8` |  | `NSObject` | 0 | 1 | 0 | unclassified |  |
| `fgcinM8NuNL` | `GCBoundaryDownloadResult` | `NSObject` | 11 | 1 | 24 | boundary | C |
| `FjKfX7rqK` | `GCGeoPacketProcessorFactory` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 1 | packet | B |
| `fJZOkVYLQ` | `GCErrorCodes` | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 0 | client | C |
| `fTpnN9_z434q` | `GCBoundaryFileStorage` | `NSObject` | 1 | 1 | 11 | boundary | B |
| `fUj3u035HIS` | `GCCacheConfigurationManager` | `ZCbDh04_7e (GCBaseObject)` | 5 | 4 | 25 | config | A* |
| `FvAr6SFVlXME` |  | `NSObject` | 0 | 4 | 1 | unclassified |  |
| `fw5CAcUyHBr` | `GCBeaconRangingHelper` | `NSObject` | 0 | 9 | 4 | beacon | B |
| `FXH2dGvpA` | `GCAsyncOperation` | `NSOperation` | 2 | 0 | 8 | ops | B |
| `FxmHQoEGgRE7` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `g0b2dexnIg` | `GCRSWifiInfoOperation` | `FXH2dGvpA (GCAsyncOperation)` | 8 | 0 | 24 | risksentry | A* |
| `G0baRAz449` |  | `CMMotionManager` | 0 | 0 | 0 | unclassified |  |
| `G0fwXaf3So` | `GPB*Root (protobuf file root)` | `GPBRootObject` | 0 | 0 | 0 | protobuf |  |
| `g5dn5Ns0Lw_2` | `GCTrackingEventStore` | `ZCbDh04_7e (GCBaseObject)` | 5 | 1 | 31 | logging | B |
| `G9ShDfkMg` | `GCKeychain` | `NSObject` | 6 | 2 | 17 | storage | A |
| `gA9A9p7ojY` | `GCOperationManager` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 22 | client | A |
| `GbvhXdJnDVX` | `GCSafeZoneMatcher` | `NSObject` | 0 | 1 | 0 | location | C |
| `gC9IBVHtXfn1` | `GCVarsPool` | `ZCbDh04_7e (GCBaseObject)` | 63 | 1 | 157 | client | B |
| `GCAppAttestAssertionInfo` | `GCAppAttestAssertionInfo` | `ZCbDh04_7e (GCBaseObject)` | 9 | 1 | 22 | public/model |  |
| `GCAppAttestAttestationInfo` | `GCAppAttestAttestationInfo` | `ZCbDh04_7e (GCBaseObject)` | 12 | 1 | 29 | public/model |  |
| `GCAppAttestChallengeInfo` | `GCAppAttestChallengeInfo` | `ZCbDh04_7e (GCBaseObject)` | 14 | 1 | 32 | public/model |  |
| `GCAppAttestVerificationInfo` | `GCAppAttestVerificationInfo` | `ZCbDh04_7e (GCBaseObject)` | 15 | 1 | 34 | public/model |  |
| `GCAppGeolocateInHandler` | `GCAppGeolocateInHandler` | `NSObject` | 7 | 1 | 22 | public/model |  |
| `GCCircleLocationZone` | `GCCircleLocationZone` | `NSObject` | 5 | 1 | 16 | public/model |  |
| `GCCrashMonitor` | `GCCrashMonitor` | `NSObject` | 0 | 23 | 0 | public/model |  |
| `GCCustomFields` | `GCCustomFields` | `NSObject` | 1 | 0 | 10 | public/model |  |
| `GCError` | `GCError` | `NSError` | 3 | 1 | 11 | public/model |  |
| `gCHo20Xj` | `GCGeoPacketBuilder` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 18 | packet | B |
| `GCMachExceptionHandler` | `GCMachExceptionHandler` | `NSObject` | 0 | 10 | 0 | public/model |  |
| `GCMyIpError` | `GCMyIpError` | `NSError` | 3 | 0 | 11 | public/model |  |
| `GCNetworkChangeInfo` | `GCNetworkChangeInfo` | `ZCbDh04_7e (GCBaseObject)` | 19 | 1 | 46 | public/model |  |
| `GCOSVersion` | `GCOSVersion` | `NSObject` | 14 | 1 | 26 | public/model |  |
| `GCReasonCode` | `GCReasonCode` | `NSObject` | 2 | 47 | 7 | public/model |  |
| `GCReasonCodeHelper` | `GCReasonCodeHelper` | `NSObject` | 0 | 3 | 0 | public/model |  |
| `GCReasonCodeUtility` | `GCReasonCodeUtility` | `NSObject` | 0 | 1 | 0 | public/model |  |
| `GCTemporalHttpMetric` | `GCTemporalHttpMetric` | `ZCbDh04_7e (GCBaseObject)` | 7 | 1 | 23 | public/model |  |
| `GCTemporalStatistic` | `GCTemporalStatistic` | `ZCbDh04_7e (GCBaseObject)` | 3 | 2 | 11 | public/model |  |
| `gD1sFC81` | `GCLicenseOperation` | `dUmBzyZk_ (GCSDKOperation)` | 1 | 0 | 7 | ops | A* |
| `GeoComplyClient` | `GeoComplyClient` | `NSObject` | 3 | 3 | 45 | public/model |  |
| `GgoH5amC0ErI` | `GCRelativeBarometerNetworkChangeManager` | `IqaJg5XI (GCBarometerManager)` | 5 | 1 | 19 | sensors | B |
| `Gh2q1aKzyzD` | `GCWebSocketMetricOperation` | `FXH2dGvpA (GCAsyncOperation)` | 11 | 0 | 35 | netcol | B |
| `GhLcTtk6` | `GCIntegrationInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 8 | 1 | 24 | device | B |
| `Gk4Lyx_Lk` |  | `ZCbDh04_7e (GCBaseObject)` | 7 | 0 | 17 | unclassified |  |
| `glrfdjyp` | `GCCloudRequest` | `ZCbDh04_7e (GCBaseObject)` | 16 | 0 | 33 | net | B |
| `GlYeuNkz7zS` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 10 | unclassified |  |
| `glYvJjh3` | `GCSuspiciousActivityDetector` | `ZCbDh04_7e (GCBaseObject)` | 18 | 1 | 75 | client | B |
| `GOj3PGrCY` | `GCLatencyErrorFactory` | `NSObject` | 0 | 6 | 0 | latency | B |
| `GrYXg18rTNq` | `GCNearbyBeaconScanner` | `ZCbDh04_7e (GCBaseObject)` | 23 | 0 | 82 | beacon | A* |
| `GsE1KOtuF1z` | `GCGPSChipWarmerState` | `ZCbDh04_7e (GCBaseObject)` | 7 | 0 | 14 | location | C |
| `gtrLuv4udr` | `GCSysctlInfo` | `NSObject` | 0 | 10 | 0 | device | B |
| `gwDMgNszWQfE` | `GCClientProxy` | `NSObject` | 5 | 3 | 48 | facade | B |
| `gYBwyzb7` | `GCRiskSentryLogUploader` | `xDPNjKyiinc (GCBaseLogger)` | 8 | 1 | 35 | logging | B |
| `h3FN69vQ` |  | `NSObject` | 2 | 0 | 6 | unclassified |  |
| `h4sAAwjB` |  | `NSObject` | 4 | 0 | 14 | unclassified |  |
| `H5u9m8EfOuZ` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `hAqcrnvdts` |  | `NSObject` | 0 | 2 | 0 | unclassified |  |
| `hCfNGFL7Xx` | `GCCaptureDeviceCollector` | `ZCbDh04_7e (GCBaseObject)` | 2 | 4 | 5 | device | B |
| `HEeuPn59mu` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `HhJczH71x` | `GCNtpOperation` | `FXH2dGvpA (GCAsyncOperation)` | 3 | 0 | 13 | netcol | C |
| `hIBftSe2m7` | `GCMyIPErrorFactory` | `ZCbDh04_7e (GCBaseObject)` | 0 | 23 | 0 | myip | B |
| `hIGs9Fxyn18` | `GCDiskInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 10 | device | C |
| `hk60QahYQ` | `GCBHttpCollector` | `NSObject` | 2 | 1 | 13 | netcol | B |
| `hROaM4zI` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `htjng8p7bDwx` | `GCWifiInfoOperation` | `dUmBzyZk_ (GCSDKOperation)` | 3 | 0 | 11 | ops | A* |
| `HYvpBlMKtZTN` |  | `ypVLbmJ1` | 1 | 0 | 2 | unclassified |  |
| `hyzr2Cb1IIik` | `GCRadioAccessTechnology` | `NSObject` | 9 | 0 | 27 | device | B |
| `hZtzxbQSoV_` | `GCRiskSentryInitializer` | `NSObject` | 5 | 1 | 30 | risksentry | A* |
| `I0b4TLK1T` |  | `CMAltimeter` | 0 | 0 | 0 | unclassified |  |
| `I4S63NhiDbO6` | `GCLogger` | `xDPNjKyiinc (GCBaseLogger)` | 3 | 0 | 25 | logging | A* |
| `i5TgNxcJ1c6w` | `GeoComplyClientInternal` | `ZCbDh04_7e (GCBaseObject)` | 39 | 21 | 193 | client | A* |
| `IbkHXQtScSvP` | `GCOSHistoryManager` | `ZCbDh04_7e (GCBaseObject)` | 3 | 1 | 15 | device | B |
| `iBXcnxeAEbUB` | `GCTraceroutePing` | `pJY0GXw03e1p (GCSimplePing)` | 0 | 0 | 3 | net | C |
| `Id4_yqpGS` | `GCBoundaryMeta` | `NSObject` | 7 | 0 | 20 | boundary | B |
| `ig2OuHHWEtu` |  | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 9 | unclassified |  |
| `IgK00dY3t` |  | `NSObject` | 0 | 1 | 0 | unclassified |  |
| `IiD1crx_k` |  | `ZCbDh04_7e (GCBaseObject)` | 2 | 0 | 6 | unclassified |  |
| `iKOrTElh` | `GCDataStorage` | `ZCbDh04_7e (GCBaseObject)` | 91 | 15 | 445 | storage | B |
| `IkQvF3oLK` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 5 | 0 | unclassified |  |
| `imlwXH4zm` | `GCAbsoluteAltitudeRecord` | `ZCbDh04_7e (GCBaseObject)` | 5 | 0 | 13 | sensors | C |
| `inykl61dcAY` | `GCBootstrapLicenseCacheEntry` | `NSObject` | 3 | 0 | 7 | risksentry | A |
| `IO8xBBNbEFMC` |  | `NSObject` | 2 | 0 | 13 | unclassified |  |
| `iO9k8wIHqKH6` | `GCConfigurationParser` | `ZCbDh04_7e (GCBaseObject)` | 1 | 6 | 10 | config | B |
| `IqaJg5XI` | `GCBarometerManager` | `ZCbDh04_7e (GCBaseObject)` | 11 | 0 | 35 | sensors | A* |
| `ISMo6YD0yh` | `GCBoundaryFileLoader` | `NSObject` | 1 | 0 | 7 | boundary | B |
| `IVNPUYQ4PF0` | `GCRiskSentryDataCollector` | `NSObject` | 11 | 0 | 35 | risksentry | A* |
| `IvX88NVUfKL` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 9 | 12 | unclassified |  |
| `izk5IkYJMt` | `GCTrafficCertCollector` | `ZCbDh04_7e (GCBaseObject)` | 5 | 1 | 22 | netcol | A |
| `IZqhAZUme5Q` | `GCGeolocationSession` | `ZCbDh04_7e (GCBaseObject)` | 6 | 0 | 18 | client | C |
| `j0qVaOvlhmIN` | `GCNetworkServiceOperation` | `dUmBzyZk_ (GCSDKOperation)` | 3 | 0 | 17 | ops | A |
| `j0wGkbtWc8o` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `J3WL4Hw0q` | `GCCancelGeoLocationRequestOperation` | `dUmBzyZk_ (GCSDKOperation)` | 4 | 0 | 13 | ops | A |
| `j4X28NK3lm6m` | `GCLogSubmissionOperation` | `dUmBzyZk_ (GCSDKOperation)` | 1 | 0 | 6 | ops | A |
| `j6ow00dhgu` | `GCRSDeviceConnectionTypeFeature` | `NSObject` | 1 | 0 | 10 | risksentry | B |
| `J_33fUglIG_B` | `GCHexDecoder` | `NSObject` | 0 | 0 | 4 | util | C |
| `JAqZGuESSUc` |  | `NSObject` | 2 | 0 | 14 | unclassified |  |
| `JCaFK8b0` |  | `NSObject` | 7 | 1 | 31 | unclassified |  |
| `JdfEzTqeI` | `GCAppAttestStorage` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 23 | appattest | B |
| `jeS5jQQl` | `GCBoundaryFileManager` | `NSObject` | 3 | 1 | 20 | boundary | B |
| `jFD0wOu9t` | `GCRiskSentryConfigManager` | `NSObject` | 9 | 2 | 33 | risksentry | A* |
| `jFrcLvLTDV` | `GCProcessInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 6 | device | C |
| `jFZFNqiOZ` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `Jh3ufNgO` | `GCAppAttestErrorFactory` | `ZCbDh04_7e (GCBaseObject)` | 0 | 8 | 0 | appattest | B |
| `JhMLSTzfB` | `GCRiskSentryDataSubmissionScheduler` | `NSObject` | 11 | 0 | 34 | risksentry | A* |
| `JIN4kff0i` |  | `NSObject` | 0 | 0 | 3 | unclassified |  |
| `jLqGjC32r` |  | `ZCbDh04_7e (GCBaseObject)` | 8 | 0 | 18 | unclassified |  |
| `JMvAs2Qejz` | `GCErrorFactory` | `NSError` | 0 | 52 | 0 | client | B |
| `Jnwo56aga` |  | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 13 | unclassified |  |
| `Jo2d8DvT8iYY` |  | `NSObject` | 12 | 3 | 33 | unclassified |  |
| `jOhdDSGQx_K` |  | `CMAccelerometerData` | 2 | 0 | 7 | unclassified |  |
| `JOupYUcu05` |  | `NSObject` | 1 | 0 | 5 | unclassified |  |
| `JR65AVj_` | `GCNetworkStatusMonitor` | `ZCbDh04_7e (GCBaseObject)` | 9 | 0 | 52 | net | A* |
| `Jt4hgs4V` |  | `NSObject` | 0 | 0 | 11 | unclassified |  |
| `jTDUOxpfNw` | `GCBestLocationSelector` | `NSObject` | 0 | 10 | 6 | location | B |
| `jvgwQf4WZgyT` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 3 | unclassified |  |
| `JwSGaTOrBcG` |  | `NSObject` | 1 | 0 | 10 | unclassified |  |
| `Jxb67c3j` |  | `CMGyroData` | 2 | 0 | 7 | unclassified |  |
| `JZJ6YYnaZxzC` | `GCLatencyFileStorage` | `NSObject` | 2 | 0 | 16 | storage | A |
| `jZxcC1OzOo4f` | `GCServiceLogUploader` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 20 | logging | B |
| `K0dnfizZBos` | `GCRSNetworkLatencyFeature` | `NSObject` | 24 | 0 | 64 | risksentry | B |
| `K50BUov2fCf6` | `GCRSAppInfoFeature` | `NSObject` | 5 | 0 | 17 | risksentry | B |
| `k5gV41tvv2D` | `GCJailbreakDetector` | `ZCbDh04_7e (GCBaseObject)` | 19 | 2 | 87 | rasp | B |
| `K6vuut2UUJ7` | `GCNetworkServiceDelegateProxy` | `ZCbDh04_7e (GCBaseObject)` | 1 | 0 | 4 | net | C |
| `k7f45eX2D9Y` | `GCGeoLocationRequestOperation` | `dUmBzyZk_ (GCSDKOperation)` | 1 | 0 | 11 | ops | A* |
| `k7YQwy6oP` | `GCClientDelegateLogForwarder` | `xDPNjKyiinc (GCBaseLogger)` | 2 | 0 | 9 | logging | B |
| `kaCDolHC` | `GCRSHttpMetricsFeature` | `NSObject` | 1 | 0 | 10 | risksentry | B |
| `Kb9t4KNii` | `GCSystemProxySettings` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 1 | net | B |
| `kdimYiB6` | `GCPacketConsistencyChecker` | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 11 | packet | C |
| `KH__vwwiWFwf` | `GCExtraInfoOperation` | `dUmBzyZk_ (GCSDKOperation)` | 4 | 0 | 17 | ops | A* |
| `KI5D1W9b6E` | `GCLicense` | `ZCbDh04_7e (GCBaseObject)` | 10 | 1 | 23 | config | B |
| `KJ4HERlo` | `GCSecureEnclaveChecker` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 11 | rasp | B |
| `kJM2Yp3KnY_` | `GCTimerRegistry` | `NSObject` | 2 | 1 | 11 | util | C |
| `kOfKQ8Dj` |  | `NSObject` | 0 | 1 | 4 | unclassified |  |
| `kP92jUUAjV` | `GCLocationLatencyOperation` | `FXH2dGvpA (GCAsyncOperation)` | 4 | 0 | 13 | location | C |
| `kSCfOj9ZCOR` | `GCMagnetometerManager` | `ZCbDh04_7e (GCBaseObject)` | 9 | 0 | 32 | sensors | A* |
| `kW1n7nN6SfeF` |  | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 8 | unclassified |  |
| `KxAVHHHMuUWZ` |  | `NSObject` | 1 | 0 | 5 | unclassified |  |
| `KxcdTbxBb` | `GCLocaleInfo` | `ZCbDh04_7e (GCBaseObject)` | 5 | 0 | 11 | device | C |
| `KyDOzv_RTg` | `GCDeviceSignalsBuilder` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 22 | device | C |
| `M04m5HQIr` | `GCHostCertCollector` | `ZCbDh04_7e (GCBaseObject)` | 3 | 1 | 17 | netcol | A |
| `m36oZUHw` |  | `NSObject` | 0 | 0 | 6 | unclassified |  |
| `M53HNaqNOi` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `M6aVGmrd` | `GCHttpBodyInputStream` | `NSInputStream` | 6 | 0 | 29 | net | C |
| `m_VwA25s` |  | `ZCbDh04_7e (GCBaseObject)` | 5 | 0 | 11 | unclassified |  |
| `MFqrh_6Ynxf` | `GCUbiquityTokenHasher` | `ZCbDh04_7e (GCBaseObject)` | 1 | 0 | 9 | storage | B |
| `mHCUxqUqxj` | `GCDnsInfoOperation` | `dUmBzyZk_ (GCSDKOperation)` | 0 | 0 | 5 | ops | A |
| `mjLgs4juSWO` | `GCLatencyBasedDetector` | `NSObject` | 12 | 0 | 48 | latency | A* |
| `MJO0hgZPUC` | `GCRiskSentryMetrics` | `NSObject` | 19 | 0 | 46 | risksentry | C |
| `mKT4aqHKmk` | `GCLocationManager` | `ZCbDh04_7e (GCBaseObject)` | 87 | 0 | 243 | location | A* |
| `mLlRM3JnYWI` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 0 | unclassified |  |
| `mMIwY9f4B` | `GCCaptureDeviceInfo` | `ZCbDh04_7e (GCBaseObject)` | 5 | 0 | 12 | device | C |
| `mqlR8MHdC` |  | `NSObject` | 0 | 0 | 2 | unclassified |  |
| `mqyLUtRdJx0` | `GCNetAssociation` | `NSObject` | 13 | 0 | 30 | net | B |
| `MvGq98WUPp9` | `GCPackageDataService` | `ZCbDh04_7e (GCBaseObject)` | 71 | 0 | 156 | packet | B |
| `myyfZyZNqt` | `GCRSNtpFeature` | `NSObject` | 2 | 0 | 14 | risksentry | B |
| `Mz8wkhL9` | `GCRiskSentryConfigDecryptor` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 6 | risksentry | A |
| `N0WCdI7M` | `GCUnameProvider` | `NSObject` | 0 | 0 | 3 | device | B |
| `N1eUoZmRvF` | `GCBatteryInfo` | `ZCbDh04_7e (GCBaseObject)` | 2 | 0 | 10 | device | C |
| `NEb8rV0gaU6g` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 1 | unclassified |  |
| `Nl0zVEBR` | `GCDeviceInfoProvider` | `NSObject` | 3 | 0 | 20 | device | B |
| `nMS6I9dn` | `GCRiskSentryLogFileManager` | `ZCbDh04_7e (GCBaseObject)` | 5 | 1 | 30 | logging | B |
| `nRvjE4Wrky` | `GCDataEncryptor` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 16 | util | C |
| `Nt2yRC3buj` | `GCRSEncryptionInfoFeature` | `NSObject` | 2 | 0 | 11 | risksentry | B |
| `NtyYRxFdBQQ7` | `GCSDKInfo` | `NSObject` | 0 | 7 | 0 | util | B |
| `nu5lPvPr` | `GCServiceLocator` | `ZCbDh04_7e (GCBaseObject)` | 18 | 1 | 53 | util | B |
| `nxiDKPNV` | `GCRiskSentryConfig` | `ZCbDh04_7e (GCBaseObject)` | 9 | 1 | 72 | risksentry | A |
| `nYuVJBByFyB` |  | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 9 | unclassified |  |
| `NZhmmheke` | `GCHeadingInfoProvider` | `NSObject` | 0 | 0 | 4 | sensors | C |
| `o6K9bZgJUcEw` | `GCInternetChecker` | `ZCbDh04_7e (GCBaseObject)` | 5 | 0 | 17 | net | A* |
| `OA8WyruSztLU` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 2 | 0 | unclassified |  |
| `ObtFanF4D5` | `GCTcpSocket` | `NSObject` | 3 | 0 | 32 | net | A |
| `OCLZooz3GuQZ` | `GCCellularInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 7 | device | C |
| `odQDgSSks` | `GCRSDnsFeature` | `NSObject` | 2 | 0 | 13 | risksentry | B |
| `oEoQp6gojv` | `GCBoundaryErrorFactory` | `NSObject` | 0 | 19 | 0 | boundary | B |
| `oHuq8W3z0K1r` | `GCTracerouteResult` | `NSObject` | 7 | 0 | 19 | net | C |
| `Oi2D1p_Tg334` | `GCSystemVersionPlistReader` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 1 | device | B |
| `OIlqsPAD` | `GCTouchEventRecord` | `NSObject` | 9 | 0 | 21 | client | C |
| `oiuKfdKqCJa` | `GCRiskSentryDataTypeConfig` | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 12 | risksentry | A |
| `ojZkZmEQfTqC` | `GCLicenseParser` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 7 | config | B |
| `okWgSCe3F9p0` |  | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 6 | unclassified |  |
| `OldYiF0d9CxD` | `GCProxyCheckOperation` | `FXH2dGvpA (GCAsyncOperation)` | 5 | 0 | 16 | netcol | B |
| `oLV8NB8Xy8` | `GCSuspiciousActivity` | `NSObject` | 6 | 0 | 13 | client | C |
| `oMoJPGQ_bz5B` |  | `NSObject` | 0 | 0 | 4 | unclassified |  |
| `OS2eAsHJYG` | `GCLocationUpdaterCollector` | `NSObject` | 13 | 1 | 45 | location | B |
| `OS4q9WhuL` | `GCUdpSocket` | `NSObject` | 4 | 0 | 39 | net | A |
| `OWweL14DNh` | `GCAppAttestVerificationRequester` | `ZCbDh04_7e (GCBaseObject)` | 6 | 0 | 23 | appattest | B |
| `ozuTQaQBE` | `GCCheckingConfigurationOperation` | `dUmBzyZk_ (GCSDKOperation)` | 3 | 0 | 20 | ops | A* |
| `P08bN_cnjjh` | `GCNetworkQualityPathMonitor` | `NSObject` | 3 | 1 | 15 | net | A |
| `p5K5VZXjlP` |  | `NSObject` | 3 | 0 | 18 | unclassified |  |
| `P5KOCRBEffQH` | `GCIntegrationSuggestionService` | `ZCbDh04_7e (GCBaseObject)` | 2 | 1 | 22 | client | B |
| `p5wfn4ZK6f` |  | `NSObject` | 1 | 0 | 19 | unclassified |  |
| `P_CBpoR2ZT9` | `GCReachability` | `NSObject` | 4 | 4 | 32 | net | A |
| `pA4qZIPiDxW` | `GCSntpManager` | `NSObject` | 19 | 0 | 57 | net | A* |
| `PawT42GK6C` | `GCHashValueGenerator` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 18 | packet | C |
| `pb5wRpZn` | `GCDeviceSignalsOperation` | `dUmBzyZk_ (GCSDKOperation)` | 0 | 0 | 5 | ops | A* |
| `pc1bEnLLA` |  | `ZCbDh04_7e (GCBaseObject)` | 5 | 1 | 11 | unclassified |  |
| `pc9h65rDI` |  | `ypVLbmJ1` | 2 | 0 | 7 | unclassified |  |
| `pcJR1sfDZ` | `GCGeoPacketProcessor` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 24 | packet | A* |
| `pE6LBZYrMpW9` | `GCRSOsInfoFeature` | `NSObject` | 2 | 0 | 11 | risksentry | B |
| `peaacg6b57I` |  | `NSObject` | 0 | 16 | 0 | unclassified |  |
| `peNaXwdlOrJ` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 1 | unclassified |  |
| `pFUNlKRE` | `GCTracerouteHop` | `NSObject` | 5 | 0 | 14 | net | B |
| `PHyfDVmhFzM` |  | `NSObject` | 3 | 0 | 6 | unclassified |  |
| `pJ06oVQn` | `GCWifiInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 3 | 1 | 14 | netcol | A |
| `pJY0GXw03e1p` | `GCSimplePing` | `NSObject` | 9 | 1 | 35 | net | A |
| `PkOIwo9PJu` | `GCRiskSentryDataPool` | `NSObject` | 6 | 0 | 24 | risksentry | A* |
| `pnS_DJvCI` | `GCHttpMetricOperation` | `FXH2dGvpA (GCAsyncOperation)` | 5 | 0 | 14 | netcol | C |
| `pOXK2vBgyhJ` | `GCRSConnectedWifiFeature` | `NSObject` | 4 | 0 | 15 | risksentry | B |
| `pq9aGJi2ARPd` | `GCKeychainIdentifiers` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 13 | storage | B |
| `pueVN8mLsROX` | `GCDiagnosticsPhoneCollector` | `ZCbDh04_7e (GCBaseObject)` | 3 | 1 | 14 | rasp | A |
| `PuySap2P` | `GCLinkQualityOperation` | `FXH2dGvpA (GCAsyncOperation)` | 3 | 0 | 10 | netcol | C |
| `pV1mtbAuc7c` | `GCBundleInfoProvider` | `NSObject` | 1 | 0 | 13 | device | B |
| `PVrhVBu9` | `GCScreenInfo` | `ZCbDh04_7e (GCBaseObject)` | 5 | 0 | 12 | device | C |
| `PWhQVCXZ` |  | `CMAltitudeData` | 4 | 0 | 13 | unclassified |  |
| `pY1lsPgP` |  | `NSObject` | 1 | 0 | 10 | unclassified |  |
| `py2o7eIU9G6t` | `GCRSDeviceUUIDFeature` | `NSObject` | 3 | 0 | 15 | risksentry | B |
| `q2w2_98bUs2` | `GCURLSessionManager` | `ZCbDh04_7e (GCBaseObject)` | 4 | 5 | 31 | net | B |
| `Q3z4YNvwmm` | `GCAuthChallengeDetector` | `ZCbDh04_7e (GCBaseObject)` | 7 | 0 | 21 | net | A* |
| `Q79PyDL7P` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `q8TY1zcWxQ` | `GCWarmUpLocationScanner` | `NSObject` | 30 | 1 | 101 | location | B |
| `QDHoNNMBjTW` |  | `NSFileManager` | 5 | 0 | 15 | unclassified |  |
| `qgWxTQnl` | `GCProxyInfo` | `ZCbDh04_7e (GCBaseObject)` | 12 | 0 | 24 | net | C |
| `qHVqnUwgNr` |  | `NSObject` | 0 | 2 | 0 | unclassified |  |
| `qhXuw2ND3y6` | `GCRiskSentryDataSubmitter` | `NSObject` | 6 | 0 | 20 | risksentry | A* |
| `ql49JSh_0F1` | `GCDylibDetector` | `NSObject` | 0 | 0 | 6 | rasp | B |
| `qm3ZqognB` |  | `NSObject` | 5 | 2 | 8 | unclassified |  |
| `qOZoiHwO` |  | `CMAltimeter` | 0 | 0 | 0 | unclassified |  |
| `Qp_HVX0Nfk_R` | `GCBarometerRecord` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 11 | sensors | C |
| `QrOrh7Npq` | `GCReverseEngineeringDetectionOperation` | `dUmBzyZk_ (GCSDKOperation)` | 1 | 0 | 12 | rasp | A* |
| `Qs62fTlwnFyA` | `GCBoundaryRegion` | `NSObject` | 5 | 0 | 11 | boundary | C |
| `QtBPY0je8` |  | `NSObject` | 0 | 0 | 4 | unclassified |  |
| `QVECqYKbzkmJ` | `GCProtectedPacket` | `ZCbDh04_7e (GCBaseObject)` | 5 | 0 | 11 | packet | B |
| `qYi_9mnI` | `GCEthernetIpOperation` | `X2G9QFR4Y (GCTrueIpOperation)` | 0 | 0 | 5 | ops | A |
| `r04YWIRG9H` | `GCRSProxyFeature` | `NSObject` | 2 | 0 | 13 | risksentry | B |
| `R18yQozcw1r` | `GCLocationAgeFilter` | `NSObject` | 2 | 0 | 8 | location | C |
| `r7SmYtde` | `GCNetworkChangeManager` | `ZCbDh04_7e (GCBaseObject)` | 13 | 1 | 71 | net | B |
| `r8rdjazuV` |  | `NSObject` | 0 | 0 | 5 | unclassified |  |
| `RaGonvzu` |  | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 10 | unclassified |  |
| `RBAMt6NlgdTc` | `GCLocationDictionary` | `NSDictionary` | 0 | 1 | 2 | location | B |
| `rgl7PzY5` | `GCLocationAuthorizationProvider` | `NSObject` | 1 | 0 | 3 | location | C |
| `rgWxnwH3L` | `GCBeaconRangingManager` | `NSObject` | 18 | 1 | 57 | beacon | B |
| `rhOcqUEr__S` |  | `NSObject` | 6 | 0 | 15 | unclassified |  |
| `RiskSentryInnerRequest` | `RiskSentryInnerRequest` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_AppInfo` | `RiskSentryInnerRequest_AppInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_AppInfo_Permissions` | `RiskSentryInnerRequest_AppInfo_Permissions` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_CommonFields` | `RiskSentryInnerRequest_CommonFields` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_ConnectedWifiData` | `RiskSentryInnerRequest_ConnectedWifiData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_DeviceConnectionType` | `RiskSentryInnerRequest_DeviceConnectionType` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_DeviceInfo` | `RiskSentryInnerRequest_DeviceInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_EncryptionInfo` | `RiskSentryInnerRequest_EncryptionInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_FileSystemInfo` | `RiskSentryInnerRequest_FileSystemInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_FileSystemInfo_FileEntry` | `RiskSentryInnerRequest_FileSystemInfo_FileEntry` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_GeneralInfo` | `RiskSentryInnerRequest_GeneralInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_HttpMetrics` | `RiskSentryInnerRequest_HttpMetrics` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_HttpMetrics_Data` | `RiskSentryInnerRequest_HttpMetrics_Data` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_InteractionData` | `RiskSentryInnerRequest_InteractionData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_InteractionData_MouseEvent` | `RiskSentryInnerRequest_InteractionData_MouseEvent` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_InteractionData_PointerEvent` | `RiskSentryInnerRequest_InteractionData_PointerEvent` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_InteractionData_TouchEvent` | `RiskSentryInnerRequest_InteractionData_TouchEvent` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_LatencyData` | `RiskSentryInnerRequest_LatencyData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_LearnedWords` | `RiskSentryInnerRequest_LearnedWords` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_LinkQualityData` | `RiskSentryInnerRequest_LinkQualityData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_LocationData` | `RiskSentryInnerRequest_LocationData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_LocationHistory` | `RiskSentryInnerRequest_LocationHistory` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_LocationIntegrityScan` | `RiskSentryInnerRequest_LocationIntegrityScan` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_MobileConnectionType` | `RiskSentryInnerRequest_MobileConnectionType` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_NetworkInfo` | `RiskSentryInnerRequest_NetworkInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_NtpData` | `RiskSentryInnerRequest_NtpData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_NtpData_Host` | `RiskSentryInnerRequest_NtpData_Host` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_OsInfo` | `RiskSentryInnerRequest_OsInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_PingMetrics` | `RiskSentryInnerRequest_PingMetrics` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_PingMetrics_Data` | `RiskSentryInnerRequest_PingMetrics_Data` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_PingMetrics_Packet` | `RiskSentryInnerRequest_PingMetrics_Packet` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_RsMetricData` | `RiskSentryInnerRequest_RsMetricData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_ScreenInfo` | `RiskSentryInnerRequest_ScreenInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_SdkInfo` | `RiskSentryInnerRequest_SdkInfo` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_StunMetrics` | `RiskSentryInnerRequest_StunMetrics` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_StunMetrics_Data` | `RiskSentryInnerRequest_StunMetrics_Data` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_VpnData` | `RiskSentryInnerRequest_VpnData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_WebSocketMetrics` | `RiskSentryInnerRequest_WebSocketMetrics` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_WebSocketMetrics_Data` | `RiskSentryInnerRequest_WebSocketMetrics_Data` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_WebSocketMetrics_Packet` | `RiskSentryInnerRequest_WebSocketMetrics_Packet` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_WifiApsData` | `RiskSentryInnerRequest_WifiApsData` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerRequest_WifiApsData_AccessPoint` | `RiskSentryInnerRequest_WifiApsData_AccessPoint` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `RiskSentryInnerResponse` | `RiskSentryInnerResponse` | `GPBMessage` | 0 | 1 | 0 | protobuf |  |
| `rKHkPtxz7KAF` | `GCMoreInfoOperation` | `dUmBzyZk_ (GCSDKOperation)` | 3 | 0 | 49 | ops | A* |
| `rKMMZ4ZKw` | `GCBoundaryService` | `NSObject` | 21 | 1 | 81 | boundary | B |
| `rM8HdJqQl` | `GCInfoPlistInfo` | `ZCbDh04_7e (GCBaseObject)` | 9 | 0 | 20 | device | C |
| `RO1SEgeA` | `GCRSNetworkRoutesFeature` | `NSObject` | 2 | 0 | 12 | risksentry | B |
| `rqUoq3Ipxg` |  | `NSObject` | 1 | 0 | 5 | unclassified |  |
| `Rr6KBXSs` |  | `NSObject` | 8 | 1 | 27 | unclassified |  |
| `RX390uzXXu0t` | `GCMotionRecord` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 12 | sensors | C |
| `RyXeItqyPO` |  | `NSObject` | 1 | 0 | 6 | unclassified |  |
| `S2A1B7IGV` |  | `ZCbDh04_7e (GCBaseObject)` | 17 | 0 | 35 | unclassified |  |
| `s3oifsFnISfq` |  | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 6 | unclassified |  |
| `s3TpSrZTig` |  | `NSObject` | 2 | 0 | 14 | unclassified |  |
| `S3Yq9Q0omE` | `GCBootstrapLicenseDecryptor` | `NSObject` | 0 | 0 | 5 | risksentry | A |
| `S6fOZFJevEk` | `GCIntegrationSuggestion` | `NSObject` | 3 | 0 | 8 | client | B |
| `s_TVIdbBji_1` | `GCPubIPCollector` | `NSObject` | 9 | 2 | 29 | netcol | A |
| `sB3zew9id` | `GCHeadingCollector` | `NSObject` | 12 | 1 | 47 | sensors | B |
| `sbSJPvm8` | `GCRSTracerouteFeature` | `NSObject` | 2 | 0 | 14 | risksentry | B |
| `SftmBuRZXR` |  | `NSObject` | 3 | 0 | 8 | unclassified |  |
| `SiCRrHmks` |  | `NSObject` | 0 | 0 | 3 | unclassified |  |
| `SjjBUDphgh` | `GCRSPublicIPsFeature` | `NSObject` | 2 | 0 | 12 | risksentry | B |
| `sLEvA4xd` | `GCWKTTokenizer` | `NSObject` | 0 | 10 | 0 | boundary | C |
| `SmXatAfJ` |  | `NSObject` | 0 | 0 | 2 | unclassified |  |
| `SQX9IBYpya` | `GCDebuggerDetectionOperation` | `dUmBzyZk_ (GCSDKOperation)` | 1 | 0 | 8 | rasp | A* |
| `SrPyuZT4hvF` | `GCConfigurationReader` | `ZCbDh04_7e (GCBaseObject)` | 5 | 1 | 18 | config | A* |
| `Ss8qO_tT5` | `GCLogFileManager` | `ZCbDh04_7e (GCBaseObject)` | 5 | 1 | 30 | logging | B |
| `SSmZBUgAq` | `GCAdaptiveConfigManager` | `ZCbDh04_7e (GCBaseObject)` | 6 | 1 | 31 | config | B |
| `sTCcoJzOcsm` | `GCWKTParser` | `NSObject` | 0 | 10 | 1 | boundary | B |
| `STl0yL8V8x` | `GCProxySettingsProvider` | `NSObject` | 2 | 0 | 4 | net | C |
| `SUOn9mJEsJ` | `GPB*Root (protobuf file root)` | `GPBRootObject` | 0 | 0 | 0 | protobuf |  |
| `SYpiFiz0` | `GCErrorParser` | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 1 | client | C |
| `t5aw4oOV5Cb` | `GCBootstrapLicenseCDNLoader` | `NSObject` | 7 | 0 | 28 | risksentry | A* |
| `T5De6Cnq9i` | `GCCircleZoneChecker` | `NSObject` | 3 | 0 | 10 | location | C |
| `T6eDTxBCF` | `GCLocationRecord` | `ZCbDh04_7e (GCBaseObject)` | 16 | 0 | 40 | location | B |
| `T6Np2LzJqU` | `GCAppAttestService` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 5 | appattest | B |
| `t_uZEvS6x` | `GCMyIPService` | `ZCbDh04_7e (GCBaseObject)` | 26 | 0 | 90 | myip | A* |
| `TCjncInQkDL` | `GCFileInfo` | `ZCbDh04_7e (GCBaseObject)` | 9 | 0 | 24 | device | C |
| `tl7DEcWLRG8` | `GCScreenInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 2 | 1 | 10 | device | C |
| `tlX7CivYJG2P` | `GCPingResult` | `NSObject` | 7 | 0 | 17 | net | C |
| `TmhJUqif0Ug` |  | `ZCbDh04_7e (GCBaseObject)` | 2 | 0 | 8 | unclassified |  |
| `trcmiIPazSw` | `GCBootstrapLicense` | `ZCbDh04_7e (GCBaseObject)` | 9 | 0 | 18 | risksentry | A |
| `TRUmDAxLb` | `GCTouchRecord` | `NSObject` | 6 | 0 | 15 | client | C |
| `tsfb0W9etNn` | `GCDeviceExtraInfoCollector` | `NSObject` | 1 | 1 | 15 | device | C |
| `txBaZQ2740` |  | `NSObject` | 2 | 0 | 4 | unclassified |  |
| `tXIqT6NsOnW3` | `GCStunOperation` | `FXH2dGvpA (GCAsyncOperation)` | 5 | 0 | 17 | netcol | C |
| `tXLUTvw4_` | `GCCellHttpIPCollector` | `NSObject` | 3 | 1 | 14 | netcol | B |
| `TYWP0vDz0` | `GCAppMetrics` | `ZCbDh04_7e (GCBaseObject)` | 34 | 0 | 70 | device | B |
| `U0lPCp20EYoc` | `GCCloudResponse` | `ZCbDh04_7e (GCBaseObject)` | 6 | 0 | 14 | net | B |
| `U4QNAPVE6` | `GCBiometryInfoProvider` | `NSObject` | 0 | 0 | 2 | device | B |
| `u7sYCQygD0S` |  | `NSObject` | 3 | 2 | 18 | unclassified |  |
| `UA3ECWd7ZJ` | `GCUbiquitousKVStore` | `ZCbDh04_7e (GCBaseObject)` | 2 | 1 | 9 | storage | B |
| `UbfqOtXbuf0` | `GCRiskSentryMetricRecord` | `NSObject` | 18 | 0 | 37 | risksentry | C |
| `uCK86dRbKP` | `GCProcessInfo` | `ZCbDh04_7e (GCBaseObject)` | 10 | 0 | 22 | device | C |
| `uD2jXpKoP` | `GCLocationOperation` | `dUmBzyZk_ (GCSDKOperation)` | 9 | 0 | 43 | ops | A* |
| `Ufvy8XkfX1` | `GCRSLearnedWordsFeature` | `NSObject` | 3 | 0 | 15 | risksentry | B |
| `UH0oeTHQ4II` | `GCPingCollector` | `ZCbDh04_7e (GCBaseObject)` | 3 | 1 | 15 | netcol | A |
| `ui0RYQMhl` | `GCCloudServiceV2` | `x15RL8wm9 (GCCloudService)` | 10 | 0 | 40 | net | C |
| `UixU9kXb7` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `uj4MXtp7` | `GCRiskSentryManager` | `NSObject` | 20 | 1 | 71 | risksentry | A* |
| `uM3nPxPyW` | `GCBootstrapLicenseManager` | `NSObject` | 6 | 1 | 22 | risksentry | A* |
| `ushIZCAijOU2` | `GCRSPingFeature` | `NSObject` | 2 | 0 | 14 | risksentry | B |
| `v2aR7K4spzEZ` | `GCServiceLogFormatter` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 19 | logging | C |
| `vacp8liNAadh` |  | `NSObject` | 0 | 2 | 0 | unclassified |  |
| `vaH507rluO` |  | `NSObject` | 2 | 0 | 13 | unclassified |  |
| `VbVT1YFE4S` | `GCRSLinkQualityFeature` | `NSObject` | 4 | 0 | 15 | risksentry | B |
| `vCUfCcpMw` | `GCAccelerometerManager` | `ZCbDh04_7e (GCBaseObject)` | 9 | 0 | 32 | sensors | A* |
| `VGbcifOQcUz6` | `GCRSDeviceInfoFeature` | `NSObject` | 6 | 0 | 19 | risksentry | B |
| `vHR6IU3VNuSr` |  | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 5 | unclassified |  |
| `vk5VVZSTT` | `GCRiskSentryLogger` | `xDPNjKyiinc (GCBaseLogger)` | 21 | 1 | 80 | logging | A* |
| `VKF6CKAK` | `GCCloudSyncLoader` | `ZCbDh04_7e (GCBaseObject)` | 1 | 0 | 6 | net | A |
| `VQV1t9VF3` | `GCDiskInfo` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 11 | device | C |
| `vQyUo02gSQ4` | `GCRuntimeHookDetector` | `ZCbDh04_7e (GCBaseObject)` | 0 | 2 | 2 | rasp | B |
| `VRshNmeAM` | `GCConfigurationOperation` | `dUmBzyZk_ (GCSDKOperation)` | 2 | 0 | 18 | ops | A* |
| `vS1AdIPdk` |  | `NSObject` | 0 | 3 | 0 | unclassified |  |
| `VTvUzEjy5rps` | `GCMotionSensorsManager` | `ZCbDh04_7e (GCBaseObject)` | 7 | 0 | 27 | sensors | B |
| `vuyyapnkY` | `GCAppMetricsStoreProxy` | `ZCbDh04_7e (GCBaseObject)` | 2 | 1 | 7 | device | C |
| `VXl4BuPvv7ec` | `GCInfoPlistReader` | `ZCbDh04_7e (GCBaseObject)` | 2 | 0 | 7 | device | C |
| `vxr_9ks5hfgA` | `GCPingOperation` | `dUmBzyZk_ (GCSDKOperation)` | 13 | 0 | 45 | ops | A |
| `W2O8CFPZ` |  | `CMMagnetometerData` | 2 | 0 | 7 | unclassified |  |
| `W5LrgKF0P` | `GCRSVpnFeature` | `NSObject` | 1 | 0 | 10 | risksentry | B |
| `WbJlP_oLGXn1` | `GCLatencyCollector` | `NSObject` | 9 | 0 | 34 | latency | A* |
| `WEqPWMfCR` | `GCCellularIPOperation` | `X2G9QFR4Y (GCTrueIpOperation)` | 0 | 0 | 5 | ops | A |
| `WeR_eXY9JJqI` |  | `NSObject` | 0 | 0 | 5 | unclassified |  |
| `WK9MuMzPae` | `GCAppFileLog` | `ZCbDh04_7e (GCBaseObject)` | 10 | 1 | 32 | logging | B |
| `WKlTqdSu` |  | `NSObject` | 0 | 0 | 3 | unclassified |  |
| `wlSpofp7Kq0` | `GCLogFileWriter` | `xDPNjKyiinc (GCBaseLogger)` | 9 | 1 | 46 | logging | B |
| `WM9jWRbEw` | `GCFAASInfoOperation` | `dUmBzyZk_ (GCSDKOperation)` | 2 | 0 | 10 | ops | A |
| `WP2EQsJARX` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 0 | unclassified |  |
| `wRHGUJ0qXrc` | `GCProcessInfoProvider` | `NSObject` | 1 | 0 | 14 | device | B |
| `WT8uL799FFaO` | `GCAudioSessionInfo` | `ZCbDh04_7e (GCBaseObject)` | 14 | 0 | 30 | sensors | B |
| `WWJmJx8x` | `GCAESGCMEncryptResult` | `NSObject` | 0 | 0 | 5 | util | A |
| `wWXnP92pm3` | `GCAppMetricsCollector` | `ZCbDh04_7e (GCBaseObject)` | 14 | 5 | 44 | device | A |
| `wXOBSVZuxpw` | `GCInfoPlistInspector` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 2 | device | B |
| `wyixaADk` | `GCTimeRecorder` | `ZCbDh04_7e (GCBaseObject)` | 2 | 0 | 22 | logging | A* |
| `x15RL8wm9` | `GCCloudService` | `ZCbDh04_7e (GCBaseObject)` | 5 | 1 | 43 | net | B |
| `X1ADdL3gk01` | `GCBoundaryDownloader` | `NSObject` | 0 | 0 | 1 | boundary | C |
| `X2G9QFR4Y` | `GCTrueIpOperation` | `dUmBzyZk_ (GCSDKOperation)` | 3 | 0 | 15 | ops | A |
| `x4OzhxtZKp` |  | `NSObject` | 2 | 0 | 6 | unclassified |  |
| `xC1MZaP8qf` | `GCFileInfoCollector` | `ZCbDh04_7e (GCBaseObject)` | 1 | 1 | 10 | device | C |
| `xDPNjKyiinc` | `GCBaseLogger` | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 26 | logging | B |
| `xE7wXn5qqxhF` | `GCNtpCollector` | `NSObject` | 6 | 1 | 22 | netcol | A |
| `xe9HxFvLKJs` |  | `NSObject` | 0 | 2 | 0 | unclassified |  |
| `XhQH48Rvn` | `GCTouchEventMonitor` | `ZCbDh04_7e (GCBaseObject)` | 3 | 1 | 19 | client | B |
| `xLd2HhMPC` |  | `NSObject` | 0 | 2 | 0 | unclassified |  |
| `Xmbdoyvv8tLp` |  | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 1 | unclassified |  |
| `XoeCPZF0_i0a` | `GCLocationAccuracyFilter` | `NSObject` | 1 | 0 | 5 | location | C |
| `xQhEJpmr91` | `GCGeolocationResponse` | `ZCbDh04_7e (GCBaseObject)` | 18 | 0 | 37 | packet | B |
| `XqI5ftSI` | `GCSntpOperation` | `dUmBzyZk_ (GCSDKOperation)` | 2 | 0 | 10 | ops | A |
| `Xs0ZHQv1bPlw` | `GCRSHttpRequestMetricsFeature` | `NSObject` | 3 | 0 | 15 | risksentry | B |
| `xsBL_zvB` | `GCKeychainStore` | `NSObject` | 0 | 0 | 10 | storage | B |
| `xV8EbRmT1` |  | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 8 | unclassified |  |
| `xxnwXBk0pa2K` | `GCPathMonitor` | `NSObject` | 6 | 0 | 31 | net | B |
| `XzAa873w7` |  | `NSObject` | 0 | 0 | 12 | unclassified |  |
| `XZAEh2mdoaa` | `GeoComplyClientHelper` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 15 | client | A* |
| `xzzYI7NDF` | `GCRSInteractionFeature` | `NSObject` | 2 | 0 | 12 | risksentry | B |
| `Y14F14QZvr` |  | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 9 | unclassified |  |
| `y1JXp3W1BU` | `GCOSInfo` | `ZCbDh04_7e (GCBaseObject)` | 4 | 0 | 10 | device | C |
| `y2DtgQfuH4` |  | `ZCbDh04_7e (GCBaseObject)` | 2 | 0 | 6 | unclassified |  |
| `Y7TEJBAo6` |  | `NSObject` | 0 | 0 | 3 | unclassified |  |
| `yDsnBH5i` | `GCTimer` | `NSObject` | 9 | 12 | 16 | util | B |
| `YduilTFT` | `GCNetworkInterfaceUtils` | `NSObject` | 0 | 1 | 42 | net | B |
| `yhmy7B5hbLhO` |  | `NSObject` | 0 | 0 | 3 | unclassified |  |
| `YKVk4yuofNG` | `GCBindableHttpRequest` | `ZCbDh04_7e (GCBaseObject)` | 0 | 14 | 2 | net | A |
| `YLgAP5nbc` | `GCHttpTask` | `ZCbDh04_7e (GCBaseObject)` | 38 | 0 | 104 | net | A* |
| `yLQlvuxx5uor` | `GCCallObserver` | `ZCbDh04_7e (GCBaseObject)` | 4 | 1 | 16 | device | B |
| `YOLC7IkTe` | `GCRSSocketMetricsFeature` | `NSObject` | 2 | 0 | 13 | risksentry | B |
| `YPrZy1qOriTX` | `GCRiskSentryConfigNetworkLoader` | `NSObject` | 3 | 0 | 11 | risksentry | A* |
| `ypVLbmJ1` |  | `h4sAAwjB` | 1 | 0 | 4 | unclassified |  |
| `YpYSsgsIfAd` | `GCLearnedWordsCollector` | `ZCbDh04_7e (GCBaseObject)` | 6 | 2 | 27 | device | B |
| `yqjLdTRfbn` | `GCICloudKVSIdentifiers` | `ZCbDh04_7e (GCBaseObject)` | 11 | 1 | 44 | storage | B |
| `yrkYJiNCTvS3` | `GCDiagnosticsBatteryCollector` | `ZCbDh04_7e (GCBaseObject)` | 3 | 1 | 14 | device | A |
| `YrXfKdXj5Tss` | `GCJailbreakDetectionOperation` | `dUmBzyZk_ (GCSDKOperation)` | 0 | 0 | 5 | rasp | A |
| `yTeyTYHk` | `GCRiskSentryConfigEncryptor` | `ZCbDh04_7e (GCBaseObject)` | 0 | 0 | 6 | risksentry | A |
| `yu7PO9aT` | `GCRSFileSystemFeature` | `NSObject` | 2 | 0 | 14 | risksentry | B |
| `yV4HX86vI4` | `GCRiskSentryDataConfigParser` | `ZCbDh04_7e (GCBaseObject)` | 0 | 2 | 0 | risksentry | A* |
| `yxzzhC4_l` | `GCStunManager` | `NSObject` | 17 | 0 | 41 | net | A* |
| `Z92TfN7hTIV` | `GCPermissionUsageInfo` | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 21 | device | C |
| `zc7LwaYHBQMY` |  | `NSObject` | 0 | 0 | 9 | unclassified |  |
| `ZCbDh04_7e` | `GCBaseObject` | `NSObject` | 0 | 0 | 0 | util | C |
| `ZDV6SCYisAI` |  | `NSObject` | 0 | 0 | 3 | unclassified |  |
| `zDYyTnKSz89M` | `GCTelephonyInfoProvider` | `NSObject` | 1 | 0 | 7 | device | B |
| `Zg7Ce5kybN3` |  | `NSObject` | 1 | 0 | 6 | unclassified |  |
| `ZhAK3ER6` | `GCAppStoreReceiptChecker` | `NSObject` | 0 | 11 | 0 | rasp | B |
| `ZiaV6wDVYT` | `GCAfterGeolocationLocationCollector` | `ZCbDh04_7e (GCBaseObject)` | 8 | 1 | 30 | location | B |
| `ZIAxVMsLA64` | `GCAppMetricsStore` | `ZCbDh04_7e (GCBaseObject)` | 13 | 1 | 67 | device | B |
| `ZkqXMDLiHpw` | `GCDeviceSignalsAggregator` | `ZCbDh04_7e (GCBaseObject)` | 10 | 1 | 34 | device | C |
| `zKUC8Wzot8` |  | `CMAltimeter` | 0 | 0 | 0 | unclassified |  |
| `Zm2veqHH2F9` | `GCCodeInjectionManager` | `ZCbDh04_7e (GCBaseObject)` | 4 | 1 | 13 | rasp | A |
| `ZmC4x5Dh` | `GCIntegrationSuggestionStore` | `NSObject` | 3 | 2 | 14 | client | B |
| `ZOt01iQCpTT7` | `GCGeoPacketProtector` | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 4 | packet | C |
| `ZPaO9SIn` | `GCAppAttestChallengeRequester` | `ZCbDh04_7e (GCBaseObject)` | 3 | 0 | 18 | appattest | B |
| `ZPOaJ7NkDao` | `GCAppStateEventPoster` | `ZCbDh04_7e (GCBaseObject)` | 3 | 1 | 19 | client | B |
| `Zpqmd1MpX` | `GCDNSValidationOperation` | `dUmBzyZk_ (GCSDKOperation)` | 0 | 0 | 3 | ops | A |
| `zSaLqCHUZG` |  | `NSObject` | 0 | 0 | 1 | unclassified |  |
| `ZX8dhZcUg3` | `GCDeviceInfoHelper` | `ZCbDh04_7e (GCBaseObject)` | 5 | 1 | 34 | device | B |
| `ZZAXERknlw7N` | `GCRSAKeyHelper` | `ZCbDh04_7e (GCBaseObject)` | 0 | 1 | 10 | util | B |

## Appendix B — recovered selector names (obfuscated → clear)

| obfuscated | clear |
|---|---|
| `njDiGDfE` | `addLocationIntoList:` |
| `BfaBbd8fo2` | `addNetworkLogs` |
| `FiNAV1Wplz` | `addNewRequestToGroup:` |
| `N8gqF72ozq` | `amICancelled` |
| `bMC1yDkY` | `applicationDidBecomeActive` |
| `fFeaVFBcw3` | `applicationDidEnterBackground` |
| `yquEPSFVL` | `applicationIsAppAndOnForeground` |
| `rIhVquuTOk4p` | `applicationWillEnterForeground` |
| `Jt9r2L1LtQTE` | `applicationWillResignActive` |
| `OEifhhjZZ` | `areFeaturesEqual:previous:typeConfig:` |
| `vONIAh_aGtk` | `askAuthorization` |
| `E7er_0G4` | `askDelegatesForCancellingRequest` |
| `yMXENXZlB` | `attemptSDKAutoTriggerGeolocationForSuspiciousActivity:forActivityType:` |
| `mcTu_1U1J` | `available` |
| `CLyS_uxK2` | `beaconTimerDidExpire` |
| `vk5yTy66q9` | `buildSubmitPacket` |
| `fJxsOnWv` | `cacheConfigurationManager` (B) |
| `kAU8IgDBH` | `cachedLicense` |
| `ydrliZ7_bk` | `calculateNextLocationRequestInterval:varsPool:logger:completion:` |
| `QXUyuAQP283` | `cancelAllOperations_` (B) |
| `mSlaSGYBWqj` | `cancelAllRequests` |
| `aesFAsJJrty` | `cancelAllRequestsWithError:` |
| `bMh3tIIW41Dr` | `cancelOngoingInitialization` |
| `aEN5uCOi` | `canOpenPort:` |
| `HVX9xQ_X` | `canSetLicense:` (B) |
| `B3rT3l6T` | `check602Error` |
| `VwKocisJv0LK` | `checkDYLDForLibs:` |
| `yBQAj_ok` | `checkingConfigurationOperationDidFinishWithConfiguration:` |
| `rVf0lnQM3_` | `checkInternetWithCompletion:` |
| `DNgblkrtXnnc` | `checkOpenedPort:shouldImprove:` |
| `sIDf_AuCdlex` | `checkScanningConditionsWithCompletion:` |
| `s32q7Lh_E` | `clearAllCaches` |
| `yVQLQSYU54hJ` | `clearCache` |
| `KbGKwC4YDTn` | `clearCacheConfigGeoReqIfNeeded:license:` |
| `yhlNV0JngK` | `clientHelper` (B) |
| `EsgEkEBP` | `collectAppInfoPlist` |
| `QgLLVqMEHl3r` | `collectDataForTypes:riskSentryConfig:withCompletion:` |
| `DnElIkWgwEg` | `collectionScheduler:didRequestInitialCollectionForDataTypes:` |
| `qT1yaIsWJUrX` | `collectionScheduler:didTriggerIntervalCollectionForDataTypes:` |
| `DU2CnsxP` | `collectLatencyDataWithConfig:withCompletion:` |
| `GgkU_IiSdd` | `collectOSHistoryWithConfiguration:` |
| `FCy7s8q2112` | `completeOperation` |
| `Ur3HgubfF6RU` | `completeOperationWithGeolocationExpiredError:` |
| `GM5wHyRLXzJ` | `completeSuccessfullyWithLicense:config:myGeneration:completion:` |
| `TTRQEeTG` | `configuration` (B) |
| `a4RqVaDVOy` | `configurationOperationDidFailedWithError:serverErrorCode:` |
| `IjouTyvg8w` | `createAssociations` |
| `RGX1GeRR` | `createFeatureWithType:riskSentryConfig:` |
| `FeGISKJ0D` | `detectBluetoothWithLongestWaitingTime:` |
| `YoimomBiOvY` | `didConfigurationCancelled` |
| `OeZk7btP` | `didConfigurationUpdated:` |
| `sSVIESD2` | `didConfigurationUpdateFailed:serverErrorCode:` |
| `QLT6sM69` | `didFinishedBeaconsScanWithResultDictionary:` |
| `uz2AH5XyPJV` | `didFinishedLocationRequestWithResultDictionary:` |
| `D6hiJAtrj6QT` | `didProcessGeolocationExpiredWithError:` |
| `cENY9B4XhZdZ` | `didProcessPacketCancelledWithResponse:` |
| `f88R7U56y` | `didProcessPacketFailed:hasServerResponse:serverErrorCode:` |
| `B0MYwZgCek` | `didProcessPacketSuccessfullyWithPackageResponse:engineCallingTimestamp:` |
| `SeOPLrgdk` | `endLogForGeolocationFailed:` |
| `K14Wh5e_uG` | `enqueueGeolocationOperationsWithVarsPool:checkingConfigurationOperation:delegate:` (B) |
| `voOb1AnBUJT` | `executeRequestGeolocation:timeout:` |
| `d2J0tCqYIRLR` | `fallBackToFlow1WithUnprotected_packet:currentFlow:cloudResponse:` |
| `pdQFwNq4PZHv` | `fetchAndDecryptLicenseWithCompletion:` |
| `kygxwvjIBmZ` | `fetchAndProcessConfigWithCompletion:` |
| `PAmQ1a_BH` | `fetchOperatorConfigWithAkey:configURL:completion:` |
| `CslwW6aeWl2M` | `fetchWifiDictLegacy` |
| `mwhw9yBEO55j` | `finishWithDict:` |
| `W8bxrY_EXU8Y` | `fireStepUpAutoTriggeredGeolocation` |
| `aOz8jKDh` | `firstSubmissionTimerFired` |
| `eyqtaB7V4` | `generateDeltaPayloadWithConfigs:` |
| `U44Dx7IE12` | `generateFullPayload` |
| `gvO7LpSd` | `geolocationOperationsWithLicenseOperation:varsPool:delegate:` (B) |
| `Gl1QM4O0CGN` | `geoLocationRequestOperationDidFailWithError:shouldWaitFinishAllOperation:subCategory:serverError:` |
| `DJDwbBB7KL` | `geoLocationRequestOperationDidFailWithError:subCategory:serverError:` (B) |
| `Q1BVh4u1U` | `geoLocationRequestOperationDidFinishWithResponse:` |
| `r73MGnQY` | `getCommonConfigWithBootstrapLicense:myGeneration:completion:` |
| `sT_IlPKD_BLw` | `getConfiguration` |
| `XhpMn8_4YfG` | `getHostInfosUsingIPFamily:` |
| `AA1Z58GK5x` | `getNetworkSSIDInfo:` |
| `KlHD_BjWmFn1` | `getNetworkSSIDInfoUsingNEHotspotNetworkEnhanced:` |
| `yjk9oVc2b7` | `getOperatorConfigWithBootstrapLicense:licenseData:myGeneration:completion:` |
| `UbDca0iGyM` | `handleAcknowlegement` |
| `DGGLGsMi` | `handleBluetoothStatusWithCompletion:` |
| `mgfCYm9T` | `handleCacheConfigurationDataWithError:` |
| `QM0e9LHI0l` | `handleCloudResponse:withConfiguration:` |
| `CDgQM56KvG3F` | `handleConfigChanged` |
| `o4sEihZs` | `handleConfigErrorAndComplete:license:myGeneration:completion:` |
| `dpJYzBPH` | `handleErrorForInvalidGeolocateInForIndoor:shouldCollectNoneErrorLog:logInfo:code:` |
| `qpQdmubV` | `handleJWTExpired` |
| `EtT7vWZjcs` | `handleLicenseDataForRiskSentry:` |
| `AyfqFxnX5YQm` | `handleMaxRetriesExceeded` |
| `k5taR_PqwuS` | `handleNetworkErrorRetry:` |
| `DBWytTZtu1` | `handleResponseData:response:error:completion:` |
| `CJCzzSDnQI` | `handleResultOfAuthChallengeDetector:isConnectionError:responseData:response:error:completion:` |
| `T93rt457h4` | `handleScanningBeaconsWithConfig:beaconScanningResultCompletion:` |
| `EVmFtMpQ` | `handleScanningError:` |
| `HX1O6_EpUy` | `handleServerErrorRetry:httpStatusCode:` |
| `BDOSJI9j` | `handleSubmissionResponse:httpStatusCode:error:isSnapshot:` |
| `kTe_JcGdO` | `handleWaitingForLocationPermissionGrantedWithCompletion:` |
| `RcGzl6nI3` | `handlingLocationServiceStatus:completion:` |
| `EgGEFlo5` | `hasOperatorAkeyChanged:` |
| `TtlquBG5i_` | `incrementGenerationSafely` |
| `iGLPSf9P` | `informBeaconsResultError:` |
| `WpoHIF2Are5` | `informDelegateWhenNetworkUp` |
| `Q0KfWSpdq` | `informGeolocationResultError:` |
| `T1O2hhIwXA` | `informNetworkDownDelegate` |
| `RtWA3RdO` | `informNetworkStartWithInfoToDelegate` |
| `BaYYTOcbY` | `initializeViaInitializer` |
| `yusJyb_Lcq01` | `initializeWithCompletion:` |
| `WwoRuFyRO65` | `initiateFallBackInfoWithVarPool:` |
| `Qi_z8NOUmK3` | `initOverallTimerAndStartScanningLocationBeacon` |
| `h0vhka7JPwM` | `initPermissionTimer` |
| `Up_Z046Lafra` | `initWithProtector:builder:` (B) |
| `obtbP6ZFDR6` | `initWithVarsPool:` (B) |
| `eIigcouo` | `internalCancelCurrentGeolocationReason:details:completion:` |
| `d75ZKb1qIeed` | `internalLocationManager:didChangeAuthorizationStatus:` |
| `fX3UWknq_JB` | `internalLocationManager:didFailWithError:` |
| `DLlkgqLRTHj4` | `internalLocationManager:didUpdateLocations:` |
| `I6vRwrSeu` | `internalStart` |
| `fwqgQzxl1Fi` | `internalStartUpdating:` |
| `Ud3pPc1LRmo` | `internalStartWithConfigurationData:` |
| `Y6b6Qb5qkcfh` | `internalStopBeaconUpdatingWithError:` |
| `frdy6GnX` | `internalStopUpdating:` |
| `zyl9MaVMun8` | `intervalTimerFiredForDataTypes:` |
| `Ps5DSRZIesyU` | `isIdle` (B) |
| `mFNHIkQGobPd` | `latencyBasedDetector` (B) |
| `tAmD7GiZf1eB` | `licenseOperationDidFinishWithResult:` |
| `g0M1TmfqZ` | `licenseOperationWithVarsPool:delegate:` (B) |
| `IrRjHeOOR` | `loadCachedLicenseIfValid` |
| `FJue4fTL80` | `loadCommonConfigFlow:completion:` |
| `GNWZPJHPBd` | `loadConfigurationFromBOWithLicense:retryTimes:completion:` |
| `YrV5ghjE2ZH` | `loadConfigurationWithLicense:completion:` |
| `kc0a6xnSnY` | `loadConfigWithURL:requestBody:jwtToken:timeout:retries:attemptNumber:completion:` |
| `wElgnnrKWRsJ` | `loadConfigWithURL:requestBody:jwtToken:timeout:retries:completion:` |
| `PklxJoYq` | `loadFromPersistentCache` |
| `nUHgXoWbkzs` | `loadLicenseWithCompletion:` |
| `zl4UT_vYxse` | `loadLicenseWithRetry:completion:` |
| `zRkqR05rY7YO` | `loadMyIpAddress` |
| `N2em2EVzuZ` | `loadOperatorConfigWithLicenseData:completion:` |
| `PemfLTgFvX6Y` | `locatingTimerDidExpire` |
| `wbc77qqkrKa0` | `locationBufferTimerDidExpire` |
| `cVAd0xEPsr` | `locationUpdate` |
| `ypGW5aZg` | `log:level:line:function:` (B) |
| `kefi8oeuf` | `logCertificateInfo:` |
| `X5TK4xnCU` | `logDelegate` (B) |
| `KBHeOShbrCi1` | `logForSecondUUIDWithMoment:` |
| `ite7dF4vlDB_` | `logForThirdUUIDWithMoment:` |
| `ix0GIxEmKeu` | `logger` (B) |
| `voniGaQ9` | `logInformation` |
| `q0R3nhVjUHe5` | `logLearnedWords` |
| `EZC9qhz7S5` | `logMessage:level:line:function:` (B) |
| `NbCkrvIAyS` | `makeANewCLLocationManager` |
| `JWi75_hG5qC` | `metric` (B) |
| `gGE8fJJW` | `netAssociationDidReport:` |
| `jcKXXx7D` | `networkStateChangeTimeout` |
| `xpNyJFBs` | `networkStatusChange:` |
| `a_yKILT_` | `notifyError:` |
| `VxeuAGtnxIs` | `notifyIPChangeInfo:` |
| `aEwd8kb9` | `objectForVar:` (B) |
| `Py1Qm847FN` | `operationManager` (B) |
| `RcNP9PZI5ouo` | `overallTimerDidExpire` |
| `pUuz2uK0eId` | `packageSubmissionOperationDidFailedWithError:locationExpired:hasServerResponse:serverErrorCode:` |
| `fFDVcSuz` | `packageSubmissionOperationDidFinishWithResult:recordedLocations:` |
| `Qp61VP06j` | `parseCertificatesForProtectionSpace:` |
| `ViKR10J2` | `parseConfigString:error:` |
| `iN1wlR70` | `pendingRequestCount` (B) |
| `fVo2aszl` | `permissionTimerExpired` |
| `fHALFPcT` | `persistLicenseCacheTTLFromConfig:` |
| `J5NuAjd9` | `persistValidCacheLatestLicenseTimeFromConfig:` |
| `ttgKHvHiu` | `postCollectDataNotificationIfNeeded` |
| `mNYSYDLds` | `postGeoPacket` |
| `t7b7pM43bKx` | `postJSONRequest:completion:` (B) |
| `R2ZrbcYUkD` | `postPacket:withPackageDataService:retransmissionsCount:varsPool:` (B) |
| `jCwpQTw16` | `postPacketV1:withPackageDataService:retransmissionsCount:varsPool:` |
| `ucjNJCY0` | `postPacketV2:withPackageDataService:retransmissionsCount:varsPool:` |
| `uUSdVh_Rx9g` | `postXMLRequest:completion:` (B) |
| `pULjelq9jf0X` | `recordApplicationStateLog` |
| `ebrBisiZkOZO` | `recordBeaconEvent:withAdditionalInfoDict:sequence:` |
| `m4X3X_heaK` | `recordEvent:withAdditionalInfoDict:` |
| `mCImvntiWZ` | `recordLogForRMT` |
| `CWw_resAcOx` | `recordLogsForRMT1` |
| `dD2UTrybUBxh` | `recordTooLongFromGeolocationStartToEndLog` |
| `pbTyaNaHhV` | `recordTooLongFromGeolocationStartToEngineEndLog` |
| `AjkleTap` | `reloadConfigWithCompletion:` |
| `r8mk0KppMq` | `reloadLicenseWithCompletion:` |
| `gVtG3DYy` | `reloadWithCompletion:` |
| `i2MionX6Wwtn` | `removeTypeFromTracking:` |
| `ZJNHx_MEvv` | `removeTypesFromTracking:` |
| `tdq8YePUayn` | `requestConfigIfNeededWithConfigVersion:` |
| `k8lAd_a3peZ` | `requestConfigurationDataWithLicense:cachedConfiguration:retryTimes:maxRetryTimes:completion:` |
| `jIPkbpDrxdE` | `requestNewConfigurationWithLicense:cachedConfiguration:` |
| `jRdG7VPkeEU` | `resetBestEffortAtLocationIfNeed` |
| `FMogu7duY` | `resolveEffectiveLicenseDataWithCurrent:` |
| `De_ONa6g2QKm` | `restartWithOperatorLicenseData:completion:` |
| `IpQnNfNj6` | `retrieveConfigDataWithCompletion:` |
| `HFgElobk6gWg` | `retrieveLicenseDataWithError:` |
| `mgf0egsI` | `retrieveWarmUpLocation:selectedLocationIndex:` |
| `uEmTzTOjq1RB` | `retryPostGeoPacketWithFallBackInfo:cloudResponse:` |
| `agESAJnf5` | `retryPostingPackageWithCloudResponse:` |
| `J48MorVVJXh` | `saveLogToLoggerWithKey:logDate:` |
| `EvPcAQqEh` | `saveToPersistentCache:expiryDate:` |
| `MFgtiDJTRM` | `saveUsedUserList:` |
| `SW_EkMEwy9v` | `scanBeaconsDataWithAdditionalInfoDict:` |
| `uHNIcNOo9v_0` | `scanWifiDataWithAdditionalInfoDict:` |
| `yHei3A9VjJ0j` | `scheduleFirstSubmissionTimer` |
| `ucIr8GDKp` | `scheduleIntervalTimerForDataTypes:interval:` |
| `GBXv96nvyWF` | `scheduleIntervalTimers` |
| `m7_sIjzX3` | `scheduleSingleDeltaSubmission` |
| `r2ykrNdgny5` | `scheduleTimerForRegeolocateIn:` |
| `oICAxbrJlL3t` | `sendEncryptedJSON:url:jwtToken:requestId:timeout:retries:attemptNumber:aesKey:completion:` |
| `setFJxsOnWv:` | `setCacheConfigurationManager:` (B) |
| `setYhlNV0JngK:` | `setClientHelper:` (B) |
| `setB4OC6mJeKwR9:` | `setConfig:` |
| `setDAWkLtd9B:` | `setGCLicenseData:` |
| `setMFNHIkQGobPd:` | `setLatencyBasedDetector:` (B) |
| `setYYffTBBE:` | `setLicense:` |
| `setX5TK4xnCU:` | `setLogDelegate:` (B) |
| `setIx0GIxEmKeu:` | `setLogger:` (B) |
| `setPy1Qm847FN:` | `setOperationManager:` (B) |
| `setIN1wlR70:` | `setPendingRequestCount:` (B) |
| `setF0IKZ1qUtU:` | `setTimeRecorder:` (B) |
| `setYvGl9SONUaz:` | `setVarsPool:` (B) |
| `dziqDq2Z` | `sharedInstance` (B) |
| `GMewq_Do` | `shouldTrustProtectionSpace:` |
| `dyEQZkTFFQZF` | `shouldUpdateBestLocation:` |
| `J4JtItx0IVjt` | `starCollectingAndSubmitLatencyDataWithCompletion:` |
| `HPGzL9Cxv75O` | `startDataCollection` |
| `C2xUeEhRuuA` | `startGeolocationTransaction:` (B) |
| `Ea2zHrp9ek` | `startIntervalTimersAfterFirstSubmission` |
| `NsZhRuKuOq` | `startMyIpService` |
| `N4KjQmpe` | `startPingTimerWithPingInterval:` |
| `rqBkKPYdg_Z` | `startScheduledCollectionWithConfig:` |
| `hANznBdE_` | `startSubmissionScheduler` |
| `oWHOGDoVz1` | `startUpdating` |
| `vYho7qBX7AP3` | `startWithCompletion:` |
| `DiCqmTiljaV` | `startWithConfig:` |
| `YlC1NUdrx` | `stopAll` |
| `OGylvl7r0B8` | `stopCollection` |
| `xh6ePbTx4wn` | `stopCollectLatencyData` |
| `aqWiccNA` | `stopCompletelyAfterConsecutiveServerErrorsExhausted` |
| `KKzBQw4n2U` | `stopCompletelyAfterNetworkRetryExhausted` |
| `dLAhdcGvNeN` | `stopMonitor` |
| `tFidYgvR5jEB` | `stopScheduledCollection` |
| `zdBygYw7` | `stopWithError:` |
| `z8B5w9bdx` | `storeFeatures:` |
| `YrdOfYR06w` | `stunClient:didFailWithError:` |
| `rnwV366A6O` | `stunClient:didReceiveAddress:` |
| `tbUQH194e` | `submissionIntervalTimerFired` |
| `ewfUY8AAqu` | `submitData:url:publicKeyPEM:jwtToken:timeout:retries:completion:` |
| `ZRVb0jyvRX5` | `submitLogForStopWithError:` |
| `ryY1x8x4Dpm` | `subscribeNotificationForCollectingData` |
| `j6oDnkEo` | `suppressAndScheduleStepUpFollowUpForResponse:` |
| `Dcg6u8jjCQ2` | `suspiciousActivityDetectorRequestsGeolocation:forActivityType:` |
| `f0IKZ1qUtU` | `timeRecorder` (B) |
| `GVaDI8OV9H` | `timerExpired` |
| `TeoldM4h` | `triggerBeaconUpdatingWithConfigs:` |
| `WdpMVCeaS` | `triggerInitialCollection` |
| `r2JVZLVccGRy` | `tryToParseToDictFromData:aesKeyData:packageDataService:` |
| `mc3awDuzvD` | `updateCacheExpiryDate:` |
| `gW5mmbdzrItN` | `updateExternalIpAddress:httpsACArray:` |
| `noFX_wAYWYSx` | `updateLicenseData:` |
| `r1SqtEFiF5NK` | `updateSSLChallengeInfo` |
| `yvGl9SONUaz` | `varsPool` (B) |
| `qLoyDU5Gq` | `waitingForNetworkAvailableWithTimeout:andDelegate:` |
| `ZUNybj1Qrntf` | `willRetryBecauseOfNetworkError` |
