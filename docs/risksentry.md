# GeoComplySDK — RiskSentry data-collection subsystem + ancillary services

Target: `samples/geo/GeoComplySDK_deflat.i64` (iOS arm64, iXGuard, CFF removed). SDK 2.17.0.
Confidence: **[S]** static/decompiled, **[E]** emulated, **[G]** guess/name-inferred.
Tooling: headless `re/idaq.sh` (decompile + xrefs); decompiles post-processed with decoded
selector/class names from `arch_tools/{pretty_maps,pool_strings}.json`. Proposed IDB
names/comments: `re/geo/risksentry_apply.py` (not run on the real DB).

Scope of this doc: **the semantics of RiskSentry collection** (what each ~28 feature collector
gathers, its data-type code / protobuf message, schedule, and full-vs-delta role), the
**bootstrap-license / operator-config** flow, and the **three ancillary services** (MyIP, beacon
scanner, latency detector) plus RiskSentry **logging and local storage**.

Cross-references (owned by other agents — not re-derived here):
* generic anti-spoof checks (VPN/proxy/jailbreak/debugger/mock) → `re/geo/detections.md`
* crypto primitives / packet / protobuf wire schema / transport → `re/geo/protocol.md`
* geolocation-operation (engine) pipeline → `re/geo/pipeline.md`
* obfuscation map + class/selector rename map → `re/geo/architecture.md` (§2, §3, Appendix A/B)

Every log string quoted below is a plaintext `CFSTR` recovered verbatim from the decompile — the
SDK logs its own flow richly, so most semantics are confirmed [S] rather than inferred.

---

## 0. TL;DR

RiskSentry is a second, independent telemetry pipeline (separate from the geolocation engine). On
`setLicense:`, `GeoComplyClientInternal` calls `-[GCRiskSentryManager restartWithOperatorLicenseData:completion:]`.
The manager:

1. **Bootstraps** a license from `https://cdn.risksentry.prod.geocomply.com/bootstrap/v1`
   (RSA-signed, AES-decrypted blob) → `GCBootstrapLicense` holding the **config URL, log URL,
   RSA public key, root certs, JWT expiry**.
2. **Fetches an operator config** (RSA-encrypted request → AES-decrypted response) → `GCRiskSentryConfig`
   = enabled data-type codes + per-type collection intervals + submission/snapshot intervals +
   HTTPS/socket/ping/stun/sntp endpoints + JWT. Cached per operator-akey.
3. **Schedules ~28 "feature" collectors** (each a `GCRS*Feature`) via an initial collection + per-type
   interval timers, storing results in a `GCRiskSentryDataPool`.
4. **Submits** the pool as a single protobuf `RiskSentryInnerRequest` (AES-encrypted, RSA-wrapped key,
   `Bearer <jwt>`): first submission = **FULL** snapshot, periodic = **DELTA** (changed features only),
   periodic snapshot = **FULL**. The response carries an `IsSuspicious` verdict and config-reload flags.

Three optional sibling products share the same license and log collector but are *not* part of the
RiskSentry pool: **MyIP service** (public-IP watcher), **nearby beacon scanner** (iBeacon), and the
**latency-based detector**. All three (and RiskSentry) upload operational logs to
`https://logger.geocomply.net/logs?type={risksentry|myiplog|beaconscanninglog|latencydata}`.

---

## 1. Class map (RiskSentry subsystem)

Renamed-id → recovered name (see architecture.md for the derivation; all A\*/A/B tier).

| id | class | role |
|---|---|---|
| `uj4MXtp7` | **GCRiskSentryManager** | top-level state machine; owns init, collection, submission, retry |
| `hZtzxbQSoV_` | **GCRiskSentryInitializer** | orchestrates bootstrap→common-config→operator-config |
| `uM3nPxPyW` | **GCBootstrapLicenseManager** | fetch/decrypt/cache the bootstrap license |
| `t5aw4oOV5Cb` | **GCBootstrapLicenseCDNLoader** | HTTP GET to the bootstrap CDN + persistent cache |
| `S3Yq9Q0omE` | **GCBootstrapLicenseDecryptor** | decrypt bootstrap blob (`sub_4f41ec` = its NSError factory) |
| `trcmiIPazSw` | **GCBootstrapLicense** | model: config-url, log-url, public-key, root-certs, jwt-expiry |
| `inykl61dcAY` | **GCBootstrapLicenseCacheEntry** | persisted cache record (licenseString/expiryDate/cachedDate) |
| `jFD0wOu9t` | **GCRiskSentryConfigManager** | common + operator config fetch/cache |
| `YPrZy1qOriTX` | **GCRiskSentryConfigNetworkLoader** | POST config request, timeout/retries |
| `yTeyTYHk` | **GCRiskSentryConfigEncryptor** | RSA-encrypt the config request (→ protocol.md) |
| `Mz8wkhL9` | **GCRiskSentryConfigDecryptor** | AES-GCM-decrypt config response (→ protocol.md) |
| `yV4HX86vI4` | **GCRiskSentryDataConfigParser** | parse `"type:intervalMs"` pairs → `GCRiskSentryDataTypeConfig[]` |
| `nxiDKPNV` | **GCRiskSentryConfig** | parsed operator config (enabled types, intervals, endpoints, JWT) |
| `oiuKfdKqCJa` | **GCRiskSentryDataTypeConfig** | one data type: `dataType`, change-check interval |
| `IVNPUYQ4PF0` | **GCRiskSentryDataCollector** | type→feature factory; runs collection operations |
| `ADO3g5SOdJ` | **GCRiskSentryDataCollectionScheduler** | initial + per-type interval collection timers |
| `PkOIwo9PJu` | **GCRiskSentryDataPool** | stores features; builds full/delta payloads; delta diffing |
| `JhMLSTzfB` | **GCRiskSentryDataSubmissionScheduler** | first-submission timer, delta/snapshot interval timers |
| `qhXuw2ND3y6` | **GCRiskSentryDataSubmitter** | serialize→encrypt→POST protobuf payload |
| `MJO0hgZPUC` / `UbfqOtXbuf0` | **GCRiskSentryMetrics / MetricRecord** | in-memory HTTP/metric store feeding type 27 |
| `vk5VVZSTT` | **GCRiskSentryLogger** | RS-scoped log buffer |
| `gYBwyzb7` | **GCRiskSentryLogUploader** | upload RS logs (`?type=risksentry`) |
| `nMS6I9dn` | **GCRiskSentryLogFileManager** | `rs_*.log` files on disk |
| ~28 `GCRS*Feature` | feature collectors | §2 catalog |

---

## 2. Feature collector catalog

### 2.1 How collectors are driven

* **Protocol** (`jRcYg71MlwJJ`) — every `GCRS*Feature` implements a common set of selectors [S]:
  * `type` → the **numeric data-type code** (NSString, e.g. `"19"`) used by the config/scheduler.
  * `jBcvrZsca` → the **semantic key name** (e.g. `"device_info"`) used in the payload/logs.
  * `Y_sgfEZ9` → **collect** (gather the raw signals; async for network types).
  * `dwr4xcrVX` → **build** the protobuf sub-message from collected data.
  * `rEZvBT_okVT` / `hasDataChangedComparedTo:typeConfig:` → **delta equality** (if a feature doesn't
    implement it, the pool logs *"doesn't implement hasDataChangedComparedTo:…, assuming changed"* and
    always includes it in delta).
  * `fBQ8NfvrmZv:` → **merge** this feature's fragment into the shared `RiskSentryInnerRequest`.
* **Factory** — `-[GCRiskSentryDataCollector createFeatureWithType:riskSentryConfig:]` (`0x31f16c`) is
  the authoritative `type-code → feature-class` switch [S]. Codes are strings `"0".."27"`.
* **Assembly** — `-[GCRiskSentryDataPool generateFullPayload]` allocs one top-level
  `RiskSentryInnerRequest`, stamps `setTimestamp:` (ms), then each stored feature merges its own
  sub-message into it. The delta payload merges only features whose `hasDataChanged…` returns YES.

### 2.2 Catalog table

Type code → feature class → semantic key → `RiskSentryInnerRequest_*` field → what it collects →
full/delta role. Payload-dict short keys (seen in the decompiles) are given for the dynamic ones.

| code | feature class (id) | key (`jBcvrZsca`) | protobuf message | what it collects [S unless noted] | full/delta |
|---|---|---|---|---|---|
| 0 | GCRSNetworkLatencyFeature (`K0dnfizZBos`) | `latency` | `LatencyData` (aggregates `StunMetrics`, `WebSocketMetrics`, `PingMetrics`, `LinkQualityData`) | top-level network-latency aggregator; pulls sub-metrics for codes 12/13/15/17/26 — stun RTT, websocket RTT, ping, link quality, location, cellular `pdp_ip0`. `dwr4xcrVX` is the sole builder of `StunMetrics` + `WebSocketMetrics` [S, xref] | delta |
| 1 | GCRSTracerouteFeature (`sbSJPvm8`) | `traceroutes` | (in `NetworkInfo`/`RsMetricData`) | UDP/ICMP traceroute per host; `trace_datas` (per-hop), `attribute`, duration `du`, server `sv`, error `er` | delta |
| 2 | GCRSDnsFeature (`odQDgSSks`) | `dnss` | (DNS records) | DNS resolution of configured hosts (`ios_rs`/`ios_dns_resolving_hosts`) | delta |
| 3 | GCRSDeviceConnectionTypeFeature (`j6ow00dhgu`) | `device_connection_type` | `DeviceConnectionType` / `MobileConnectionType` | current reachability/radio connection type (wifi / cellular / wired) | delta |
| 4 | GCRSDeviceUUIDFeature (`py2o7eIU9G6t`) | `device_uuid` | (`DeviceInfo`/ids) | device UUIDs from keychain + iCloud KVS (`ikc_uuid`, `gc_kc_generated_uuid`, …; §5) | static/full [G] |
| 5 | GCRSOsInfoFeature (`pE6LBZYrMpW9`) | `os` | `OsInfo` (+ `GeneralInfo`) | OS name/version/build, kernel/general info | static/full [G] |
| 7 | GCRSVpnFeature (`W5LrgKF0P`) | `vpn` | `VpnData` | VPN presence by interface prefix `ipsec`/`ppp`/`utun`, `__SCOPED__`, tunnel protocols (`prtcs`), `vpn_connected` flag | delta |
| 8 | GCRSHttpRequestMetricsFeature (`Xs0ZHQv1bPlw`) | `reqs` | `HttpMetrics` (`HttpMetrics_Data`) | per-request HTTP transaction metrics (has `cleanup`) | delta |
| 9 | GCRSLinkQualityFeature (`VbVT1YFE4S`) | `nwq` | `LinkQualityData` | network link quality (`ios_216_collect_network_quality`) | delta |
| 10 | GCRSNetworkRoutesFeature (`RO1SEgeA`) | `nets` | `NetworkInfo` | routing table / interface routes | delta |
| 11 | GCRSConnectedWifiFeature (`pOXK2vBgyhJ`) | `wifi` | `ConnectedWifiData` | connected-Wi-Fi SSID/BSSID (NEHotspot, timeout `ios_rs_wifi_ne_hotspot_timeout_ms`) | delta |
| 11 | GCRSWifiFeature (`dRfy5Du3`) | `wifi` | `WifiApsData` (`_AccessPoint`) | scanned Wi-Fi access points (shares code 11; factory prefers ConnectedWifi — this path likely legacy) [G] | delta |
| 12 | GCRSCellIPsFeature (`dDEM9wSzRL`) | `cllIPs` | (cell IPs) | cellular-interface IP addresses (true-IP over cellular) | delta |
| 13 | GCRSPublicIPsFeature (`SjjBUDphgh`) | `pubIPs` | (public IPs) | public IP via HTTP IP-echo endpoints (`ios_216_pub_cell_ip_urls`) | delta |
| 15 | GCRSPingFeature (`ushIZCAijOU2`) | `ping_hosts` | `PingMetrics` (`PingMetrics_Data`/`_Packet`) | ICMP ping to configured servers; `ping_datas` per host: `ip`, `latency`, `do` (done), `er`; repeat `ios_rs_ping_repeat_times`, cap `ios_rs_ping_maximum_of_storage` | delta |
| 16 | GCRSNtpFeature (`myyfZyZNqt`) | `ntp` | `NtpData` (`NtpData_Host`) | SNTP time offset per host (`ios_rs_sntp_hosts`) | delta |
| 17 | GCRSLocationFeature (`blmjnC9sLKx`) | `location` | `LocationData` | CoreLocation fix: `lat`, `long`, `acc`uracy, `age`, `auth` status, `enabled`, `presice`(precise) flag | delta |
| 18 | GCRSLearnedWordsFeature (`Ufvy8XkfX1`) | `iden` | `LearnedWords` | learned keyboard words / identifier dictionary (`objKey`) | static/full [G] |
| 19 | GCRSDeviceInfoFeature (`VGbcifOQcUz6`) | `device_info` | `DeviceInfo` | `deviceName`, `timezone`/`timezoneOffset`/`timezoneFormat`, `primaryLanguage` | static/full |
| 20 | GCRSAppInfoFeature (`K50BUov2fCf6`) | `app_info` | `AppInfo` (`_Permissions`) | `bundleId`, `versionCode`, `versionName`, `build`, `isExtension` | static/full |
| 21 | GCRSSdkInfoFeature (`AfQjZT9ZNp`) | `sdk_info` | `SdkInfo` | SDK `version`, `buildNumber`, `buildType`, `buildDate` | static/full |
| 22 | GCRSEncryptionInfoFeature (`Nt2yRC3buj`) | `encryption_info` | `EncryptionInfo` | `isEncrypted` + `errorMessage` (reports crypto self-check state) | static/full |
| 23 | GCRSFileSystemFeature (`yu7PO9aT`) | `file_system_info` | `FileSystemInfo` (`_FileEntry`) | file-system scan (`ios_rs_collect_file_info`, extra attrs `ios_rs_add_more_file_info_attributes`) | delta |
| 24 | GCRSInteractionFeature (`xzzYI7NDF`) | (default) | `InteractionData` (`_TouchEvent`/`_PointerEvent`/`_MouseEvent`) | user touch/pointer interaction behaviour samples | delta |
| 25 | GCRSProxyFeature (`r04YWIRG9H`) | `proxy` | (in `NetworkInfo`/`RsMetricData`) | system proxy settings (`proxy_settings`, `proxy_valid`, `purl`/`purl_valid`), traffic certs (`traffic_certs`, `hasCert`), host/port, `error_code` | delta |
| 26 | GCRSSocketMetricsFeature (`YOLC7IkTe`) | `socket_metrics` | `WebSocketMetrics` (`_Data`/`_Packet`) via code-0 aggregator | WebSocket/socket RTT probes: `rtt1`/`rtt2`/`rtt3`, duration `dur`, `url`, server `sv`, error `er` (`ios_rs_socket_endpoints`) | delta |
| 27 | GCRSHttpMetricsFeature (`kaCDolHC`) | (default) | `RsMetricData` | drains the in-memory `GCRiskSentryMetrics` metricsStore (SDK's own HTTP/engine request metrics). **Skipped if metricsStore not set** — logged *"metricsStore not set — skipping Type 27 feature"* | delta |

Also present as `RiskSentryInnerRequest` fields but **without a standalone collector** — no feature
instantiates them; they are merged from the geolocation pipeline's results (see pipeline.md) [S, xref]:
`LocationIntegrityScan`, `LocationHistory`, `GeneralInfo`, `ScreenInfo`, `CommonFields`.
`LocationIntegrityScan` in particular is the engine-side integrity-of-location result folded into the
RiskSentry snapshot, not a RiskSentry collector output [G].

> Codes not in the switch (6, 14) are unused in this build. The static/full vs delta split is
> name/behaviour-inferred [G] except where a feature implements `hasDataChanged…`; the authoritative
> per-type delta decision is driven at runtime by the server's `GCRiskSentryDataTypeConfig`.

### 2.3 collector → feature → pool → payload

```mermaid
graph LR
  subgraph Collectors["~28 GCRS*Feature collectors (by type code)"]
    F0["0 latency (NetworkLatency)"]; F15["15 ping"]; F26["26 socket_metrics"]
    F17["17 location"]; F7["7 vpn"]; F25["25 proxy"]; F2["2 dns"]; F1["1 traceroute"]
    F13["13 pubIPs"]; F12["12 cllIPs"]; F11["11 wifi"]; F16["16 ntp"]
    F19["19 device_info"]; F20["20 app_info"]; F21["21 sdk_info"]; F5["5 os"]
    F4["4 device_uuid"]; F22["22 encryption_info"]; F23["23 file_system"]
    F24["24 interaction"]; F18["18 learned_words"]; F8["8 http_reqs"]; F9["9 link_quality"]
    F10["10 routes"]; F3["3 conn_type"]; F27["27 http_metrics (RsMetricData)"]
  end
  CFG["GCRiskSentryConfig<br/>enabled types + intervals"] --> SCH
  SCH["GCRiskSentryDataCollectionScheduler<br/>initial + interval timers"] --> DC
  DC["GCRiskSentryDataCollector<br/>createFeatureWithType:"] --> Collectors
  Collectors -->|"Y_sgfEZ9 collect → dwr4xcrVX build"| POOL
  POOL["GCRiskSentryDataPool<br/>storeFeatures / diff"]
  POOL -->|generateFullPayload| FULL["RiskSentryInnerRequest (ALL features, +timestamp)"]
  POOL -->|generateDeltaPayloadWithConfigs:| DELTA["RiskSentryInnerRequest (changed only)"]
  FULL --> SUB; DELTA --> SUB
  SUB["GCRiskSentryDataSubmitter<br/>serialize → AES+RSA → POST Bearer"] --> EP[("RS endpoint<br/>ios_rs_https_endpoints")]
  EP -->|response IsSuspicious / reloadConfig| MGR["GCRiskSentryManager.handleSubmissionResponse"]
```

---

## 3. Collection & submission scheduling [S]

### 3.1 Collection (`GCRiskSentryDataCollectionScheduler`)

* `startWithConfig:` loads the per-type `GCRiskSentryDataTypeConfig` list (log: *"Loaded %lu data type
  configurations"*), then runs `triggerInitialCollection` once and arms per-group interval timers.
* The data-type list comes from the operator-config string `ios_rs_data_types_and_changes_checking_intervals`,
  parsed by `GCRiskSentryDataConfigParser.parseConfigString:error:` as comma-separated **`type:intervalMs`**
  pairs (*"Parsing config string"*, *"Invalid interval value"*). Types sharing an interval are grouped under
  one timer — *"Scheduling interval timer for types %@ (interval: %.1fs)"*.
* `intervalTimerFiredForDataTypes:` → `GCRiskSentryDataCollector.collectionScheduler:didTriggerIntervalCollectionForDataTypes:`.
* `GCRiskSentryDataCollector.collectDataForTypes:riskSentryConfig:withCompletion:` skips types already in
  progress (*"Skipping type %@ - already collecting"*), builds one `NSOperation` per feature + a completion,
  runs them on a bounded queue, then calls `storeFeatures:` on the pool/manager.
* **Event triggers** (outside the timers): several collectors also recollect on
  `gc_ios_collect_data_for_events_notification` (app-state change, IP change, network change —
  `ios_collect_data_for_*`), the same notification posted by the MyIP service on IP change.

### 3.2 Submission (`GCRiskSentryDataSubmissionScheduler` + manager)

* `startWithConfig:` → `scheduleFirstSubmissionTimer` after `ios_rs_first_submission_timeout`
  (0/negative disables — *"First submission timeout disabled"*).
* `firstSubmissionTimerFired` → *"submitting FULL payload (snapshot)"* → `generateFullPayload`.
* On the first successful submission, the manager starts the interval timers
  (`startIntervalTimersAfterFirstSubmission`): *"Risk Sentry now running - Interval timers started"*.
* `submissionIntervalTimerFired` → *"submitting DELTA payload (if changes)"* →
  `generateDeltaPayloadWithConfigs:` every `ios_rs_submission_interval`.
* A separate `ios_rs_snapshot_submission_interval` forces a periodic **FULL** snapshot; the manager
  tracks *"Updated last snapshot time"*.
* **Delta diffing**: `GCRiskSentryDataPool.areFeaturesEqual:previous:typeConfig:` compares each feature
  against the previously-submitted copy via `hasDataChangedComparedTo:typeConfig:`; unchanged features
  are dropped from the delta. After a successful submit the manager *"Committing data pool changes…"*
  (promotes current→previous).

### 3.3 Response handling (`handleSubmissionResponse:httpStatusCode:error:isSnapshot:`) [S]

* Success → store latest response, read `IsSuspicious` verdict (*"Submission succeeded - IsSuspicious: %d"*);
  a suspicious verdict can trigger SDK auto re-geolocation (`ios_217_riskSentry_suspicious_activity*`,
  see pipeline.md / architecture.md §5.5). `shouldReloadConfig=YES` → reload operator config.
* **HTTP 401 (JWT expired)** → `handleJWTExpired` → reload (new JWT from config).
* **SSL pinning failure** → *"CRITICAL: SSL pinning failed … STOPPING RiskSentry flow"* → stop all.
* **Network error** → streaming retry schedule, capped by `ios_rs_max_network_retries`.
* **HTTP server error** → counted against `ios_rs_max_snapshot_retries`; no in-place retry.
* Retry counters reset after any success.

---

## 4. Bootstrap license + operator config [S]

```mermaid
sequenceDiagram
  participant CI as GeoComplyClientInternal
  participant M as GCRiskSentryManager
  participant I as GCRiskSentryInitializer
  participant BM as GCBootstrapLicenseManager
  participant CDN as GCBootstrapLicenseCDNLoader
  participant CM as GCRiskSentryConfigManager
  participant NL as GCRiskSentryConfigNetworkLoader
  CI->>M: restartWithOperatorLicenseData: (extract akey + host)
  M->>I: initializeViaInitializer / initializeWithCompletion:
  I->>I: cached license valid? → "loading common config only" else "full init"
  I->>BM: fetchAndDecryptLicenseWithCompletion:
  BM->>BM: loadCachedLicenseIfValid (TTL ios_rs_license_cache_ttl)
  BM->>CDN: loadLicenseWithRetry: (GET cdn.risksentry.prod.geocomply.com/bootstrap/v1)
  CDN->>CDN: loadFromPersistentCache {licenseString,expiryDate,cachedDate}
  CDN-->>BM: encrypted blob → GCBootstrapLicenseDecryptor → GCBootstrapLicense
  I->>CM: getCommonConfig… + getOperatorConfigWithBootstrapLicense:licenseData:
  CM->>CM: encrypt request (RSA pubkey from bootstrap, tag RS_CONFIG, platform "ios")
  CM->>NL: loadConfigWithURL:requestBody:jwtToken:timeout:retries:
  NL-->>CM: encrypted response → GCRiskSentryConfigDecryptor (AES-GCM) → parse
  CM-->>I: GCRiskSentryConfig (cached per akey, version, ios_rs_config_cache_ttl)
  I-->>M: license + config → startDataCollection + startSubmissionScheduler
```

### 4.1 Bootstrap license (CDN)

* **Endpoint**: `https://cdn.risksentry.prod.geocomply.com/bootstrap/v1` (plaintext in binary).
* `GCBootstrapLicenseCDNLoader.loadLicenseWithRetry:completion:` retries N times
  (*"[Loader] Attempt %ld/%ld"*, *"Failed after %ld attempts"*), coalescing concurrent callers
  (*"Already loading, queued completion"*).
* **Persistent cache**: dictionary `{licenseString, expiryDate, cachedDate}` keyed under
  `com.geocomply.bootstraplicense` (`loadFromPersistentCache`/`saveToPersistentCache:expiryDate:`),
  gated by TTL `ios_rs_license_cache_ttl` / `ios_rs_valid_cache_latest_license_time`.
* **Decrypt**: `GCBootstrapLicenseManager.loadCachedLicenseIfValid` → *"Found cached license …
  decrypting…"* → `GCBootstrapLicenseDecryptor` (dispatch queue `com.geocomply.bootstraplicense.decryptor`).
  The decrypt primitive is a C helper (see protocol.md); `sub_4f41ec` is only its NSError factory
  (domain `com.geocomply.bootstraplicense.decryptor`). TTL disabled → *"TTL caching disabled — skipping
  cold-start rehydration"* (always re-fetch).
* **`GCBootstrapLicense` fields** (from its `description`, architecture.md §6): `risksentry-config-url`,
  `risksentry-log-url`, `risksentry-config-timeout-s`, `risksentry-config-retries`, `public-key` (RSA,
  used to encrypt config/submission requests), `root-certs` (SSL pinning), `service-dke-version`,
  `jwt-expiry-timestamp`.

### 4.2 Operator / common config

* Two configs: **common** (operator-independent) and **operator** (per-akey). The initializer prefers a
  valid cache (*"✓ Using cached operator config (version: %@)"*) else fetches
  (*"No valid cache, fetching operator config from server…"*).
* **Request**: `GCRiskSentryConfigManager.fetchOperatorConfigWithAkey:configURL:completion:` builds a
  request (platform `"ios"`, tag `"RS_CONFIG"`, SDK + config-key set), then
  `GCRiskSentryConfigEncryptor` **RSA-encrypts** it with the bootstrap `public-key`
  (*"Encrypting operator config request"*, *"Request encrypted successfully"*). POST via
  `GCRiskSentryConfigNetworkLoader.loadConfigWithURL:requestBody:jwtToken:timeout:retries:` (queue
  `com.geocomply.risksentry.config.network`), timeout/retries from the bootstrap license.
* **Response**: AES-GCM-decrypted by `GCRiskSentryConfigDecryptor` (the IMP is a resolved-at-runtime
  `BR X8`; the AES-GCM primitive + key derivation are in protocol.md). The brief's "AES-GCM
  operator-config decrypt" is this step.
* **Parse → `GCRiskSentryConfig`** (`GCRiskSentryDataConfigParser`): yields the RiskSentry runtime
  config — all `ios_rs_*` keys (architecture.md §9): `ios_rs_enabled`, enabled data-type codes +
  `ios_rs_data_types_and_changes_checking_intervals`, submission/snapshot intervals + timeouts, network
  retries, `ios_rs_https_endpoints` (submission URL), `ios_rs_socket_endpoints`, `ios_rs_sntp_hosts`,
  `ios_rs_stun_hosts_latency`, `ios_rs_ping_servers`, log settings, and the JWT. Cached per akey +
  version (`ios_rs_config_cache_ttl`).
* **Disable path**: `GCRiskSentryManager.startDataCollection` reads `ios_rs_enabled`; if 0, it clears the
  cached operator config (*"RiskSentry disabled — cleared cached operator config for akey: %@"*) and
  stops (*"RiskSentry is disabled by configuration"*, error 9603). Missing akey/host → error 9600
  *"Invalid license data - missing akey or host"*.

### 4.3 Submission transport (`GCRiskSentryDataSubmitter`) [S]

`submitData:url:publicKeyPEM:jwtToken:timeout:retries:completion:`:
1. Serialize the `RiskSentryInnerRequest` protobuf (*"Serialized protobuf payload: %lu bytes"*).
2. Encrypt it (AES body + RSA-wrapped key with `publicKeyPEM`; primitive in protocol.md) →
   JSON envelope (*"Encrypting protobuf payload"*, *"Encrypted payload successfully - JSON size"*).
3. POST (queue `com.geocomply.risksentry.datasubmitter`) with headers
   `Content-Type: application/json`, `Accept`, `Authorization: Bearer <jwt>`, `x-client-request-id`.
4. **SSL pinning** against the bootstrap `root-certs` (*"SSL pinning enabled with %lu root certificates"*;
   no certs → *"Cannot perform SSL pinning"* and abort). Retries up to the configured cap.

---

## 5. Logging / telemetry and local storage

### 5.1 Log upload to `logger.geocomply.net`

* All operational logs go to `https://logger.geocomply.net/logs` with a `?type=…` selector and an
  `apikey: %@` header, POST JSON (architecture.md §10):
  * RiskSentry → `?type=risksentry` via **GCRiskSentryLogUploader** (`gYBwyzb7`), buffered by
    **GCRiskSentryLogger** (`vk5VVZSTT`, fields `created_date`, `error_recorded`); batching by
    `ios_rs_max_logs_records` / `ios_rs_min_submit_log_interval`; optional encryption
    `ios_rs_enable_logs_encryption`. Log files on disk via **GCRiskSentryLogFileManager** (`nMS6I9dn`,
    `rs_<name>.log`).
  * MyIP → `?type=myiplog`, beacon → `?type=beaconscanninglog`, latency → `?type=latencydata`, all via
    the generic **GCServiceLogUploader** (`jZxcC1OzOo4f`, reads `server_url`, builds `"%@/%@"` URL).
    MyIP/beacon call `saveLogToLoggerWithKey:logDate:` (`J48MorVVJXh`) to enqueue a record
    (*"%@ %@. Duration: %f"*). `ios_myip_log_exclude_errors` filters error-only logs.
* These are **operational/diagnostic** logs (request counts, timings, IP-change events), distinct from
  the encrypted RiskSentry feature payload sent to the RS endpoint.

### 5.2 Local storage / caching

| store | class | contents |
|---|---|---|
| NSUserDefaults | **GCDataStorage** (`iKOrTElh`) | cached operator config per akey (`u7CmsT79` set / `wUWU8LQsl9TV` clear-common), config version + TTLs, MyIP timestamps `Start_my_ip_at` / `Last_successful_myip_request_at` |
| persistent cache | **GCBootstrapLicenseCacheEntry** (`inykl61dcAY`) | `{licenseString, expiryDate, cachedDate}` under `com.geocomply.bootstraplicense` |
| Keychain | **GCKeychain** (`G9ShDfkMg`) + **GCKeychainStore** (`xsBL_zvB`) | generic `kSecClassGenericPassword` get/set wrapper (`service`, `label`, `data`) |
| Keychain / iCloud-KVS ids | **GCKeychainIdentifiers** (`pq9aGJi2ARPd`) | device-UUID identifiers used by the DeviceUUID feature: `ikc_dev_uuid`, `ikc_objc`, `ikc_uuid`, `gc_kc_generated_uuid`, `gc_kc_generated_dev_uuid` |
| files | **GCLatencyFileStorage** (`JZJ6YYnaZxzC`) | latency product data cached as files (`ios_cache_clear_latency_mode`) |

---

## 6. Ancillary services (client-proxy fan-out)

`GCClientProxy` pushes the license to each of these alongside `GeoComplyClientInternal`
(`setLicense:` = `setYYffTBBE:`). Each independently bootstraps its own config "from BO"
(back-office) and logs to `logger.geocomply.net`.

### 6.1 MyIP service — `GCMyIPService` (`t_uZEvS6x`) [S]

* **Purpose**: a lightweight public-IP watcher/heartbeat. Public API: `startMyIpServiceWithSuccess:failure:`,
  `stopMyIpService`, `isMyIpServiceRunning`, `ackMyIpSuccess`.
* **Flow**: `startMyIpService` → `loadConfigurationFromBOWithLicense:retryTimes:completion:` (config:
  `myip` host, `timeout`, `ping` interval `ios_myip_ping_interval`) → `startPingTimerWithPingInterval:`
  → `loadMyIpAddress` on each tick → `handleCloudResponse:withConfiguration:`.
* **What it collects**: the device's current public IP; on change, `notifyIPChangeInfo:`
  (*"lastIPAddress:%@ -> currentIPAddress:%@ duration:%.0f"*, keys `ip_change`, `error_ts`). Also
  `addNetworkLogs` gathers `SSID`, `BSSID`, local IP, connection type. Persists `Start_my_ip_at` and
  `Last_successful_myip_request_at`. Honours foreground/background (`shouldLoadIPWhenEnterForeground`).
* **Cross-feed**: on IP change it posts `gc_ios_collect_data_for_events_notification`
  (`event_name=ip_change`) — i.e. an IP change can trigger a RiskSentry/latency recollection.
* **Endpoint / payload**: logs to `logger.geocomply.net/logs?type=myiplog` (JSON:
  `isMyIpRunning`, `requestNumber`, license, IP-change info, durations, error ts).
* Errors use `GCMyIpError` / `GCMyIpErrorFactory` (`hIBftSe2m7`).

### 6.2 Nearby beacon scanner — `GCNearbyBeaconScanner` (`GrYXg18rTNq`) [S]

* **Purpose**: iBeacon ranging (public beacon API: `startBeaconUpdatingWithDelegate:`,
  `stopBeaconUpdating`, `isBeaconUpdating`). Uses CoreLocation beacon ranging + `GCBluetoothManager`
  (`eiHS5Hr0EF`).
* **Flow**: `startBeaconUpdatingWithDelegate:` → `retrieveLicenseDataWithError:` +
  `retrieveConfigDataWithCompletion:` (config from cache/BO) → `triggerBeaconUpdatingWithConfigs:` →
  `checkScanningConditions` (location permission + Bluetooth status) →
  `handleScanningBeaconsWithConfig:beaconScanningResultCompletion:`.
* **What it collects**: beacons matching configured UUIDs (`ios_ibeacon_uuid_list`,
  `ios_beacon_scanning_*`) via `locationManager:didRangeBeacons:satisfyingConstraint:`; records beacon
  events (ranged UUID/major/minor/proximity/RSSI) up to `ios_beacons_max_cached_number`. Rejects data
  outside the active scanning window (*"Refuse data due to not correct scanning status"*). Delivers to
  the host beacon delegate (`didFindBeacons:` / `didNotFindBeacon`).
* **Endpoint / payload**: logs to `logger.geocomply.net/logs?type=beaconscanninglog`
  (continuous-scan log model `GCBeaconContinuousScanLog` `CnLPkYAj_`).

### 6.3 Latency-based detector — `GCLatencyBasedDetector` (`mjLgs4juSWO`) + `GCLatencyCollector` (`WbJlP_oLGXn1`) [S]

* **Purpose**: standalone network-latency product (shares RiskSentry's latency collection machinery but
  submits independently). Disabled on app extensions (*"running on extension, the feature is disable"*).
* **Flow**: `retrieveLicenseDataWithError:` + `loadConfigurationFromBOWithLicense:retryTimes:completion:`
  → `subscribeNotificationForCollectingData` (listens on `gc_ios_collect_data_for_events_notification`)
  → `starCollectingAndSubmitLatencyDataWithCompletion:`. The collector
  (`collectLatencyDataWithConfig:withCompletion:`) runs one session at a time, prioritising the
  in-flight one (*"A latency collector is running a session … cancel the new one"*), per
  `ios_latency_collect_parallel_mode`.
* **What it collects**: latency data types from `ios_collect_latency_data_types` /
  `ios_rs_collect_latency_data_types` (ping / STUN / socket RTT), cached to `GCLatencyFileStorage`
  (`ios_latency_data_submission_mode`, `ios_cache_clear_latency_mode`, `ios_limited_length_latency_data`).
* **Endpoint / payload**: logs/submits to `logger.geocomply.net/logs?type=latencydata`. Errors via
  `GCLatencyErrorFactory` (`GOj3PGrCY`).

---

## 7. Open items / low-confidence

* `GCRiskSentryConfigDecryptor.iLYEd4zbyf` resolves to an unrecovered `BR X8` (one of the ~201
  remaining dynamic branches); AES-GCM mode/key-derivation is taken on faith from the brief + protocol.md
  rather than decompiled here. [E/G]
* Code 11 is claimed by both `GCRSConnectedWifiFeature` and `GCRSWifiFeature`; the factory builds
  ConnectedWifi, so `GCRSWifiFeature`→`WifiApsData` is likely a legacy/geo-pipeline path. [G]
* `LocationIntegrityScan`, `LocationHistory`, `ScreenInfo`, `GeneralInfo`, `CommonFields` are
  `RiskSentryInnerRequest` fields with no standalone RiskSentry collector — merged from the geolocation
  pipeline (pipeline.md); their exact producers are out of this subsystem's scope. [G]
* static-vs-delta column is behaviour/name-inferred except where `hasDataChangedComparedTo:` is
  implemented; the server's `GCRiskSentryDataTypeConfig` is authoritative at runtime. [G]

## 8. Files

* `re/geo/risksentry.md` — this document.
* `re/geo/risksentry_apply.py` — proposed IDB class renames + per-method comments documenting data-type
  codes, protobuf messages, and collected signals (not run on the real DB).
