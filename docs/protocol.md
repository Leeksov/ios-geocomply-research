# GeoComplySDK — crypto, packet protection and network protocol

Binary: `samples/geo/GeoComplySDK` (iOS arm64, iXGuard). Analysis on the de-flattened copy
`GeoComplySDK_deflat.i64` (private copies only). Confidence: **[S]** static/decompiled,
**[E]** emulated (Unicorn, bit-exact), **[G]** inference.

Deliverables

| File | Content |
|---|---|
| `re/geo/protocol.md` | this document |
| `re/geo/proto/risksentry.proto` | RiskSentry protobuf schema (41 messages, all fields) |
| `re/geo/protocol_apply.py` | IDAPython: 2.6k method/class names, crypto comments, decrypted-string comments |
| `re/geo/keys/` | `static_keys.json`, `README.md` (embedded keys + usage) |
| `re/geo/protocol_tools/geo_crypto.py` | reference implementation of V1/V2 packet, RiskSentry wrapper |
| `re/geo/protocol_tools/kdf.py` | the three seed→AES-key KDFs (emulation-verified) |
| `re/geo/protocol_tools/geo_strdec.py` | static decryption of the iXGuard selector/string pools (6 579 strings) |
| `re/geo/protocol_tools/geo_decrypted_strings.json` | addr → decrypted string (incl. 7 from `re/decrypt_strings.py`) |
| `re/geo/protocol_tools/gpb_from_asm.py`, `gen_proto.py`, `gpb_descriptors.json` | GPB descriptor recovery |
| `re/geo/protocol_tools/arr_idx_keys.py` | rebuilds the `{arr,idx}` split static keys |
| `re/geo/protocol_tools/objc_emu.py`, `api_slots.py` | ObjC-lite Unicorn harness; call-hiding table resolver |
| `re/geo/protocol_tools/clean.py` | Hex-Rays post-processor (drops lazy-decrypt boilerplate, annotates selectors) |

---------------------------------------------------------------------------------------------------

## 1. Obfuscation layers that matter here

1. **Encrypted selector / C-string pools.** Every `sel_registerName(&blob)` points into one of
   ~780 `__data` blobs that are decrypted once, under a spin-lock + flag, by one of six routines
   (`sub_2EC048`, `sub_4643AC` = RC4, `sub_5EA23C`, `sub_4854AC`, `sub_40A6FC`, `sub_2A3294`;
   args `(buf, len, key[, keylen])`). `geo_strdec.py` finds all 18 800 call sites, back-slices the
   constant args with Capstone and runs the routine in Unicorn → **6 579 strings** [E].
   (`re/geo_strings.json` reports "encryption none-found" because these live in `__data`.)
2. **Renamed ObjC classes/selectors.** 52 classes are mapped back via the `__func__` strings of
   their own log calls (e.g. `pcJR1sfDZ` = `GCGeoPacketProcessor`); others named by role below.
3. **Call-hiding table** (same scheme as MVG `api_table.md`): `T = off_8AA888()`, first call
   `sub_3766AC` builds `T = 0x8B1EC0` (136-qword banks) and fills 34 slots with
   `dlsym(RTLD_DEFAULT, …)`: **`CCCrypt`, `SecKeyCreateEncryptedData`, `SecKeyCreateDecryptedData`,
   `SecKeyIsAlgorithmSupported`, `SecKeyGetBlockSize`, `SecKeyCopyPublicKey`**, `malloc`, `free`,
   `objc_msgSend`, … — i.e. the RSA calls never appear as imports. Site: `target = *(T + 0x440·(c1−k) + 8·(c2−k)) + K`.
   `api_slots.py` resolves them [E]:

   | wrapper (obf) | slot | target |
   |---|---|---|
   | `-[jvgwQf4WZgyT hzJAVEQh2t]` (RSA encrypt for geo V2) | 115 | `sub_A3F54` |
   | `-[jvgwQf4WZgyT wNi2PvuX]` | 128 | `sub_382378` |
   | `-[S3Yq9Q0omE tsvLmTWFjyd8]` (bootstrap-license decrypt) | 75 | `sub_58D5B0` |
   | `-[S3Yq9Q0omE PgvtYyyS]` | 111 | `sub_1B5A00` |
   | `+[IkQvF3oLK wyxFrY5o]` | 75 | `sub_58D5B0` |
   | `+[IkQvF3oLK CMQhG_bXgelF]` | 113 | `sub_660A7C` |
4. **Merged "VM dispatchers".** `sub_A3F54` (81 k lines), `sub_1B5A00`, `sub_58D5B0`, `sub_382378`,
   `sub_5FFFCC` (packet XML serializer) are giant residual state machines (jump table at
   `0x1BFCC4` has ≥928 cases) into which iXGuard merged *all* RiskSentry encryptor/decryptor
   methods, the RSA helper and the license decryptor; wrappers pass a case selector (`(fn)(1)`,
   `(fn)(2)`). mvgdeob did not unflatten them; their behaviour below is reconstructed from the
   strings/imports they reference plus the un-merged geo-packet code that calls the same helpers.

## 2. Component map

| obf class | role (orig name where known) | evidence |
|---|---|---|
| `dcEs18oyiwkR` | GCPackageSubmissionOperation (`buildSubmitPacket` `-vk5yTy66q9`, `postGeoPacket` `-mNYSYDLds`) | `__func__` [S] |
| `pcJR1sfDZ` | **GCGeoPacketProcessor** (`postPacketV1` `-jCwpQTw16`, `postPacketV2` `-ucjNJCY0`, `tryToParseToDict…` `-r2JVZLVccGRy`, `fallBackToFlow1…` `-d2J0tCqYIRLR`) | [S] |
| `gCHo20Xj` | GCPackageDataService = packet *protector*: `-PHFBpnCHgSz` build, `-khvZe22RdN` V2, `-KJtSpOsid2q` V1, `-gG5t7Q3sy` XML, `-eA7g9p2a` HMAC, `-cts1nrsG` response XML parser | arg name `packageDataService:` [S] |
| `QVECqYKbzkmJ` | GCGeoPacketRequestData: `t7F5qORxdV0s` body, `v6prBhUk` HMAC, `db5uAsCIPAiX` AES key, `s4gzer6kY` trace-id, `jmx9VNVi0` trace-id 2 | [S] |
| `xQhEJpmr91` | GCGeoPacketResponse (`isSuspicious`, `mH8EeVddS`…) | [G] |
| `MvGq98WUPp9` | GCGeoPacket model (`akey`, `userId`, `userSessionID`, `customFields`, `deviceInfo`, `generalInfo`, `reasonCode`, `hashValue`, `yJ5pbO2yURy` HMAC key, `hzJtPVcaB` trace-id 2 …) | ivars [S] |
| `PawT42GK6C` | packet hash calculator: `hashValue = hex(HMAC-SHA256(key=HPWH_wu8dek, msg=EjHoE3E_A))` | [S] |
| `kdimYiB6` | GCHVGenerator (`"HVGenerator is changed!"`) | [S] |
| `ZOt01iQCpTT7` | GCCrypto — AES-256-CBC/PKCS7 via `CCCrypt` (`VdpHMuKS` enc→b64, `iDIivRfNc29z` b64→dec, `w4yEtibP` V1 enc, `qfWN8LVzrRGa` V1 dec) | [S] |
| `CAARzexzHmLX` / `SmXatAfJ` / `JIN4kff0i` | KDF `algo_ver` **2** / **2.1** / **3.0** (`-oTA0onYJ`) | [E] |
| `bdJs3Ox3i` | random: `SecRandomCopyBytes(kSecRandomDefault, n)` | [S] |
| `a3IVB64zAQH` | encoder: hex enc/dec, base64 enc/dec, `MD5(str)` as `xx:xx:…` | [S] |
| `jvgwQf4WZgyT` | RSA encrypt → base64 (via call table) | [S]/[E] |
| `ZZAXERknlw7N` | RSA key helper: PEM → `SecKeyCreateWithData` (public/private), static key parts | [S] |
| `IkQvF3oLK` | crypto bridge: base64-with-CRLF (`sub_425C`), base64 decode (`sub_2D79E0`), hidden calls | [S] |
| `f2q2Ovu8` | `+KIz8wDI88`: base64(HMAC-SHA256(key, msg)) | [S] |
| `x15RL8wm9` | API client: engine POST `-uUSdVh_Rx9g`, URL `-TAweynk8hJnx`, boundary `-F5KWENy61` | [S] |
| `glrfdjyp` | HTTP request description → `YLgAP5nbc` = **GCHttpTask** | [S] |
| `nu5lPvPr` | service locator (`+dziqDq2Z` shared): random, encoder, KDF v2 (`kA5Szmn6`), KDF v2.1 (`uTK1AUXM`), archiver… | [S] |
| `FvAr6SFVlXME` | Swift `GCAESGCM` (CryptoKit `SymmetricKey(size:.bits256)`, `AES.GCM.Nonce()`), domain `com.geocomply.aesgcm` | [S] |
| `S3Yq9Q0omE` | GCBootstrapLicenseDecryptor (domain `com.geocomply.bootstraplicense.decryptor`) | [S] |
| `trcmiIPazSw` | GCBootstrapLicense (configURL, logURL, timeout, retries, dkeVersion, jwtExpiry, rootCerts, public-key) | [S] |
| `qhXuw2ND3y6` / `YPrZy1qOriTX` / `PkOIwo9PJu` | GCRiskSentryDataSubmitter / ConfigNetworkLoader / DataPool | `__func__` [S] |

Full list: `protocol_apply.py` (METHODS).

## 3. Crypto primitives used

| Primitive | API | Where |
|---|---|---|
| AES-256-CBC, PKCS7 | `CCCrypt` (3 direct call sites in GCCrypto + 1 via call table) | geo packet V1/V2, responses, latency data |
| AES-256-GCM, 12-B nonce, 16-B tag | CryptoKit (`AES.GCM`, Swift class `GCAESGCM`) | RiskSentry requests/responses, bootstrap license |
| RSA-OAEP-SHA1 | `SecKeyCreateEncryptedData` (dlsym'd) + `kSecKeyAlgorithmRSAEncryptionOAEPSHA1` | `enc_rs` (seed wrap) |
| RSA key import | `SecKeyCreateWithData` (`kSecAttrKeyTypeRSA`, PEM stripped) | `ZZAXERknlw7N` |
| HMAC-SHA256 | `CCHmac(kCCHmacAlgSHA256)` ×4 | packet HMAC (`&h=`), packet `hashValue`, boundary auth, words hashing |
| MD5 | `CC_MD5` | `pubkey_md5` (MD5 of the PEM string, colon hex) |
| SHA-256 | `CC_SHA256` (5 sites) | hashing / HV [G] |
| ECDSA P-256 / ECIES | `SecKeyCreateRandomKey`, `SecKeyCreateSignature(kSecKeyAlgorithmECDSASignatureMessageX962SHA256)`, `kSecKeyAlgorithmECIES…AESGCM`, Secure Enclave attrs | device key / App Attest / keychain integrity (separate topic) |
| CSPRNG | `SecRandomCopyBytes`, `arc4random*` | seeds, IVs, nonces |
| Seed→key KDF | own code (`kdf.py`) | V2 + RiskSentry + bootstrap license |

### 3.1 KDFs (`algo_ver`) [E]

Seed = 214 random bytes (`H0LXPJNBa8p:214`). The seed is expanded to 256 bytes `E`, split into
eight 32-byte blocks `B0..B7` and folded to the 32-byte AES key:

| algo_ver | class | expansion `E[n]`, n ≥ len | fold |
|---|---|---|---|
| `2` (NSNumber int) | `CAARzexzHmLX` | `seed[(x·x) mod 214]`, x = n−213 | `B0⊕B1⊕…⊕B7` |
| `2.1` (NSNumber double) | `SmXatAfJ` | `seed[(x³) mod 214]` | `(B3∨B1∨B5∨B7) ⊕ B0⊕B2⊕B4⊕B6` |
| `3.0` (versionString `"3.0"`) | `JIN4kff0i` | (seed ≥ 192, first 192 used) `seed[(((n−190)(n−188)(n−184)) >> 6 mod 2¹⁶) mod 192]` | `¬(B1⊕B3⊕B5⊕(B2∨B0∨B4∨B6)⊕B7)` |

Verified on 20 random seeds against the original methods run in Unicorn (`objc_emu.py`).
Geo V2 accepts only `2` / `2.1` (config flag `ih8jEEac` selects 2.1); `3.0` is not instantiated by
the geo path → most likely the RiskSentry/bootstrap KDF ("Unsupported KDF version: %@") [G].

## 4. Geo packet (engine) protocol

### 4.1 Build (`-[GCPackageSubmissionOperation buildSubmitPacket]` 0x6dda9c) [S]

Creates `MvGq98WUPp9` (packet), fills session id, user, reason code, custom fields, device/general
info, HV (`GCHVGenerator`), `hashValue` (`PawT42GK6C` HMAC), location history, etc.
`postGeoPacket` (0x40dd28) then calls `-[gCHo20Xj PHFBpnCHgSz]` with the processor's crypto object,
the packet, `retransmissionsCount`, `varsPool` and the two `{arr,idx}` key/IV part lists.

Serialization: `-[gCHo20Xj gG5t7Q3sy]` (body in VM dispatcher `sub_5FFFCC`) emits **XML** (`Content-Type:
application/xml`) containing the placeholder `PACKET_RETRY_TEMPLATE`, later replaced by the
retransmission counter. Tag/attribute vocabulary referenced by the serializer (excerpt):
`lat lon acc alt speed course floor vertical_accuracy speed_accuracy course_accuracy date
isSimulatedBySoftware isProducedByAccessory ellipsoidalAltitude location_history invalid_locations
wifi converted_wifi BSSID SSID bssid ssid ping_datas pub_ip my_ip cell_ip pub_ips host_certs
invalid_certs proxy_settings vpn_connection vpn_settings nw_path interface_addresses gateways
dns_servers jailbreak installed_apps installed_tweaks lib_path dlib_info app_attest attestation
assertion key_id hw_info battery audio_session windows diagnostics boundary safe_zone hv change
ub_id_token rtp_list rtk_list http_metric engine_roundtrip geolocation_roundtrip session_id
suspicious_events learned objc_words <latencies>…</latencies>`.

### 4.2 Protection — flow selection [S]

`-[GCGeoPacketProcessor R2ZrbcYUkD]`: `varsPool.Ogvi1ySWs` (protected-flow enabled) → **V2**
(`postPacketV2`) else **V1**. In `PHFBpnCHgSz` a failed V2 build records a fallback reason
(`FALLBACK_AES_KEY_GENERATION_ERROR`, `FALLBACK_CANNOT_CREATE_AES_ENCRYPTED_REQUEST`,
`FALLBACK_REQUEST_DECRYPTION_ERROR`, `FALLBACK_RESPONSE_DECRYPTION_ERROR`, error domain
`EncryptData`, `step N.M of encrypt data`) into `varsPool[31]` and builds V1 instead.

### 4.3 V2 request (`-[gCHo20Xj khvZe22RdN]` 0x369c5c) [S]

```
pem   = varsPool.dL2z4Czf                       # server_pub_key from license/config XML
seed  = SecRandomCopyBytes(214)                 # step 3 (len must be 214)
key   = KDF[algo_ver](seed)                     # step 5 (32 B), algo_ver 2 or 2.1
iv    = SecRandomCopyBytes(16)                  # step 6, enc_iv = hex(iv) (32 chars)
xml   = serialize(packet).replace("PACKET_RETRY_TEMPLATE", str(retransmissions))
body  = JSON {
  "enc_rs"    : base64(RSA_OAEP_SHA1(pem, seed)),       # step 4
  "enc_req"   : base64(AES-256-CBC-PKCS7(key, iv, utf8(xml))),
  "enc_iv"    : hex(iv),                    # [G] encoder selector = hex (length checked == 32)
  "algo_ver"  : 2 | 2.1,
  "pubkey_md5": "aa:bb:…"  (MD5 of the PEM string) # [G] encoder selector = md5ColonFingerprint
}
request.aesKey = key   (kept to decrypt the response)
request.hmac   = hex(HMAC-SHA256(key=packet.yJ5pbO2yURy, msg=xml))   if config gijKJMxhWfl8
```

### 4.4 V1 request (`-[gCHo20Xj KJtSpOsid2q]` 0x49a760) [S]

`body = base64_CRLF64(AES-256-CBC-PKCS7(key = "4rf5KyEjw8cjdisnGieJIUhjjhj5f6z\0",
iv = "gd74jRE90vVD351R", utf8(xml)))` (base64 with `\r\n` every 64 chars, `sub_425C`); same HMAC.

### 4.5 Packet/request layout

| Field | V1 | V2 | Notes |
|---|---|---|---|
| HTTP method / CT | POST, `application/xml` | POST, `application/xml` (body is JSON!) | `-[x15RL8wm9 uUSdVh_Rx9g]` |
| URL | `engine_url` + `?s=1&encrypted=1&plain=0&detectip={0,1}` (`&…` if query exists) | same | `-TAweynk8hJnx` |
| URL HMAC | `&h=<hex HMAC-SHA256>` when HMAC enabled (error 1400 "Require hmac for calling api." if missing) | same | |
| Body | base64(AES-CBC(static key)) | JSON `{enc_rs, enc_req, enc_iv, algo_ver, pubkey_md5}` | |
| `Content-Length` | yes | yes | |
| `Authorization` | `Bearer <license token rV_fM3uMM>` if config `DRudKL0_2` | same | |
| `X-Trace-Req-ID` | `packet.hashValue` if config `kXrRTZz4` | same | `-nplv8GzVgW` |
| `X-Trace-Req-ID2` | `packet.hzJtPVcaB` if config `hFCQowLNYhe == 2` | same | |
| timeout | config `jO2ZGQeo6qPO` (s) | same | |
| TLS | anchors = license `rootCerts` | same | §7 |

### 4.6 Response [S]

* V2: JSON `{"enc_res": base64, "enc_iv": hex}` → AES-256-CBC with `request.aesKey`
  (`tryToParseToDictFromData:aesKeyData:`) → XML. On any failure ("Try to decrypt response by the
  old way V1") the body is decrypted with the V1 static key and handed to
  `fallBackToFlow1WithUnprotected_packet:…` ("Fallback to v1 because failed to decrypt response").
* V1: base64 → AES-256-CBC (static key) → XML.
* XML elements parsed (`gCHo20Xj` NSXMLParser delegate): `geolocation_data`, `error_code`,
  `error_message`, `geolocate_in`, `buffer_time`, `retry_time`, `collect_log`, `config_ver`,
  `ios_adaptive_config_level` (`name`, `validity_duration`), `safe_zone`, `local_safe_zone`, `ban`,
  `bluetooth_message`. Empty body → error 603 "An empty response received.".
* Retries: `retransmissionsCount` from varsPool[21]+1 (`AT_SUBMIT_TIME=%ld`), substituted into the
  XML; `retryPostGeoPacketWithFallBackInfo:cloudResponse:`, `retryPostingPackageWithCloudResponse:`
  ("Retrying send a generated GeoPacket to the GeoEngine"); hard limits
  `TOO_LONG_FROM_GEOLOCATION_END` / `TOO_LONG_FROM_REQUEST_START_TO_END`.

## 5. RiskSentry protocol

### 5.1 Bootstrap license [S]/[G]

`GET https://cdn.risksentry.prod.geocomply.com/bootstrap/v1` (`GCBootstrapLicenseCDNLoader`,
persistent cache with expiry). Decrypted by `-[S3Yq9Q0omE gEcmVismka:error:]` → VM `sub_58D5B0`.
From its error strings the container is self-keyed: big-endian u32 length fields
(`-sGDYvtUM6b` = `bswap32`) for *version* ("Missing version length field") and *seed*
("Missing seed length field", "Failed to decode base64-encoded seed", "Unsupported KDF version"),
then *nonce*, *ciphertext* ("Missing ciphertext length field"), *tag* ("Missing tag data",
"Unexpected trailing data"), AES-GCM with `KDF[version](seed)`. **No secret is involved** — the
license is only obfuscated [G: exact field order; parser sketch in `geo_crypto.parse_bootstrap_license`].
Result `GCBootstrapLicense`: `configURL`, `logURL`, `timeout`, `retries`, `dkeVersion`, `jwtExpiry`,
`rootCerts` (TLS anchors), `public-key` (RSA PEM for `enc_rs`), JWT.

### 5.2 Config fetch [S]

`-[GCRiskSentryConfigNetworkLoader loadConfigWithURL:requestBody:jwtToken:timeout:retries:attemptNumber:]`
POST `configURL` (`risksentry-config-url`), headers `Content-Type: application/json`,
`Accept: application/json`, `Authorization: Bearer <jwt>`, `x-client-request-id`; anchors = license
rootCerts. Request plaintext (`encryptOperatorConfigRequestWithSDKVersion:solution:configKeys:akey:
configURL:applicationId:applicationVersion:publicKeyPEM:`) = JSON `{sdk_version, solution, configs,
akey, config_url, application_id, application_version}` wrapped like §5.3. Response decrypted by
`decryptConfigFromJSON:aesKey:` → `{version, configs{…}}` (configs with `error_code` skipped).
Operator config is keyed by `akey` (`X-Operator-Akey` used by the boundary API).

### 5.3 Data submission [S]

`GCRiskSentryDataPool -generateFullPayload` (all stored features) / `-generateDeltaPayloadWithConfigs:`
(features changed since last commit, `areFeaturesEqual:previous:typeConfig:`) → `RiskSentryInnerRequest`
(`reqId`, `generalInfo.timestamp = now·1000`) → `data()`. Encryption
(`encryptDataSubmissionWithProtobuf:publicKeyPEM:error:`, VM `sub_1B5A00`):

```
seed = random ("Gen rs", "rs: %lu bytes"); key = KDF(seed) (32 B, "AES key derived")
nonce = AES.GCM.Nonce() (12 B); (ct, tag) = AES-256-GCM(key, nonce, protobuf)
JSON { "enc_req": b64(ct), "enc_rs": b64(RSA-OAEP-SHA1(pubkey, seed)), "nonce": b64,
       "tag": b64, "algo_ver": …, "pubkey_md5": … }
```

`-[GCRiskSentryDataSubmitter sendEncryptedJSON:url:jwtToken:requestId:timeout:retries:attemptNumber:aesKey:]`
POSTs it (same headers as 5.2, `x-client-request-id = reqId`, "Maximum retry attempts exceeded",
JWT refresh on expiry `handleJWTExpired`). Response JSON `{enc_res, nonce, tag}` →
AES-GCM with the same key → `RiskSentryInnerResponse {res_id, is_suspicious, should_reload_config,
solution}`. Scheduling: `GCRiskSentryDataSubmissionScheduler` (first-submission timer, interval
timers, single delta submissions); SSL-pinning failure stops RiskSentry entirely.

### 5.4 Protobuf schema

`proto/risksentry.proto` — recovered from protobuf-objc 4.x (`runtime 40311`) `GPBMessageFieldDescription`
tables (`gpb_from_asm.py`): exact numbers, types, repeated-ness, nesting; 41 messages, no enums.
Top level `RiskSentryInnerRequest` fields: `session_id 1, req_id 2, akey 3, user_id 4, config_url 5,
config_version 6, timestamp 7, solution 8, operator_id 9, general_info 10, latency_data 11, ntp_data 12,
location_history 13, interaction_data 14, screen_info 15, browser_data 16 (NetworkInfo),
learned_words 17, file_system_info 18, encryption_info 19, location_integrity_scan 20,
wifi_aps_data 21, connected_wifi_data 22, rs_metric 23`. `LatencyData` carries
`HttpMetrics`, `StunMetrics`, `WebSocketMetrics`, `PingMetrics` (each `{metrics CommonFields,…}`).

## 6. Other channels

| Channel | Endpoint / config | Auth / format |
|---|---|---|
| Boundary (geofence) API | `ios_215_boundary_data_url` + `?hash=<hash>` | GET; `Accept/Content-Type: application/json`, `X-Env-Id`, `X-Timestamp` (unix s), `X-Operator-Akey`, `Authorization: base64(HMAC-SHA256(key=boundary_api_secret_key, "hash:ts:env:akey"))` (`-[x15RL8wm9 F5KWENy61]`) |
| Logger | `https://logger.geocomply.net/logs` `?type=latencydata|myiplog|beaconscanninglog|risksentry`, `log_endpoint`, `risksentry-log-url` | latency data AES-CBC with latency static key [G]; `ios_enable_logs_encryption` |
| My-IP | `myip_url`, `ios_myip_ping_interval`, `&encrypted=1&plain=0&detectip=` | GCMyIPService |
| Latency probes | HTTPS `ios_https_endpoints`/`ios_rs_https_endpoints`; WebSocket `ios_socket_endpoints` (`wss://%@`, `NSURLSessionWebSocketTask`); ICMP ping `ios_ping_servers`/`ios_ping_domains` (`socket/sendto/recvfrom`); STUN `ios_stun_hosts`; SNTP `ios_sntp_hosts`; reachability probes `https://www.google.com`, `https://www.apple.com`, `…/favicon.ico` | results → `LatencyData` protobuf / `<latencies>` XML |
| App Attest | `ios_app_attest_challenge_url`, `ios_app_attest_verify_url` | DCAppAttest (`attestKey:clientDataHash:`) |
| CDN license | `https://cdn.risksentry.prod.geocomply.com/bootstrap/v1` | §5.1 |

## 7. TLS / certificate pinning [S]

* Engine & generic: `-[GCHttpTask shouldTrustProtectionSpace:]` (0x6a9090) and
  `-[GCAuthChallengeDetector …]` (0x370a50): `SecCertificateCreateWithData` for each DER in the
  task's root list (`vSNqwqpFGC`, filled from the license), `SecTrustSetAnchorCertificates`,
  `SecTrustEvaluateWithError` → anchor pinning (only the license-supplied roots are trusted).
  Failures logged as `FAIL_TRUST_C_E_R_T` / `FAILED_C_E_R_T` / `INVALID_C_E_R_T`.
* `parseCertificatesForProtectionSpace:` copies the server chain (`SecTrustCopyCertificateChain`)
  into HTTP metrics (`host_certs`, `invalid_certs`, `kGCMatchedHttpCAPairKey`) — the chain itself is
  reported to the server (MITM detection).
* RiskSentry submitter/config loader refuse to connect without roots ("Cannot perform SSL pinning -
  No root certificates available").
* **No certificate or public key is embedded** in the binary.

## 8. Keys

See `keys/README.md`. Embedded: V1 packet AES key/IV, latency AES key/IV, words HMAC key.
License/config-provided: server RSA key, pinning roots, packet HMAC key, boundary secret, JWT.

## 9. Sequence

```mermaid
sequenceDiagram
    participant App as GeoComplySDK
    participant CDN as cdn.risksentry…/bootstrap/v1
    participant RS as RiskSentry (configURL / submit)
    participant Eng as GeoEngine (engine_url)
    participant Bnd as Boundary API
    App->>CDN: GET bootstrap license
    CDN-->>App: blob [ver|seed|nonce|ct|tag] → AES-GCM(KDF(seed)) → configURL, JWT, public-key, rootCerts
    App->>RS: POST config (Bearer JWT, x-client-request-id) {enc_req,enc_rs,nonce,tag,algo_ver,pubkey_md5}
    RS-->>App: {enc_res,nonce,tag} → AES-GCM → {version, configs}
    loop scheduler (full / delta)
        App->>RS: POST RiskSentryInnerRequest (AES-GCM + RSA-OAEP seed)
        RS-->>App: RiskSentryInnerResponse (is_suspicious, should_reload_config)
    end
    Note over App: geolocation: buildSubmitPacket → XML
    alt protected flow (V2)
        App->>Eng: POST ?s=1&encrypted=1&plain=0&detectip=d&h=HMAC  JSON{enc_rs,enc_req,enc_iv,algo_ver,pubkey_md5}
        Eng-->>App: JSON{enc_res,enc_iv} → AES-CBC(per-request key) → XML
    else V1 / fallback
        App->>Eng: POST base64(AES-CBC(static key, XML))
        Eng-->>App: base64(AES-CBC(static key, XML))
    end
    App->>Bnd: GET ?hash= (X-Env-Id, X-Timestamp, X-Operator-Akey, Authorization=HMAC)
    Bnd-->>App: polygons / areas / points
```

## 10. Open points

* RiskSentry `algo_ver` value and exact base64/JSON field encodings live inside the unflattened VM
  dispatchers (`sub_1B5A00`, `sub_A3F54`, `sub_58D5B0`); strings fix the field set, not the order.
  A Frida hook on `SecKeyCreateEncryptedData` / CryptoKit seal would confirm in one run.
* Bootstrap container field order ([G]).
* `packet.yJ5pbO2yURy` (HMAC key) and `HPWH_wu8dek`/`EjHoE3E_A` (hashValue) sources are set via
  ivar writes in the VM serializer; likely license `apikey`/secret.
* XML root/element nesting of the geo packet (serializer is VM-merged); only vocabulary recovered.
