# GeoComplySDK — geolocation submit + response path (completion)

Target: `samples/geo/GeoComplySDK_deflat2` (iOS arm64, iXGuard, CFF removed; VAs == file offsets,
identical across `GeoComplySDK` / `_deflat` / `_deflat2`). Finishes the submit + response path that
`pipeline.md` left disasm-only/partial. Confidence: **[S]** decompiled, **[E]** emulated, **[G]** inference.
Selectors resolved from `geo_decrypted_strings.json` (iXGuard pool); obf names kept where no English
name is known. All functions below were decompiled whole (none required capstone carving — the
giant XML serializer `gG5t7Q3sy` is the only Hex-Rays-crashing function and is not on this path).

Companion: `re/geo/response_apply.py` (proposed IDA names/comments; **not run** on the real DB).

---

## 0. End-to-end map (submit → engine → response → verdict)

```
GCPackageSubmissionOperation
  -[dcEs18oyiwkR mNYSYDLds]  postGeoPacket            0x40dd28
     ├─ expiry guard #2  varsPool.w8Zqagz0R1_B  → TOO_LONG_FROM_GEOLOCATION_END
     ├─ processor = [factory Xiq6lF3E:(varsPool,packet,n7R8ynCT,retries,self)]   (es5BSF0gKo=retries)
     ├─ log AT_SUBMIT_TIME=%ld (slot21+1), AT_START_SUBMIT, FallbackInfo…, <DB_LG_TEST>…
     ├─ reqData = [protector PHFBpnCHgSz:(crypto,packet,retries,varsPool,zxNM3UE9,N6cOJQlp)]  (build+encrypt, §protocol)
     ├─ expiry guard #3  varsPool.hTSMNtBamOS → TOO_LONG_FROM_REQUEST_START_TO_END
     ├─ varsPool[44] = @YES
     └─ [processor Byo7Y9lOv:(reqData,crypto,@retries,varsPool)]          0x1eab8
           ├─ reqData==nil OR [reqData body]==nil → 603 "An empty response received." (f88R7U56y)
           └─ else → -[pcJR1sfDZ R2ZrbcYUkD:…]                            0x6d46e8   (V1/V2 choice)
                 ├─ varsPool.Ogvi1ySWs==0                    → V1  jCwpQTw16  0x57ad54
                 ├─ varsPool.HVEU_fEv7G & 1   (legacy flow)  → V1  jCwpQTw16
                 └─ else (protected flow)                    → V2  ucjNJCY0   0x40c58c
                       │ GCCloudRequest: data=[packet body], detectip, hmac=[packet v6prBhUk],
                       │ trace-headers=[self nplv8GzVgW:packet:varsPool]; finalize [self WyvNKEBV:…]
                       │ expiry → TOO_LONG_FROM_GEOLOCATION_END (D6hiJAtrj6QT)
                       └─ [GCCloudService <post>:req completion:block]
                              V2 -[x15RL8wm9 t7b7pM43bKx]   0x5d2ad4   (application/json)
                              V1 -[x15RL8wm9 uUSdVh_Rx9g]   0x5173a0   (application/xml)
                                 headers • JWT • URL(1400) • GCHttpTask • TLS pin • resume
engine → {enc_res, enc_iv}
  completion blocks → -[pcJR1sfDZ r2JVZLVccGRy:data aesKeyData:pds:]     0x5fcec  (tryToParseToDict)
     └─ JSON{enc_res,enc_iv} → hex-decode iv → AES-CBC(per-req key) → XML → [pds process]
  -[pcJR1sfDZ d2J0tCqYIRLR:unprotected currentFlow:cloudResponse:]      0x1b16a4  (fallbackToFlow1)
     └─ "<error_code>77</error_code>" → GCFlowErrorInfo 77/"1.0"; drives GCCloudResponse + retry
  response object stored → varsPool slot 11
GCGeoLocationRequestOperation
  -[k7f45eX2D9Y start]                                                   0x5ddef4
     ├─ response = [varsPool objectForVar:11]
     ├─ handled = [self KiFCHyv00RK:response varsPool]   (ts/drift → 600)   0x124d70
     ├─ if handled → stop
     ├─ serverCode = [response serverErrorCode]; mapped = [fJZOkVYLQ GNN_bflWmHFQ:serverCode] 0x134c88
     ├─ serverCode==0 OR mapped==0 → SUCCESS → delegate Q1BVh4u1U (…DidFinishWithResponse:)
     │                                           → host didGeolocationAvailable:
     └─ else → NSError(com.geocomply.iosclient, code=mapped) → delegate DJDwbBB7KL "SERVER_ERROR"
                                                  → host didGeolocationFailed:
     └─ response==nil → GCErrorFactory dlBYA2Jdl0Cs → DJDwbBB7KL (generic) → didGeolocationFailed:
```

---

## 1. Response decrypt + parse chain

### 1.1 `-[pcJR1sfDZ r2JVZLVccGRy:data aesKeyData:pds:]` = tryToParseToDictFromData:aesKeyData:packageDataService: (0x5fcec) [S]

The real decrypt+parse of the V2 `{enc_res, enc_iv}` body. Args: `data` (raw HTTP body, V2 JSON),
`aesKeyData` (the per-request AES-256 key the V2 builder kept, §protocol 4.3), `pds`
(`GCPackageDataService`, the XML parser/model).

1. `data==nil || aesKey==nil` → log **"Data/aes Key input nil"** (func line 144); return `nil`.
2. `dict = [NSJSONSerialization JSONObjectWithData:data options:0 error:&e]`.
   * JSON error, nil, or not an `NSDictionary` → log **"Cannot decrypt to Json"** (150); return `nil`.
   * else log `"Json: %@"` (162).
3. `enc_res = dict["enc_res"]`, `enc_iv = dict["enc_iv"]`.
   * both nil → **"res/iv is nil"** (167); `enc_res` not `NSString` → **"res is invalid"** (171);
     `enc_iv` not `NSString` → **"iv is invalid"** (175); each returns `nil`.
4. `iv = [[nu5lPvPr sharedInstance].encoder hexStringToData: enc_iv]` (iv sent as hex, decoded here).
5. `plain = [[self crypto] <decrypt>: enc_res : aesKey : iv]` (AES-256-CBC/PKCS7, GCCrypto).
   * `plain==nil` or empty (`[plain length]==0` guard) → log **"Decrypting Response Failed"** (185); `nil`.
6. `result = [pds <process>: plain]` — hands the decrypted XML to the `GCPackageDataService`
   NSXMLParser model (`<error_code>`, `<error_message>`, `geolocation_data`, … per protocol §4.6).
7. returns `result` (the parsed packet) or `nil`.

All failures are **log-only here and return `nil`**; the numeric verdict is assigned downstream
(`Byo7Y9lOv` → 603, or by the completion block / `d2J0tCqYIRLR`).

### 1.2 `-[pcJR1sfDZ d2J0tCqYIRLR:unprotected currentFlow:cloudResponse:]` = fallBackToFlow1WithUnprotected_packet:currentFlow:cloudResponse: (0x1b16a4) [S]

Handles the **decrypted/unprotected packet string** (the "fall back to V1 flow" path). Produces a
`GCFlowErrorInfo` (`EtdxmnMaB`) + an `NSError` in domain **`DecryptData`**, then fires the processor
delegate and schedules a retry.

| input | GCFlowErrorInfo | NSError(domain=`DecryptData`) | log |
|---|---|---|---|
| `unprotected == nil` | `HQX2w4n_3` (default/empty) | code **0**, userInfo off_83AD18 | — |
| text contains `"<error_code>77</error_code>"` (after space-strip) | `GFql2zQddv9g: 77, "1.0", 1` → **engine flow error 77** | code **1**, userInfo off_83AF48 | — |
| otherwise | `HQX2w4n_3` (default) | code **2**, userInfo off_83B240 | `"unprotected packet: [%@]"` (line 220) |

Then: build `GCCloudResponse` (`U0lPCp20EYoc`) {`data`=cloudResponse.data, `n0KIB36ElVZ`,
`error`=flowInfo.W4NrOngvnq}; delegate `OfBxHjia7p2Q` (didProcessPacketSuccessfully) and
`uEmTzTOjq1RB:flowInfo cloudResponse:` (retryPostGeoPacketWithFallBackInfo:cloudResponse:).
The `DecryptData` codes 0/1/2 are an **internal classification** (nil / engine-flow-77 / other); the
user-facing engine condition is the GCFlowErrorInfo **77 "1.0"**. (The static userInfo dicts off_83AD18/
AF48/B240 are nested `__NSDictionaryI` constants; message text not reliably recovered — [S-partial].)

### 1.3 Empty-response → 603  (`-[pcJR1sfDZ Byo7Y9lOv]`, 0x1eab8) [S]

Dispatcher called by `postGeoPacket`. If the request data object is nil **or its serialized body
(`t7F5qORxdV0s`) is nil**, and the delegate implements `f88R7U56y`
(`didProcessPacketFailed:hasServerResponse:serverErrorCode:`):

```
err = [GCErrorFactory(JMvAs2Qejz) PSAT82Rzt0: 603  "An empty response received."]   // 0x45607c
[delegate f88R7U56y: err  hasServerResponse:0  serverErrorCode:-1]
```

Otherwise it forwards to `R2ZrbcYUkD` (the V1/V2 selector). This is the canonical **603** mint site
("An empty response received."); GCErrorFactory `PSAT82Rzt0` = `errorWithCode:message:`.

---

## 2. Submit — flow choice and the two post functions

### 2.1 `-[pcJR1sfDZ R2ZrbcYUkD:packet crypto:retries:varsPool:]` (0x6d46e8) [S]

```
if ([varsPool Ogvi1ySWs] == 0)            → V1  (jCwpQTw16)      // protected flow disabled
else if ([varsPool HVEU_fEv7G] & 1)       → V1  (jCwpQTw16)      // legacy flow (ios_support_config_flow_v2)
else                                       → V2  (ucjNJCY0)
```
(`Ogvi1ySWs` = protected-flow-enabled, `HVEU_fEv7G` = legacy/flow selector. Matches pipeline §4.)

### 2.2 `-[pcJR1sfDZ ucjNJCY0]` postPacketV2 (0x40c58c) / `jCwpQTw16` postPacketV1 (0x57ad54) [S]

Identical shape (log `"Start Post packet V2"` line 247 / `"Start Post packet V1"` line 431). Build a
`GCCloudRequest` (`glrfdjyp`) and submit:

| step | V2 | V1 |
|---|---|---|
| `request.data` | `[packet t7F5qORxdV0s]` (JSON `{enc_rs,enc_req,enc_iv,algo_ver,pubkey_md5}`) | `[packet t7F5qORxdV0s]` (base64 AES-CBC static-key) |
| `request.NlA7_BfGdcR` | `@YES` | `@YES` |
| detect-ip (`BWlPrkVxy5Qh`) | `[[GCDataStorage sharedInstance].Ut_rfuYFewr k1gsTQ6hk_o2]` as NSNumber, else `@NO` | same |
| HMAC (`RuNS_9DYU`) | `[packet v6prBhUk]` | same |
| trace headers (`sSq8J9UrvcN`) | `[self nplv8GzVgW:packet varsPool]` (X-Trace-Req-ID / -ID2) | same |
| finalize | `[self WyvNKEBV:request varsPool]` | same |
| expiry | `varsPool.w8Zqagz0R1_B` && delegate→ `D6hiJAtrj6QT` "TOO_LONG_FROM_GEOLOCATION_END" | same |
| post | `[[self cloudService] t7b7pM43bKx:req completion:blk]` | `[[self cloudService] uUSdVh_Rx9g:req completion:blk]` |
| completion subs | sub_43DFE8 / sub_414EE8 / sub_6B4EB4 | sub_37B3D8 / sub_6E1C1C / sub_458794 |

### 2.3 Cloud post — V2 `-[x15RL8wm9 t7b7pM43bKx]` (0x5d2ad4) / V1 `uUSdVh_Rx9g` (0x5173a0) [S]

Pre-checks `[self X6hAGdAS:completion]` and `[self a17vHfKhy:req completion]` (gate), then:

1. **Headers** (`NSDictionary → mutableCopy`):
   * V2: `Content-Length:%ld` (= `req.data.length`), `Accept:*/*`, `Content-Type:application/json`.
   * V1: `Content-Length:%ld`, `Content-Type:application/xml`  (no `Accept`).
2. **Authorization**: if `[config DRudKL0_2]` (jwt-auth enable) **and** `[[license] rV_fM3uMM].length>0`
   → `Authorization: Bearer <rV_fM3uMM>`.
3. **Extra/trace headers**: if `req.sSq8J9UrvcN` (request header dict) non-empty →
   `addEntriesFromDictionary:` (carries X-Trace-Req-ID / -ID2).
4. **URL**: `url = [self OIimZoR2:req &err]` (V2) / `[self TAweynk8hJnx:req &err]` (V1) (§3).
   * `url == nil` → `GCCloudResponse` with `[self bFgUeYsUbET5: 1400 "Require url for calling api."]`;
     completion(resp); stop.
   * `NSURL url` nil or `url.host.length==0` → `bFgUeYsUbET5: 1400 "Invalid engine URL"`; completion; stop.
5. **GCHttpTask** (`YLgAP5nbc`): `[alloc ncO6M7wZ: url, headers, req.joaSAgygSd, req.data, req.delegateQueue]`;
   `setXmogvsyDSl:1` (encrypted), `setNlA7_BfGdcR:1`, `setN5gAMtADv:0`; `setTimeout:[config jO2ZGQeo6qPO]`;
   `task.JWi75_hG5qC.type = 2` (retry metrics); `[self EDueUm9ljco:task req]` (attach TLS trust evaluator +
   HTTP metrics, license-CA pinning — see protocol §7); set completion block (V2 sub_2E7284 / V1 sub_6A7D00)
   and `startWithCompletion:` (`vYho7qBX7AP3`).

---

## 3. URL builders — URL source + HMAC (`-[x15RL8wm9 TAweynk8hJnx]` V1 0x4fb74) [S]

V2 `OIimZoR2` (0x2fc4cc) is the same shape. URL source = **`GCConfiguration` engine URL**:

```
config = [self QE89AK8jGAoA]
if config == nil        →  err = bFgUeYsUbET5: 1403 "Require configuration for calling api." ; return nil
detectip = ([config m9nn_eAD]==1) ? "1" : "0"
engineURL = [config ePqykYfMGLqc]                         // NSURL, from license/bootstrap config
base = engineURL.absoluteString ;  hasQuery = engineURL.query != nil
fmt  = hasQuery ? "&%@encrypted=1&plain=0&detectip=%@" : "?%@encrypted=1&plain=0&detectip=%@"
url  = base + fmt("s=1&", detectip)
if [config gijKJMxhWfl8]:                                 // HMAC enabled (ios_enable_hmac)
    hmac = [request RuNS_9DYU]                            // = packet.v6prBhUk (hex HMAC-SHA256)
    if hmac.length == 0  →  err = bFgUeYsUbET5: 1400 "Require hmac for calling api." ; return nil
    url += "&h=" + hmac
return url
```

So the engine URL comes from `GCConfiguration.ePqykYfMGLqc`; query `?s=1&encrypted=1&plain=0&detectip={0,1}`
and `&h=<hmac>` are appended here. `bFgUeYsUbET5` (0x6d8a94) builds `NSError` in domain **`GCCloudError`**
= `{NSLocalizedDescriptionKey: msg}` with the given code.

---

## 4. Response validation — `GCGeoLocationRequestOperation`

### 4.1 `-[k7f45eX2D9Y start]` (0x5ddef4) [S]

```
[super start]; if [self amICancelled] return
KVO isExecuting=1; [GCDataStorage kWHbRwum]
response = [[self varsPool] objectForVar:11]            // aEwd8kb9:11  (engine response holder)
if response == nil:
    [delegate DJDwbBB7KL: [GCErrorFactory dlBYA2Jdl0Cs]  subCat:"" serverError:-1]   // generic fail
    completeOperation; return
log "Error code: %ld"  (serverErrorCode, line 59)
handled = [self KiFCHyv00RK:response [self varsPool]]   // §4.2 — timestamp/drift (600)
if handled & 1:  return                                 // already failed via ts path
serverCode = [response serverErrorCode]                 // OkRMpGaJ9q
mapped = [fJZOkVYLQ GNN_bflWmHFQ: serverCode]            // §5 server→client map
if serverCode == 0 (nil)  ||  mapped == 0:
    [delegate Q1BVh4u1U: response]                      // SUCCESS → didGeolocationAvailable:
else:
    msg = [response NFTzojqqLjw] ?: ""                  // engine error_message
    err = [NSError errorWithDomain:"com.geocomply.iosclient" code:mapped
                            userInfo:{NSLocalizedDescriptionKey: msg}]
    [delegate DJDwbBB7KL: err  subCategory:"SERVER_ERROR"  serverError: serverCode]  // → didGeolocationFailed:
completeOperation
```

* Success delegate `Q1BVh4u1U` = `geoLocationRequestOperationDidFinishWithResponse:`.
* Failure delegate `DJDwbBB7KL` = `…DidFailWithError:shouldWaitFinishAllOperation:subCategory:serverError:`
  (subCategory **"SERVER_ERROR"** for mapped engine errors, generic otherwise). `GeoComplyClientInternal`
  relays these to the host `GCClientDelegate` `didGeolocationAvailable:` / `didGeolocationFailed:`.

### 4.2 `-[k7f45eX2D9Y KiFCHyv00RK:response varsPool]` → error 600 (0x124d70) [S]

```
config   = [varsPool TTRQEeTG]                           // GCConfiguration
tsMode   = [config AiUyPrJdZ4U]                          // 0 = off, 1, 2
if tsMode == nil/0: return false                         // timestamp check disabled
expected = [self XbxA4qwxOo: response]                   // computed/local reference ts
respTs   = [response GRe43En0OYQ]                         // engine response timestamp
msg      = [self om0jHgtr: config respTs]                // "Geolocation Service response received. Details: ts= %@"
err600   = [NSError errorWithDomain:"com.geocomply.iosclient" code:600
                              userInfo:{NSLocalizedDescriptionKey: msg}]
if tsMode == 1:
    store = [GCDataStorage sharedInstance]
    if expected != respTs:                               // drift / mismatch
        [store storeEngineTsState: 3]
        [[self varsPool] setFlowError: err600]           // DwDv6Cp1E9f (varsPool error slot)
        [self <finalize/log>]  → return false
    else:
        [store storeEngineTsState: 4]  → return false    // ts OK
elif tsMode == 2:
    if expected != respTs:                               // drift
        [[self delegate] DJDwbBB7KL: err600  subCat:""  serverError:-1]   // fail via delegate
        if [config AUBpuyr9wG7Y] & 1: [GCDataStorage storeEngineTsState: 2]
        [self <finalize>] [self completeOperation]
        return true                                      // handled → start() stops
    else:
        if [config AUBpuyr9wG7Y] & 1: [GCDataStorage storeEngineTsState: 1]
        return false
return false
```

* **Error 600**, domain `com.geocomply.iosclient`, message *"Geolocation Service response received.
  Details: ts= %@"* — produced on engine-vs-local timestamp **drift/mismatch**.
* `AiUyPrJdZ4U` = timestamp-check mode (0/1/2); `AUBpuyr9wG7Y` = persist-engine-ts flag;
  `GCDataStorage` ts-state values: **1** = ok(mode2), **2** = drift(mode2), **3** = drift(mode1),
  **4** = ok(mode1).
* Only **mode 2 + drift** returns `true` (the op fails inside `KiFCHyv00RK` and `start()` stops);
  mode 1 records the error into varsPool and lets `start()` continue to the server-code mapping.

---

## 5. Server→client error-code map `+[fJZOkVYLQ GNN_bflWmHFQ:]` (0x134c88) [S]

`fJZOkVYLQ` is a single-method mapper class (GCServerErrorCodeMapper). Input = engine
`serverErrorCode`; output = GeoComply client code (**0 = clean/success**, used as the `NSError` code
otherwise). Exact reversed table:

| engine `serverErrorCode` | client code |
|---|---|
| `0`, `1` | **0** (no error → SUCCESS) |
| `2` | 607 |
| `3` | 609 |
| `6` | 605 |
| `10` | 604 |
| `13` | 608 |
| `17` | 640 |
| `5`, `14`, `15`, `99`, `403`, `500`, `502`, `503`, `504` | 603 |
| `-1001`,`-1003`,`-1004` (NSURLError timeout / cannot-find / cannot-connect) | 603 |
| `-1005`,`-1009` (NSURLError conn-lost / not-connected) | **602** |
| anything else (incl. `4`,`7`,`8`,`9`,`11`,`12`,`16`,`501`, other negatives) | **600** |

(Negative inputs are Apple `NSURLErrorDomain` transport codes carried through from the HTTP task;
602 ↔ "no network connection", 603 ↔ other transport failure. [S], bit-decoded.)

---

## 6. Full error-code table of the geolocation flow

| code | domain / subCategory | where minted | meaning (message) |
|---:|---|---|---|
| **0** | — | `GNN_bflWmHFQ` | no error → `didGeolocationAvailable:` |
| **77** | `DecryptData` / `GCFlowErrorInfo` "1.0" | `d2J0tCqYIRLR` (`<error_code>77</error_code>`) | engine flow error (protected-flow rejection); triggers fallback-to-V1 + retry |
| **600** | `com.geocomply.iosclient` | `KiFCHyv00RK` (ts drift) and `GNN_bflWmHFQ` default | unexpected/invalid engine response; timestamp drift ("Geolocation Service response received. Details: ts= %@") |
| **602** | `com.geocomply.iosclient` / `SERVER_ERROR` | `GNN_bflWmHFQ` (NSURLError −1005/−1009); `GCNetwork602ErrorOperation` collects these | network / no-connection error |
| **603** | `com.geocomply.iosclient` or `GCErrorFactory` | `Byo7Y9lOv` ("An empty response received."); `GNN_bflWmHFQ` (server 5/14/15/99/403/500/502/503/504, NSURLError −1001/−1003/−1004); also `-[Byo7Y9lOv]` on empty body | invalid / empty server response |
| **604** | `com.geocomply.iosclient` / `SERVER_ERROR` | `GNN_bflWmHFQ` (server 10) | engine condition (host-defined) [G] |
| **605** | `com.geocomply.iosclient` / `SERVER_ERROR` | `GNN_bflWmHFQ` (server 6) | engine condition [G] |
| **607** | `com.geocomply.iosclient` / `SERVER_ERROR` | `GNN_bflWmHFQ` (server 2) | engine condition [G] |
| **608** | `com.geocomply.iosclient` / `SERVER_ERROR` | `GNN_bflWmHFQ` (server 13) | engine condition [G] |
| **609** | `com.geocomply.iosclient` / `SERVER_ERROR` | `GNN_bflWmHFQ` (server 3) | engine condition [G] |
| **640** | `com.geocomply.iosclient` / `SERVER_ERROR` | `GNN_bflWmHFQ` (server 17) | engine condition [G] |
| **1400** | `GCCloudError` | `t7b7pM43bKx`/`uUSdVh_Rx9g` + URL builders | request-construction: "Invalid engine URL" / "Require url for calling api." / "Require hmac for calling api." |
| **1403** | `GCCloudError` | URL builders (`TAweynk8hJnx`/`OIimZoR2`) | "Require configuration for calling api." (config not loaded) |
| **TOO_LONG_FROM_GEOLOCATION_START_TO_END** | subCategory (GCErrorFactory `JMvAs2Qejz errorFor:`) | `dcEs18oyiwkR start` (expiry guard #1) | elapsed > `ios_max_time_from_geolocation_start_to_end` |
| **TOO_LONG_FROM_GEOLOCATION_END** | subCategory | `postGeoPacket`, `postPacketV1/V2` (guard #2) | elapsed past geoloc-end before/at submit |
| **TOO_LONG_FROM_REQUEST_START_TO_END** | subCategory | `postGeoPacket` (guard #3, `hTSMNtBamOS`) | request start→end too long |

Notes:
* 600/602/603/604/605/607/608/609/640 all leave the SDK through `DJDwbBB7KL`
  (subCategory `"SERVER_ERROR"` when derived from a mapped `serverErrorCode`) → host
  `didGeolocationFailed:`. The engine's `error_message` is used as the `NSError` localized description.
* 1400/1403 (`GCCloudError`) and 77 (`DecryptData`) are *transport/crypto-layer* errors surfaced to the
  processor; they feed the retry/fallback machinery (§1.2) rather than directly to the host, except where
  the completion block converts a terminal cloud error into a `GCCloudResponse.error`.
* 604/605/607/608/609/640 have no embedded descriptive strings (numeric only); exact host-facing text is
  defined by the GeoComply client SDK, not the binary — hence [G]. The *mapping* (§5) is [S].

---

## 7. Method / selector appendix (addresses = VA == file offset)

| obf | pretty / role | addr |
|---|---|---|
| `-[dcEs18oyiwkR mNYSYDLds]` | postGeoPacket | 0x40dd28 |
| `-[dcEs18oyiwkR Ur3HgubfF6RU]` | completeOperationWithGeolocationExpiredError: | 0x332b18 |
| `-[dcEs18oyiwkR f88R7U56y]` | didProcessPacketFailed:hasServerResponse:serverErrorCode: (delegate on PkgSubmit) | 0x5f0200 |
| `-[pcJR1sfDZ Byo7Y9lOv]` | postPacket dispatch / empty→603 | 0x1eab8 |
| `-[pcJR1sfDZ R2ZrbcYUkD]` | chooseFlow V1/V2 | 0x6d46e8 |
| `-[pcJR1sfDZ ucjNJCY0]` | postPacketV2 | 0x40c58c |
| `-[pcJR1sfDZ jCwpQTw16]` | postPacketV1 | 0x57ad54 |
| `-[pcJR1sfDZ r2JVZLVccGRy]` | tryToParseToDictFromData:aesKeyData:packageDataService: | 0x5fcec |
| `-[pcJR1sfDZ d2J0tCqYIRLR]` | fallBackToFlow1WithUnprotected_packet:currentFlow:cloudResponse: | 0x1b16a4 |
| `-[pcJR1sfDZ OfBxHjia7p2Q]` | didProcessPacketSuccessfully (delegate) | — |
| `-[pcJR1sfDZ uEmTzTOjq1RB]` | retryPostGeoPacketWithFallBackInfo:cloudResponse: | — |
| `-[x15RL8wm9 t7b7pM43bKx]` | sendV2:completion: (JSON) | 0x5d2ad4 |
| `-[x15RL8wm9 uUSdVh_Rx9g]` | sendV1:completion: (XML) | 0x5173a0 |
| `-[x15RL8wm9 OIimZoR2]` | buildEngineURLV2:error: | 0x2fc4cc |
| `-[x15RL8wm9 TAweynk8hJnx]` | buildEngineURLV1:error: | 0x4fb74 |
| `-[x15RL8wm9 bFgUeYsUbET5]` | cloudErrorWithCode:message: (domain GCCloudError) | 0x6d8a94 |
| `+[fJZOkVYLQ GNN_bflWmHFQ]` | mapServerErrorCodeToClientCode: | 0x134c88 |
| `-[k7f45eX2D9Y start]` | GeoLocationRequestOperation start / verdict | 0x5ddef4 |
| `-[k7f45eX2D9Y KiFCHyv00RK]` | validateResponseTimestamp:varsPool: (→600) | 0x124d70 |
| `+[JMvAs2Qejz PSAT82Rzt0]` | GCErrorFactory errorWithCode:message: | 0x45607c |
| `+[JMvAs2Qejz NFZfykpb]` | GCErrorFactory errorForSubCategory: (TOO_LONG_*) | — |
| `+[JMvAs2Qejz dlBYA2Jdl0Cs]` | GCErrorFactory genericGeolocationError | — |

Response/field selectors: `OkRMpGaJ9q`=serverErrorCode, `NFTzojqqLjw`=errorMessage,
`GRe43En0OYQ`=responseTimestamp, `XbxA4qwxOo`=localReferenceTs, `n0KIB36ElVZ`=(cloud-resp field),
`W4NrOngvnq`/`setW4NrOngvnq:`=GCFlowErrorInfo.error. Config: `AiUyPrJdZ4U`=tsCheckMode,
`AUBpuyr9wG7Y`=persistEngineTs, `ePqykYfMGLqc`=engineURL, `m9nn_eAD`=detectIp,
`gijKJMxhWfl8`=hmacEnabled, `DRudKL0_2`=jwtAuthEnable, `jO2ZGQeo6qPO`=requestTimeoutSec,
`HVEU_fEv7G`=legacyFlow, `Ogvi1ySWs`=protectedFlowEnabled. License: `rV_fM3uMM`=jwtToken.
varsPool: `w8Zqagz0R1_B`/`hTSMNtBamOS`=expiry predicates, `DwDv6Cp1E9f`=flowError slot, slot 11 =
engine response holder, slot 21 = transaction counter, slot 44 = submitted flag.

---

## 8. Confidence / open items
* All functions in §1–§5 decompiled whole [S]; the server→client mapping (§5) and the ts-drift 600
  logic (§4.2) are bit-exact.
* 604/605/607/608/609/640 **mapping** is [S]; their human-readable **meaning** is [G] (no embedded text).
* `DecryptData` static userInfo message strings (off_83AD18/AF48/B240) not cleanly dereferenced
  (nested constant dicts) — [S-partial]; the codes' *triggers* are [S].
* The completion blocks (V2 sub_43DFE8/sub_414EE8/sub_6B4EB4/sub_2E7284; V1 sub_37B3D8/sub_6E1C1C/
  sub_458794/sub_6A7D00) route HTTP status → `tryToParseToDict`/`d2J0tCqYIRLR`/retry; retry policy uses
  `ios_retransmission_base_delay` / `ios_retransmission_excluded_http_codes` /
  `retransmission_attempts_count` (config). Per-block status arithmetic not fully traced — [S-partial].
* AES per-request key derivation / RSA wrapping → `re/geo/protocol.md` §3–4.
