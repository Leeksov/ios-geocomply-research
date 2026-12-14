# GeoComplySDK: obfuscation layer and deobfuscation state

Confidence: [S] static/decompiled, [E] emulated, [G] guess. Addresses are VAs of `samples/geo/GeoComplySDK(_deflat)`.

## 0. Key findings
1. **The original names are still in the binary.** iXGuard renamed the ObjC metadata but left 397 plaintext
   `__PRETTY_FUNCTION__` strings (`"-[GCLocationOperation start]"`) that the SDK logger uses. Mapping each string to the
   method that references it recovers **52 original classes and 316 methods** with no ambiguity. Every arity and +/-
   kind matches the method type encoding. iXGuard renames selectors **globally** (one obfuscated selector = one original
   selector), which gives 228 selectors and names 61 more methods. Operation and queue names, NSError domains and the
   RiskSentry feature-type strings add more classes: **136 classes** in total in `renames_apply.py`.
2. **String encryption is fully broken** [E]. There are 6 decryptor routines, 18,980 call sites and 787 encrypted blobs,
   and **7,317 strings** come out. This covers every `sel_registerName`/`objc_getClass` argument, so all hidden selectors
   are readable. Output: `re/geo/geo_decrypted_strings.json`. The strings agent reported "encryption: none-found", so this
   file fills that gap.
3. **mvgdeob fix**: an emulator bug plus 3 missing patterns (see `mvgdeob_patch/PROPOSAL.md`). On geo, dynamic `br`
   goes from 213 to 130 and CFF dispatchers from 58 to 75. On Riot mvg_tft round 1, dynamic `br` goes from 2902 to 913
   and dispatchers from 1392 to 2373. This still needs Hex-Rays QA before it is used.
4. **The remaining gaps are mostly legitimate.** 105 of the 130 remaining `br` are block/IMP tail calls, and 28 of the 30
   remaining `svc` are dead, unreferenced gateway stubs.
5. **RASP is in two places.** The ObjC side is `+[xLd2HhMPC z1MH5mNw]`/`UVA2sgG3ptn` plus sub_503080. The Swift side is
   sub_740F6C plus InitFunc_0. The SDK also has its own detection operations (debugger, jailbreak, reverse engineering,
   code injection). There are no MVG-style prologue hash checks.

## 1. iXGuard configuration: GeoComply vs Riot MVG
| Transform | Riot MVG (`MVG_OVERVIEW.md`) | GeoComplySDK | Extent here |
|---|---|---|---|
| `K - key` immediates | per-function key globals | **present** | 61 key qwords, 24,376 loads [S] |
| Control-flow flattening | almost everywhere (tft: 1392 dispatchers r1) | **selective** | 58 dispatchers (75 after patch) in about 50 functions; 4 huge "base"-mode bodies ([x19,#k] state) |
| `br` through pointer cells / csel cells / jump tables | yes | yes | 3,524 `br` sites; 3,235 direct, 78 jtbl, 5 cond (95 jtbl and 10 ladders after patch) |
| csel-ladder dispatch | not reported | **present** | 10 sites (new pattern, §3) |
| MBA / opaque predicates | yes | yes | 128–167 Z3-proven opaque edges; MBA flag tests in every string guard (`(HIDWORD(q)*(u32)q)&0xFFFFFFFF00000000`) |
| Direct `svc #0x80` | 1,555 sites (tft) | **few** | 43 sites: 14 resolved + 1 multi (unlink ×8, `__mac_syscall` ×4, sysctl ×2, unmount/exit), 28 dead gateway stubs |
| Runtime API table (`off_…()+OFF`, XXTEA dlsym names) | yes (3,269 slots) | **no** | `blr` → imports resolve directly (3,050 import, 2,316 call, 5 runtime_slot). Only the RASP code has a small dlsym table: 34 names at 0x8b3550 (ObjC) and 0x8cd290 (Swift/CryptoKit) |
| String encryption | XXTEA | **6 decryptors, lazy, in place** | §4 |
| ObjC class/method/protocol renaming | n/a (C++) | **present** | 436/610 classes, 236/259 protocols, ~9.7k methods; selectors renamed globally; ~480/2678 ivars kept clear names (`_delegate`, `_lock`, `_userId`, …) |
| Selector hiding | n/a | **present** | message sends use `sel_registerName(decrypted)`, many go through `performSelector:` |
| Call hiding | via API table | **present** | large bodies (sub_A3F54, sub_1B5A00, sub_382378, sub_58D5B0, sub_3D9C48 …) have no static entry and are reached only through computed `blr` |
| Method merging | – | **likely** [S/G] | sub_A3F54 holds two `GCRiskSentryRequestEncryptor` methods; sub_1B5A00 holds an encryptor and a decryptor method |
| Prologue integrity check (`movk #0xa901`) | yes | **absent** | 0 matches |
| `brk #1` traps | RASP | mixed | 61 total: 16 RASP (14 in `+[xLd2HhMPC z1MH5mNw]`, 2 in sub_503080); 6 after `objc_exception_rethrow`; ~38 Swift runtime traps (0x735000+) and `reportUnimplementedInitializer` |
| Statically linked third-party code | OpenSSL/curl/protobuf/(Frida, QuickJS) | protobuf ObjC (GPB*, clear names), Swift + CryptoKit | — |

## 2. The 58 flattened functions (`stack_cff`)
"new name" comes from `renames_apply.py`. The role column is from the APIs and strings in the function or its class,
with [G] marking guesses. 7 "reg"-mode entries with 0 edges are false positives in GPB code. Heads marked "-" have no
IDA function (0x24fe64 and 0x4cca08 have 951 and 989 edges).

| # | head | function | new name | mode | edges (patched) | role |
|---|---|---|---|---|---|---|
| 1 | 0x9f6c | 0x9d34 -[JZJ6YYnaZxzC JOaFTDJv6vf] |  | stack | 13 (13) | log-file read+decrypt (AES key from bundleId/IDFV, SHA-256) |
| 2 | 0x2019c | 0x1fd10 -[GPBMessage mergeFromCodedInputStream:extensionRegistry:endingTag:] |  | stack | 0 (0) | protobuf runtime (false positive, 0 edges) |
| 3 | 0x49350 | 0x48fe0 sub_48FE0 |  | reg | 0 (0) | GPB field writer (reg dispatcher, 0 edges) |
| 4 | 0x8ff4c | 0x8fe68 -[wlSpofp7Kq0 juIWNMdkG0] |  | stack | 12 (11) | RS log writer (wlSpofp7Kq0; NSFileHandle + encrypted log) [S] |
| 5 | 0xfb9b4 | 0xa3f54 sub_A3F54 | -[GCRiskSentryRequestEncryptor encryptAESKey:withPublicKeyPEM:error:] + -[GCRiskSentryRequestEncryptor encryptOperatorConfigRequestWithSDKVersion:solution:configKeys:akey:configURL:applicationId:applicationVersion:publicKeyPEM:error:]__body | base | 1720 (491) | merged body: RS request encryption (encryptAESKey / encryptOperatorConfigRequest) |
| 6 | 0x164030 | 0x163be0 -[gC9IBVHtXfn1 setValue:forKey:] |  | reg | 0 (0) | GCDataSubmitter setValue:forKey: (0 edges) |
| 7 | 0x18c604 | 0x18c4c8 -[KJ4HERlo r9QBsnCj] | -[GCSecureEnclaveKeyHelper(KJ4HERlo) r9QBsnCj] | stack | 10 (9) | Secure-Enclave/biometric helper |
| 8 | 0x18db14 | 0x18da04 sub_18DA04 |  | reg | 0 (0) | GPB enum check (0 edges) |
| 9 | 0x1bfca4 | 0x1b5a00 sub_1B5A00 | -[GCRiskSentryRequestEncryptor encryptDataSubmissionWithProtobuf:publicKeyPEM:error:] + -[GCRiskSentryResponseDecryptor decryptProtobufFromJSON:aesKey:error:]__body | base | 1929 (555) | merged body: encryptDataSubmissionWithProtobuf + decryptProtobufFromJSON |
| 10 | 0x24fe64 | - ? |  | stack | 951 (947) |  |
| 11 | 0x28aa94 | 0x28a79c -[Mz8wkhL9 W6JDQ12Jtb] | -[GCRiskSentryConfigDecryptor(Mz8wkhL9) W6JDQ12Jtb] | stack | 10 (10) | RS config decryptor |
| 12 | 0x2b7d78 | 0x2b76cc sub_2B76CC |  | reg | 0 (0) | GPB writer (0 edges) |
| 13 | 0x2ccbbc | 0x2cc9e0 -[ZZAXERknlw7N MvERfZlL] | -[GCRSAKeyHelper(ZZAXERknlw7N) MvERfZlL] | stack | 11 (10) | RSA PEM key import |
| 14 | 0x2d7748 | 0x2d76b0 -[KJ4HERlo Za5zLkfz] | -[GCSecureEnclaveKeyHelper(KJ4HERlo) Za5zLkfz] | stack | 11 (9) | Secure-Enclave helper |
| 15 | 0x2db860 | 0x2db6fc -[S3Yq9Q0omE tsvLmTWFjyd8] | -[GCBootstrapLicenseDecryptor(S3Yq9Q0omE) tsvLmTWFjyd8] | stack | 10 (10) | bootstrap-license decryptor |
| 16 | 0x2dc9f8 | 0x2dc6ac -[jFD0wOu9t Dg0IVen65s] | -[GCRiskSentryConfigManager(jFD0wOu9t) Dg0IVen65s] | stack | 14 (12) | accessor on GCRiskSentryConfigManager [G] |
| 17 | 0x340644 | 0x33f7b8 +[i5TgNxcJ1c6w load] | +[GeoComplyClientInternal(i5TgNxcJ1c6w) load] | stack | 26 (25) | +load of GeoComplyClientInternal (early init) |
| 18 | 0x34cf30 | 0x34cb20 -[GPBMessage writeField:toCodedOutputStream:] |  | reg | 0 (0) | GPB (0 edges) |
| 19 | 0x361214 | 0x361008 -[S3Yq9Q0omE gEcmVismka] | -[GCBootstrapLicenseDecryptor(S3Yq9Q0omE) gEcmVismka] | stack | 8 (8) | bootstrap-license decryptor |
| 20 | 0x376af4 | 0x3766ac sub_3766AC |  | stack | 24 (22) | dlsym-based resolver reached via blr [G] |
| 21 | 0x3a90bc | 0x382378 sub_382378 | -[GCRiskSentryResponseDecryptor decryptErrorInforFromJSON:error:]__body | base | 1061 (327) | merged body: decryptErrorInforFromJSON |
| 22 | 0x3dbc70 | 0x3d9c48 sub_3D9C48 |  | stack | 400 (399) | large body reached only through hidden calls; no clear API [G] |
| 23 | 0x3fee34 | 0x3feb94 -[rKMMZ4ZKw wUpYi4ffcMTA] |  | stack | 10 (10) | accessor on HTTP request manager rKMMZ4ZKw [G] |
| 24 | 0x408754 | 0x4085d8 -[jFD0wOu9t wUpYi4ffcMTA] | -[GCRiskSentryConfigManager(jFD0wOu9t) wUpYi4ffcMTA] | stack | 10 (9) | accessor on GCRiskSentryConfigManager [G] |
| 25 | 0x412e2c | 0x412148 +[GPBMessage resolveInstanceMethod:] |  | reg | 0 (0) | GPB resolveInstanceMethod (0 edges) |
| 26 | 0x412f7c | 0x412148 +[GPBMessage resolveInstanceMethod:] |  | reg | 0 (0) | GPB resolveInstanceMethod (0 edges) |
| 27 | 0x413830 | 0x41377c sub_41377C |  | stack | 22 (18) | small helper (no imports, pure compute) |
| 28 | 0x41ba30 | 0x41a038 -[i5TgNxcJ1c6w GSIFPPpB21P] | -[GeoComplyClientInternal(i5TgNxcJ1c6w) GSIFPPpB21P] | stack | 58 (58) | GeoComplyClientInternal (58 edges) |
| 29 | 0x43cb50 | 0x43aea0 sub_43AEA0 |  | stack | 56 (55) | helper reached only via blr [G] |
| 30 | 0x44bc00 | 0x44b7d4 -[MvGq98WUPp9 REzRvqMtF] |  | stack | 113 (109) | running-processes / root-detection info collection |
| 31 | 0x45faac | 0x45f890 -[gC9IBVHtXfn1 JIN9ezifiX] |  | stack | 66 (66) | build location data dictionary (%.16f lat/lon fields) |
| 32 | 0x46ee5c | 0x46ed08 -[rKMMZ4ZKw fn2MO1m92wb] |  | stack | 10 (9) | HTTP request manager rKMMZ4ZKw [G] |
| 33 | 0x478368 | 0x476314 -[uD2jXpKoP start] | -[GCLocationOperation start] | stack | 83 (80) | -[GCLocationOperation start] |
| 34 | 0x4cca08 | - ? |  | stack | 989 (976) |  |
| 35 | 0x4f1308 | 0x4f1238 sub_4F1238 |  | stack | 18 (17) | small pure helper |
| 36 | 0x5055d0 | 0x503080 sub_503080 | IXGuardRASP_check_C__body | stack | 149 (142) | iXGuard RASP body C (dlsym table, __mac_syscall, brk) |
| 37 | 0x549748 | 0x520b94 +[xLd2HhMPC z1MH5mNw] | +[IXGuardRASP raspCheckA] | stack | 1371 (1303) | iXGuard RASP +z1MH5mNw (unlink/sysctl/__mac_syscall/unmount/exit, brk) |
| 38 | 0x581b34 | 0x581874 -[qhXuw2ND3y6 Dg0IVen65s] | -[GCRiskSentryDataSubmitter(qhXuw2ND3y6) Dg0IVen65s] | stack | 14 (13) | accessor on GCRiskSentryDataSubmitter [G] |
| 39 | 0x58b8e8 | 0x58b7b0 +[IkQvF3oLK wyxFrY5o] |  | stack | 10 (9) | ObjC IMP lookup + tail call (reflection helper) |
| 40 | 0x5a02bc | 0x58d5b0 sub_58D5B0 | -[GCRiskSentryResponseDecryptor decryptConfigFromJSON:aesKey:error:]__body | stack | 981 (937) | decryptConfigFromJSON:aesKey:error: body |
| 41 | 0x5f0094 | 0x5efe88 -[WK9MuMzPae zgqEyweA] |  | stack | 9 (9) | log crypto (AES) |
| 42 | 0x5ff15c | 0x5ff0e4 -[yTeyTYHk eFrZhdju] | -[GCRiskSentryConfigEncryptor(yTeyTYHk) eFrZhdju] | stack | 9 (9) | RS config encryptor |
| 43 | 0x609018 | 0x5fffcc -[gCHo20Xj gG5t7Q3sy] |  | base | 1629 (513) | FAAS/config XML + HMAC (CCHmac) merged body |
| 44 | 0x66544c | 0x660a7c sub_660A7C | GCEncryptionHelper_keyIvDerivation__body | stack | 276 (265) | key/IV derivation ("Cannot create key and iv.") |
| 45 | 0x68aab4 | 0x68aa4c -[iKOrTElh QOQhkjFW] |  | stack | 11 (9) | crash/SDK-state tracker |
| 46 | 0x6993b0 | 0x698a1c -[uD2jXpKoP QLT6sM69] | -[GCLocationOperation didFinishedBeaconsScanWithResultDictionary:] | stack | 38 (36) | didFinishedBeaconsScanWithResultDictionary: |
| 47 | 0x6b3a90 | 0x6b368c sub_6B368C |  | stack | 32 (32) | pure compute helper |
| 48 | 0x6d4d5c | 0x6d4d5c sub_6D4D5C |  | stack | 12 (11) | tiny dispatcher (12 edges) inside log decryptor |
| 49 | 0x6d8e98 | 0x6d8c90 -[ZZAXERknlw7N KriQTF2MWqy] | -[GCRSAKeyHelper(ZZAXERknlw7N) KriQTF2MWqy] | stack | 9 (9) | RSA PEM key import |
| 50 | 0x6deafc | 0x6dda9c -[dcEs18oyiwkR vk5yTy66q9] | -[GCPackageSubmissionOperation buildSubmitPacket] | stack | 48 (45) | -[GCPackageSubmissionOperation buildSubmitPacket] (HVGenerator check) |
| 51 | 0x6e2c78 | 0x6e2b6c -[jvgwQf4WZgyT hzJAVEQh2t] |  | stack | 10 (9) | SecKey wrapper (jvgwQf4WZgyT) [G] |
| 52 | 0x6f5178 | 0x6f4098 -[uD2jXpKoP JDVkuLxJy] | -[GCLocationOperation(uD2jXpKoP) JDVkuLxJy] | stack | 74 (73) | GCLocationOperation (74 edges) |
| 53 | 0x6fc958 | - ? |  | stack | 8 (8) |  |
| 54 | 0x70ade8 | 0x6fe12c sub_6FE12C | GCEncryptionHelper_crypt__body | stack | 413 (377) | AES encrypt/decrypt core ("GCEncryptionError") |
| 55 | 0x719b60 | 0x7198b8 -[Mz8wkhL9 bxT3L84kn] | -[GCRiskSentryConfigDecryptor(Mz8wkhL9) bxT3L84kn] | stack | 11 (9) | RS config decryptor |
| 56 | 0x72dcc4 | 0x72d9ac -[yTeyTYHk IlcfDzXG1] | -[GCRiskSentryConfigEncryptor(yTeyTYHk) IlcfDzXG1] | stack | 15 (13) | RS config encryptor |
| 57 | 0x739d94 | 0x739764 InitFunc_0 | IXGuardRASP_init_check | stack | 28 (28) | mod_init: iXGuard Swift-side integrity/RASP init |
| 58 | 0x742edc | 0x740f6c sub_740F6C | IXGuardRASP_swift_check__body | stack | 167 (161) | iXGuard Swift RASP (dlsym CryptoKit, __mac_syscall) |

Patching adds 17 dispatchers: compiler and CFF switches whose table base was outside the slice, in `-[GCLocationOperation uz2AH5XyPJV]` (0x76b8), 0x141e8 (`-[k5gV41tvv2D ImglfTduU]`),
`MvGq98WUPp9`, `uD2jXpKoP ks9ooD_U_j_`, `PawT42GK6C`, `+[xLd2HhMPC UVA2sgG3ptn]` (0x500ad4, 53 edges), `jTDUOxpfNw`, and the
byte-table decryptors 0x2ec100 / 0x40aa2c / 0x485538 / 0x5ea2c0 / 0x735d30 / 0x73ad78.

## 3. Residual gaps (after the patch: 130 `br`, 28 `svc`)
| group | count | cause | real or obfuscation |
|---|---|---|---|
| `ldr xN,[obj,#0x10/#0x20]; epilogue; br xN` (ObjC blocks, `__block_invoke` tail calls) | 105 | the target comes from a heap object | **real** |
| Swift async / value-witness / IMP tail calls (`sub_74B1xx`, `sub_7393D8`, `+[IkQvF3oLK wyxFrY5o]`, `-[KJ4HERlo r9QBsnCj]`) | 14 | runtime data | **real** |
| GPB descriptor callbacks | 2 | function pointer in descriptor | real |
| compiler switches with the bound outside the slice | 7 | slice too short | benign (IDA shows them as switches) |
| cell loads in the "base"-mode merged bodies (0x2277a8, 0x3955ac) | 2 | state in `[x19,#k]` | **obfuscation**, not handled |
| svc gateway stubs `mov x16,xN; svc; cset; ccmp; csinv` (0x381e4, 0x3fcb0, 0x29bfac …) | 28 | number is an argument and there are no callers at all | dead code |
| Before the patch, 71 more `br`, 1 `svc` and 10 ladders were unresolved for the reasons fixed in `mvgdeob_patch/` | | | |

The 3,746 unresolved `blr` are outside this scope. From a pattern sample, most look like ObjC block invokes and
protobuf/C function pointers. About 140 compute the target with key arithmetic (iXGuard call hiding); these are the
entries into the large sub_ bodies listed above.

## 4. String encryption [S]+[E]
Pattern at each use:
`spin-lock(dword) ; if (!flag) { DEC(&blob, len, key[, keylen]); flag = done } ; unlock ; … sel_registerName(&blob[off])`.
The flag test itself is MBA-obfuscated, with rotated bit positions. Decryptors, all CFF'd:
`sub_4643AC` (RC4: 256-byte KSA plus PRGA, string key), `sub_2EC048`, `sub_5EA23C`, `sub_4854AC`, `sub_2A3294` (32-bit seed),
and `sub_40A6FC` (string key + length). Each blob is one shared string pool of up to 6.5 KB (selectors, class names,
dictionary keys, log text) and is decrypted once in place. Tool: `obf_tools/strdec.py` collects the (DEC, x0..x3) tuples
by constant propagation at every call site (18,980), keeps one decryption per blob, and runs each decryptor once in
Unicorn. All 787 blobs come out as printable text. The RASP code uses its own inline decryption (§6), which is not
included in this output.

## 5. Renamed ObjC classes and methods (`renames_apply.py`)
Evidence, strongest first:
1. **`__PRETTY_FUNCTION__` leak** (`obf_tools/pfmap.py`): for each `-[GCx y]` string, I take the referencing function.
   If it is an IMP, that is the method. If it is a sub_ reached by direct `b/bl/blr` from an IMP, I follow it back.
   `_block_invoke` strings name the block functions (84 blocks and outlined bodies).
2. **Global selector map**: 228 obfuscated→original selectors with zero conflicts, which propagates names to other
   implementers (`FCy7s8q2112`→`completeOperation`, `GNWZPJHPBd`→`loadConfigurationFromBOWithLicense:retryTimes:completion:`,
   `setB4OC6mJeKwR9:`→`setConfig:` …) and to property accessors.
3. **Self-names**: operation names passed to `-[GCSDKOperation setCurT_GDiodpd:]` (25 `GC*Operation` classes), queue labels
   (`GC*CollectorOperationQueue`), and NSError domains (`com.geocomply.risksentry.config.decryptor` …).
4. **RiskSentry features**: 23 classes conform to `<jRcYg71MlwJJ,pGietevld,HL6akkYMgDQ>` and their `-jBcvrZsca` returns
   the feature type: app_info(20), dnss(2), file_system_info(23), nets(10), proxy(25), device_uuid(4), pubIPs(13),
   location(17), device_connection_type(3), iden(18), device_info(19), ntp(16), cllIPs(12), traceroutes(1), sdk_info(21),
   wifi(11), os(5), nwq(9), ping_hosts(15), encryption_info(22), reqs(8), socket_metrics(26), vpn(7). These are named `GCRSFeature_<type>`.
5. **Descriptive names** [S-desc]: chosen from API usage, marked as not the vendor's names (`gtrLuv4udr`→`GCSysctlInfo`,
   `YduilTFT`→`GCNetworkInterfaceInfo`, `KJ4HERlo`→`GCSecureEnclaveKeyHelper`, `xLd2HhMPC`→`IXGuardRASP`, …).

Brief anchors resolved: `JR65AVj_` = **GCNetworkStatusMonitor** (`proxySettings`, `getNetworkSSIDInfo:`, …),
`mKT4aqHKmk` = **GCLocationManager** (the public-looking `GCLocationManager` metadata class is renamed here),
`i5TgNxcJ1c6w` = **GeoComplyClientInternal**, `uD2jXpKoP` = GCLocationOperation, `uj4MXtp7` = GCRiskSentryManager,
`PkOIwo9PJu` = GCRiskSentryDataPool, `qhXuw2ND3y6` = GCRiskSentryDataSubmitter, `vk5VVZSTT` = GCRiskSentryLogger,
`ZX8dhZcUg3`, `OldYiF0d9CxD`, `W5LrgKF0P` (= GCRSFeature_vpn) and `Kb9t4KNii` all call `CFNetworkCopySystemProxySettings`.
`gwDMgNszWQfE` implements `GeoComplyClientProtocol`/`MyIpService`/`BeaconScanner` and is the public facade (not renamed).

The script renames 136 class/metaclass symbols, 553 methods with real or derived selectors, 2,877 more methods with
the class part only (`-[GCLocationManager(mKT4aqHKmk) sel]`), 94 blocks/bodies, the 6 decryptors, and names all 7,317
decrypted strings `xs_<text>` with repeatable comments. Hex-Rays then shows `sel_registerName(&xs_willChangeValueForKey_)`.
I tested it on a private copy of the DB, which was not saved: 0 failed names. IDA 9.5 has no `idc.SN_FORCE`, so the
script uses `ida_name.SN_FORCE`.

## 6. Self-integrity / RASP
* **iXGuard ObjC RASP**, `+[xLd2HhMPC z1MH5mNw]` (0x520b94, 1,371 CFF edges), `+[… UVA2sgG3ptn]` (0x4ff274) and sub_503080 [S+E].
  They share a dlsym table built from inline-decrypted names at 0x8b3550 [E]: `mach_port_destroy/allocate/insert_right/extract_right,
  task_get_special_port, mach_msg` (exception-port / debugger checks), `_dyld_image_count/_dyld_get_image_header` (injected
  dylibs), `method_setImplementation/class_getInstanceMethod` (swizzle checks), `unmount`, `getenv`, `syscall`, `CCCrypt`,
  `SecKey*` (encrypting the report), `objc_msgSend…`.
  Observed in emulation [E]: `fopen("/opt/homebrew/bin/brew")` (iOS app on a Mac), `sysctl` name2oid for
  `security.mac.amfi.developer_mode_status` and `security.mac.amfi.launch_env_logging`, and `syscall(58)` (readlink).
  Raw `svc`s [S]: 8× `unlink` (write/delete test), 3× `__mac_syscall(policy, 2, …)` (sandbox/AMFI query), `unmount`
  (jailbreak write test) and `exit(1)`. There are 16 `brk #1` crash traps.
  `UVA2sgG3ptn` is **injected into ordinary getters** (`-[GCRiskSentryDataSubmissionScheduler oSdP_bhAzm5]`,
  `-[eBO_J0bXu0 WI2EPoBo]`, `-[jZxcC1OzOo4f q7KkvjCd00P]`), so the checks run at many points during execution. `z1MH5mNw`
  has no static reference [G: called through the dlsym/`performSelector` paths].
* **iXGuard Swift RASP**: sub_740F6C has its own dlsym table at 0x8cd290 (CryptoKit AES-GCM, `method_setImplementation`) and
  `__mac_syscall`. InitFunc_0 (0x739764) is a mod_init that hashes a 5-byte region under an MBA-keyed loop and compares the
  result with 0x6518F1E4 (code integrity [S/G]).
* **SDK-level detectors** (vendor code, not iXGuard): `GCDebuggerDetectionOperation` uses `sysctl(KERN_PROC_PID)` P_TRACED,
  `isatty(1)` and `ioctl(1,TIOCGWINSZ)`, controlled by a config flag "d dg flag". `GCJailbreakDetectionOperation`,
  `GCReverseEngineeringDetectionOperation` (`checkDYLDForLibs:`, `canOpenPort:`/`checkOpenedPort:shouldImprove:`, Frida
  ports [G]) and `GCCodeInjectionManager` are the others. `-[MvGq98WUPp9 Z0hQTRl2dq1G]` reports `kGCRootDetectedMethod`,
  and `running_processes` comes from `REzRvqMtF`. Results go into the geo packet; the SDK does not crash on them.

## 7. Files
* `re/geo/renames_apply.py`: IDAPython rename map (not run on the real DB).
* `re/geo/geo_decrypted_strings.json`: 787 blobs, 7,317 strings.
* `re/geo/mvgdeob_patch/{PROPOSAL.md, mvgdeob_geo.patch}`.
* `re/geo/obf_tools/`: `strdec.py`, `objcmeta.py` (ObjC metadata and per-method API fingerprints), `pfmap.py`,
  `genrenames.py`, `raspemu.py` (RASP emulator with svc/dlsym logging), `refscan.py`, `pretty.py`. These need inputs
  from the scratch run (o1.json = idaq `find_name` dump, objc.json).
