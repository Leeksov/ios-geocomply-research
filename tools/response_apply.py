# Proposed IDA names/comments for the GeoComplySDK submit+response path.
# READ-ONLY INTENT: do NOT run on the real DB. Run only against a throwaway idaq copy.
#   IDAQ_DB=.../GeoComplySDK_deflat2.i64 (copy) -> idat -A -S"response_apply.py" <copy>
# Companion to re/geo/response.md. Addresses are VA == file offset (same across deflat/deflat2).
import idc, ida_funcs

def setn(ea, name):
    f = ida_funcs.get_func(ea)
    if f:
        ea = f.start_ea
    idc.set_name(ea, name, idc.SN_NOWARN | idc.SN_FORCE)

def cmt(ea, text):
    idc.set_func_cmt(ea, text, 0)

# ---- function renames (role-descriptive; keep obf selector suffix as reference) ----
FUNCS = {
    0x40dd28: ("gc_PkgSubmit_postGeoPacket__mNYSYDLds",
               "GCPackageSubmissionOperation postGeoPacket: expiry guard #2 (w8Zqagz0R1_B -> "
               "TOO_LONG_FROM_GEOLOCATION_END); build processor (Xiq6lF3E); protect packet "
               "(PHFBpnCHgSz); expiry guard #3 (hTSMNtBamOS -> TOO_LONG_FROM_REQUEST_START_TO_END); "
               "varsPool[44]=@YES; slot21(txn counter)++; dispatch [processor Byo7Y9lOv:...]."),
    0x1eab8:  ("gc_Processor_postPacketDispatch__Byo7Y9lOv",
               "If request/body nil -> error 603 'An empty response received.' via "
               "[GCErrorFactory PSAT82Rzt0:603] + delegate f88R7U56y "
               "(didProcessPacketFailed:hasServerResponse:serverErrorCode:). Else -> R2ZrbcYUkD."),
    0x6d46e8: ("gc_Processor_chooseFlowV1V2__R2ZrbcYUkD",
               "Ogvi1ySWs==0 -> V1(jCwpQTw16); HVEU_fEv7G&1 (legacy) -> V1; else protected -> V2(ucjNJCY0)."),
    0x40c58c: ("gc_Processor_postPacketV2__ucjNJCY0",
               "Build GCCloudRequest: data=[packet body], detectip, hmac=[packet v6prBhUk], "
               "trace-headers=[self nplv8GzVgW:packet varsPool]; finalize WyvNKEBV; expiry->"
               "TOO_LONG_FROM_GEOLOCATION_END; [cloudService t7b7pM43bKx:req completion:]."),
    0x57ad54: ("gc_Processor_postPacketV1__jCwpQTw16",
               "Same as V2 but [cloudService uUSdVh_Rx9g:req completion:] (XML)."),
    0x5fcec:  ("gc_Processor_tryToParseToDict__r2JVZLVccGRy",
               "tryToParseToDictFromData:aesKeyData:packageDataService:. JSON{enc_res,enc_iv} -> "
               "hex-decode iv -> AES-256-CBC(per-req key) -> XML -> [pds process]. Log-only failures: "
               "'Data/aes Key input nil','Cannot decrypt to Json','res/iv is nil','res is invalid',"
               "'iv is invalid','Decrypting Response Failed'; returns nil on failure."),
    0x1b16a4: ("gc_Processor_fallbackToFlow1__d2J0tCqYIRLR",
               "fallBackToFlow1WithUnprotected_packet:currentFlow:cloudResponse:. nil->DecryptData/0; "
               "'<error_code>77</error_code>'->GCFlowErrorInfo 77 '1.0' + DecryptData/1; else DecryptData/2. "
               "Builds GCCloudResponse; delegate OfBxHjia7p2Q + uEmTzTOjq1RB (retry)."),
    0x5d2ad4: ("gc_Cloud_sendV2__t7b7pM43bKx",
               "CT application/json, Accept */*; Bearer jwt if DRudKL0_2 & token; trace headers; "
               "URL via OIimZoR2 (nil/host-empty -> 1400 GCCloudError); GCHttpTask + TLS pin; resume."),
    0x5173a0: ("gc_Cloud_sendV1__uUSdVh_Rx9g",
               "CT application/xml; Bearer jwt; URL via TAweynk8hJnx (-> 1400); GCHttpTask + TLS pin; resume."),
    0x2fc4cc: ("gc_Cloud_buildEngineURLV2__OIimZoR2",
               "Engine URL from config.ePqykYfMGLqc + ?s=1&encrypted=1&plain=0&detectip=; &h=hmac if "
               "gijKJMxhWfl8; 1403 if config nil, 1400 if hmac required+missing (domain GCCloudError)."),
    0x4fb74:  ("gc_Cloud_buildEngineURLV1__TAweynk8hJnx",
               "V1 engine URL builder; config.ePqykYfMGLqc; detectip=config.m9nn_eAD; "
               "1403 'Require configuration', 1400 'Require hmac for calling api.'."),
    0x6d8a94: ("gc_Cloud_errorWithCodeMessage__bFgUeYsUbET5",
               "NSError(domain='GCCloudError', code, userInfo={NSLocalizedDescriptionKey:msg})."),
    0x134c88: ("gc_ErrorMap_serverToClient__GNN_bflWmHFQ",
               "Map engine serverErrorCode -> client code. 0/1->0(SUCCESS); 2->607;3->609;6->605;"
               "10->604;13->608;17->640; 5/14/15/99/403/500/502/503/504->603; NSURLError "
               "-1001/-1003/-1004->603, -1005/-1009->602; else->600."),
    0x5ddef4: ("gc_GeoReqOp_start__k7f45eX2D9Y",
               "response=varsPool[11]; KiFCHyv00RK (ts/600); map serverErrorCode via GNN_bflWmHFQ; "
               "0->Q1BVh4u1U (DidFinishWithResponse: -> didGeolocationAvailable:); else->DJDwbBB7KL "
               "'SERVER_ERROR' (-> didGeolocationFailed:); nil response -> generic DJDwbBB7KL."),
    0x124d70: ("gc_GeoReqOp_validateRespTs__KiFCHyv00RK",
               "tsMode=config.AiUyPrJdZ4U; compare XbxA4qwxOo(local) vs response.GRe43En0OYQ; drift -> "
               "NSError(com.geocomply.iosclient,600,'Geolocation Service response received. Details: ts= %@'); "
               "storeEngineTsState hnWBuO5zC {1 ok/2 drift(mode2); 3 drift/4 ok(mode1)}; returns true only on "
               "mode2 drift (op fails here)."),
    0x45607c: ("gc_ErrorFactory_errorWithCodeMessage__PSAT82Rzt0",
               "GCErrorFactory errorWithCode:message: (used for 603 'An empty response received.')."),
    0x5f0200: ("gc_PkgSubmit_didProcessPacketFailed__f88R7U56y",
               "delegate didProcessPacketFailed:hasServerResponse:serverErrorCode:."),
    0x332b18: ("gc_PkgSubmit_completeOpExpired__Ur3HgubfF6RU",
               "completeOperationWithGeolocationExpiredError:."),
}

for ea, (name, c) in FUNCS.items():
    setn(ea, name)
    cmt(ea, c)

print("response_apply.py: proposed %d function names/comments (not auto-saved)." % len(FUNCS))
