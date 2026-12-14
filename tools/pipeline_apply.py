"""Proposed IDB names/comments for the geolocation request pipeline (re/geo/pipeline.md).
Read-only proposal: NOT run against the real DB. Apply with idaq/IDAPython if desired.
All names [S] static/decompiled; vars-pool slot meanings cross-checked with architecture.md.
"""
import idc

# (ea, name, comment) — function renames for the pipeline methods
FUNCS = [
    # --- GCOperationManager (gA9A9p7ojY) ---
    (0x49e8c4, "GCOperationManager_buildOperationDAG",   "gvO7LpSd(license,checkingCfg,varsPool,delegate): builds+wires all ops, returns ordered NSArray"),
    (0x6eef94, "GCOperationManager_buildLicenseOp",      "g0M1TmfqZ: alloc GCLicenseOperation"),
    (0x1b3f90, "GCOperationManager_enqueueGeoOps",       "K14Wh5e_uG: licenseOp + buildOperationDAG + addOperations:waitUntilFinished:0"),
    (0x14ce60, "GCOperationManager_enqueueGeoOps_noLic", "qPGFK4s3: same with licenseOp=nil (cached-config path)"),
    # --- GCSDKOperation base (dUmBzyZk_) ---
    (0x3c1588, "GCSDKOperation_initWithVarsPool",         "obtbP6ZFDR6: setVarsPool + timeRecorder=[varsPool objectForVar:28]"),
    (0x6685e0, "GCSDKOperation_start",                    "logs '<name>.start'; op-gate via varsPool slot13"),
    # --- GCVarsPool (gC9IBVHtXfn1) ---
    (0x3cf700, "GCVarsPool_objectForVar",                 "aEwd8kb9(NSInteger): switch slot->getter (see pipeline.md s2)"),
    (0x5bce8,  "GCVarsPool_init",                         "alloc internal CfRcu7aI NSMutableDictionary"),
    # slot getters (comment = slot meaning)
    (0x69c2d8, "GCVarsPool_customFields_slot0", "varsPool slot 0 = customFields"),
    (0xa1184,  "GCVarsPool_license_slot2",      "varsPool slot 2 = license string"),
    (0x5d7150, "GCVarsPool_gcLicense_slot3",    "varsPool slot 3 = GCLicense (KI5D1W9b6E)"),
    (0x2eced0, "GCVarsPool_configuration_slot4","varsPool slot 4 = GCConfiguration (B7ky_3p3)"),
    (0x6e0614, "GCVarsPool_userId_slot7",       "varsPool slot 7 = userId"),
    (0x368198, "GCVarsPool_reason_slot9",       "varsPool slot 9 = geolocationReason"),
    (0x2937d4, "GCVarsPool_timeRecorder_slot28","varsPool slot 28 = GCTimeRecorder"),
    (0x6b8d24, "GCVarsPool_sessionID_slot25",   "varsPool slot 25 = userSessionID"),
    (0x3d7a88, "GCVarsPool_reasonCode_slot47",  "varsPool slot 47 = GCReasonCode"),
    # --- GCPackageSubmissionOperation (dcEs18oyiwkR) ---
    (0x82db8,  "GCPackageSubmissionOperation_start",          "wait sensors, expiry guard, buildSubmitPacket, postGeoPacket"),
    (0x6dda9c, "GCPackageSubmissionOperation_buildSubmitPacket","vk5yTy66q9: build GCPackageDataService, HV/HV2 check"),
    (0x40dd28, "GCPackageSubmissionOperation_postGeoPacket",  "mNYSYDLds: factory->GCGeoPacketProcessor, R2ZrbcYUkD"),
    # --- GCGeoPacketProcessor (pcJR1sfDZ) ---
    (0x56bba0, "GCGeoPacketProcessorFactory_make",   "Xiq6lF3E: alloc processor, retries=[config mt7wwqF971] (ios_maximum_retry_time)"),
    (0x6d46e8, "GCGeoPacketProcessor_choosePostFlow","R2ZrbcYUkD: varsPool HVEU_fEv7G ? postPacketV1 : postPacketV2"),
    (0x40c58c, "GCGeoPacketProcessor_postPacketV2",  "ucjNJCY0: JSON; build GCCloudRequest -> cloudService send(aK_1)"),
    (0x57ad54, "GCGeoPacketProcessor_postPacketV1",  "jCwpQTw16: XML; build GCCloudRequest -> cloudService send(byte_8C8668)"),
    (0x1b16a4, "GCGeoPacketProcessor_processUnprotectedPacket","d2J0tCqYIRLR: error_code 77 flow-error; GCCloudResponse; delegate didProcess/failed"),
    # --- GCCloudService (x15RL8wm9) ---
    (0x5d2ad4, "GCCloudService_postJSON", "t7b7pM43bKx: Content-Type application/json, Accept */*, Bearer jwt?, URL, GCHttpTask; err1400"),
    (0x5173a0, "GCCloudService_postXML",  "uUSdVh_Rx9g: Content-Type application/xml, Bearer jwt?, URL, GCHttpTask; err1400"),
    # --- GCGeoLocationRequestOperation (k7f45eX2D9Y) ---
    (0x5ddef4, "GCGeoLocationRequestOperation_start",        "validate response; Q1BVh4u1U success / DJDwbBB7KL SERVER_ERROR"),
    (0x124d70, "GCGeoLocationRequestOperation_validateResponse","KiFCHyv00RK: ts/drift check -> NSError 600; persist engine ts"),
    # --- GCGeoPacketBuilder (gCHo20Xj) ---
    (0x5fffcc, "GCGeoPacketBuilder_buildRequestXML",  "gG5t7Q3sy: ~72k instrs, serializes GCPackageDataService to XML (disasm-only)"),
    # --- op starts (role comments) ---
    (0x1b6d0,  "GCLicenseOperation_start",         "parse varsPool slot2 license -> GCLicense (version/host/log_endpoint)"),
    (0x2b5e8c, "GCConfigurationOperation_start",   "fetch+parse engine config -> varsPool slot4 GCConfiguration"),
    (0x2c5f8c, "GCCheckingConfigurationOperation_start","check cached config validity"),
    (0x682044, "GCExtraInfoOperation_start",       "device extra info + bluetooth status"),
    (0x476314, "GCLocationOperation_start",        "CoreLocation acquisition via GCLocationManager"),
    (0x169fdc, "GCMoreInfoOperation_start",        "device signals: battery/screen/locale/disk/os"),
    (0x48770c, "GCDnsInfoOperation_start",         "DNS resolve (YduilTFT ifaces, u7sYCQygD0S resolver)"),
    (0x2bf80,  "GCDNSValidationOperation_start",   "validate DNS vs well-known servers"),
    (0x6c1f98, "GCCellularIPOperation_start",      "true-IP over cellular"),
    (0x55c730, "GCEthernetIpOperation_start",      "true-IP over wifi/ethernet"),
    (0x6fcd88, "GCSntpOperation_start",            "SNTP network time (u7sYCQygD0S)"),
    (0x26d5e8, "GCNetworkServiceOperation_start",  "start GCNetworkStatusMonitor (proxy/VPN/ifaces)"),
    (0x45625c, "GCRunningProcessOperation_start",  "enumerate running_processes"),
    (0x5f7344, "GCNetwork602ErrorOperation_start", "collect prior 602 network errors"),
    (0x2cfc80, "GCLogSubmissionOperation_start",   "upload collected logs"),
    (0x280e0c, "GCWifiInfoOperation_start",        "Wi-Fi info (event-driven, not in DAG)"),
]

def apply():
    for ea, name, cmt in FUNCS:
        idc.set_name(ea, name, idc.SN_NOWARN | idc.SN_FORCE)
        if cmt:
            idc.set_func_cmt(ea, cmt, 1) if hasattr(idc, "set_func_cmt") else idc.set_cmt(ea, cmt, 1)

if __name__ == "__main__":
    apply()
    print("pipeline_apply: applied %d names" % len(FUNCS))
