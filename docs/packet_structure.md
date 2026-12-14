# GeoComply V1 geo-packet builder — reconstructed XML structure

Full reconstruction of the legacy **V1 (XML) geolocation packet** emitted by
`-[gCHo20Xj gG5t7Q3sy]` (**GCGeoPacketBuilder**, 0x5fffcc–0x646040, ~286 KB / 71709 insns).
Builds on `builder_refs.json` / `builder_fields.md` (the ordered string/selector catalogue) and
extends `analyze_builder.py`. Full Hex-Rays on this method crashes IDA, so it was recovered
statically: the small emitter helpers were decompiled individually (headless `idaq.sh`), the
71709-instruction body was walked as a program, and the XML tree was rebuilt from the writer's
nesting primitives. Confidence: **[S]** static/decompiled, **[E]** emulated-equivalent, **[G]** guess.
Addresses are file offsets in `out/geo_iter2/GeoComplySDK.deob` (= `samples/geo/GeoComplySDK_deflat2.i64`).

> Companion docs: packet build/submit pipeline `pipeline.md` (§3 model, §3.2 names the helpers),
> detector/collector internals `detections.md`, RiskSentry collectors `risksentry.md`,
> class/selector rename map `architecture.md`.

---

## 1. Method — how this was recovered

`gG5t7Q3sy` is **still control-flow-flattened** (iXGuard CFF was *not* removed on this giant method).
A `NSInteger` state lives at `[x19,#0x614]`; one dispatcher at **0x609018** reads it, bounds-checks
`state ∈ 0..0x65d` (1630 states) and jumps through a signed-offset jump table at **0x646040**
(`target = 0x60902c + int32(table[state])`). Most blocks end with a *constant-folded* direct
`b <block>` (= `dispatch(state)`); only two-way blocks do `csel w8,#A,#B ; str w8,[x614] ; b 0x609018`.

The method does **not** call the per-section helpers listed in pipeline.md §3.2 (`eA7g9p2a` 0x33460 is
the HMAC-SHA256 hasher, etc.) — it inlines the *entire* serializer. Field emission is 100% dynamic
ObjC: `sel_registerName(<pool string>)` + `objc_msgSend` (stubs resolved: 0x74d3a8=`sel_registerName`,
0x74d0f0=`objc_msgSend`, …). Selector names are pool-indexed (`base + offset`), decrypted from
`geo_decrypted_strings.json` / `arch_tools/pool_strings.json`.

Reconstruction steps (tools in the session scratchpad):
1. **Identified the XML writer object** `[x28+0x6f0]` = `alloc_init` of class **`CwvymC01`** (super
   `ZCbDh04_7e`) at 0x61ea94, and decompiled its verbs (§2).
2. **Walked the state machine** from the body entry 0x6281bc: decoded every block, resolved direct and
   `csel`-dispatch successors through the jump table, visiting **1624 / 1630** dispatch targets
   (1705 blocks). Writer calls were recognised by receiver = `[x28+0x6f0]` and resolved selector.
3. **Recovered tag names & value sources** by tracking the `objc_msgSend` arg registers (keys are
   plain `__cfstring`s, or built by `[NSString stringWithFormat:@"<tag>"]` — the format literal is the
   tag), and the value-producing getter for each leaf.
4. **Recovered nesting** from the writer's `level` ivar: `startElement` does `level++`, `endElement`
   `level--`. A fixpoint over the CFG assigned a consistent `level` to every block (only **2** of 1705
   conflicts), giving each emitted tag its true depth → the tree below.

Result: **868** leaf writes + **252** start-element + **249** end-element + **66** text writes recovered;
**563** distinct tag names resolved (112 remain dynamic/runtime-built). This matches the 773-key
catalogue in `builder_fields.md`.

---

## 2. The XML writer — `CwvymC01` (an element-stack stream writer) [S]

`CwvymC01` (super `ZCbDh04_7e`; ivars `NSMutableString MG23B1Z6` output buffer, `int level`,
`BOOL rE1h8lcQkNP` open-start-tag flag, `BOOL TToGOzU196`, `NSMutableArray uZlm5S_JuA` element stack,
`NSString M_jM6FAq31h` current tag, `K2av5mS2cAE`). The builder drives it with four verbs:

| verb (selector) | impl | meaning |
|---|---|---|
| `rBm8jnBu5D:`(name) | 0x93a04 → `w382CUoTrh:0:name` | **startElement** `<name …>` — push, `level++` |
| `A_5Z8DOM7:`(name, value) | 0x1a230 → internal `0:name:value` | **writeLeaf** one-shot `<name>value</name>` (no depth change) |
| `fRh4ZPaW:`(value) | 0x448370 | **writeText** — closes the open start tag and appends escaped text into the current element |
| `O5AgWLlmJ` | 0x51b77c | **endElement** `</name>` — pop, `level--` |

So a leaf field appears either as one `A_5Z8DOM7:` call (the common case, 868×), or as a
`rBm8jnBu5D:` / `fRh4ZPaW:` / `O5AgWLlmJ` triple (used when the value needs computation, e.g. a
`csel '1'/'0'` boolean, 66×). A container element = `rBm8jnBu5D:` … children … `O5AgWLlmJ`. Nesting is
exactly the balance of these, tracked by `level`. (`flush`/`close` are no-ops in this build; the buffer
is read out by the caller — see pipeline.md §3.2 postPacketV1.)

Value sources seen: `A_5Z8DOM7:`/`fRh4ZPaW:` second argument. Common producers — `objectForKey:` /
`objectForKeyedSubscript:` (reads a collected blob out of a `GCDataStorage` dict), `aEwd8kb9:`
(= varsPool `objectForVar:`), `stringWithFormat:` with a `%…f/%ld/%@` formatter, `stringValue` /
`integerValue` / `boolValue` / `UUIDString` / `absoluteString`, and class getters on the
`GCPackageDataService` (`MvGq98WUPp9`) model and the sub-models.

---

## 3. V1 packet — reconstructed element tree [S; deep nesting under aggregate containers [S-partial]]

Indentation = XML nesting (parent element). `x<N>` = the tag is emitted `N` times (loop/array, e.g. one
per interface / location / metric). `# …` after a leaf = the recovered **value source** (a `getter`
name, a `const`, `fmt <specifier>`, or `varsPool objectForVar:`). The packet root is **implicit** — the
builder emits a flat top-level set of fields and section elements (no single wrapping tag inside this
method; the body/`Content-Type: application/xml` envelope is added by `GCCloudService` V1 post).

```
<packet>
  ts x10   # fmt %.0f
  config_flow   # const '2'
  config_ver   # fmt %f
  license_ver
  flow   # getter dbG5GuDUfjk
  <ip> x2
    err   # const '203'
  <connected_wifi> x2
    bssid
    ssid
    ts
    s_type
    (dyn)
  <objc_words>
    learned
    ts   # fmt %.0f
    dur   # fmt %.0f
    hv
    cache   # getter a4yZF6PG8
  <lang_dict>
    ts   # fmt %.0f
    dur   # fmt %.0f
  <bid>
    hv
  <tid>
    hv
  <ub_id_token>
    hv
    change
  <fwpts>
    chase
  <audio_session>
    ts   # fmt %.0f
    dur   # fmt %.0f
    mode
    volume   # fmt %f
    sample   # fmt %f
    io_buffer   # fmt %f
    out_channels   # fmt %ld
    in_channels   # fmt %ld
    in_gain   # fmt %f
    category   # inputNumberOfChannels
    in_latency   # fmt %f
    out_latency   # fmt %f
    share_policy   # fmt %ld
    render_mode   # fmt %ld
  <cell_info>
  <vpn_connection> x2
    is_vpn_connected
    src
    nw_vpn
    nw_protocol
    system_vpn
    system_protocol
  <vpn_connection_2>
    is_vpn_connected   # fmt %d
    protocol
  <bluetooth_adapter>
  <beacons>
    duration   # const '-1'
  <diagnostics>
  <heading>
  <geolocation_timeout>
  <prev_engine_response>
    <adaptive_config_level>
  <auto_regeo>
  <tz>
  <ntp> x2
    event
    offset   # fmt %.0f
    (dyn)   # fmt %.0f
    ntp_ts   # fmt %.0f
    utc_date
    ntp_utc_date
    local_date
    ntp_local_date
    ntp_roundtrip   # fmt %.0f
    host
  <sdk>
    v   # getter version
    own   # const 'gdk'
    h   # getter gijKJMxhWfl8
    build_number   # buildNumber
    build_date   # getter buildDate
  <os>
    os_name   # getter systemName
    major   # getter major
    minor   # getter minor
    patch   # getter patch
    device_name   # getter wk1iFv_pv53
    machine
    kernel
    build
    chip
    type
    arch
    date
    start   # fmt %.0f
    age   # fmt %.0f
    days   # fmt %ld
  <session_id>
    retry   # const 'PACKET_RETRY_TEMPLATE'
    id   # getter tinbtfFna
  <sres>
    brightness   # fmt %f
    dark   # fmt %lu
  <rooted>
  <rtp_list>
    hv
    ts
  <os_plist>
    os_name
    major
    minor
    patch
    type
    bi
    bv
    image
  <hw_info>
  <sec_enc>
    avaiErr   # fmt %ld
    probeErr   # fmt %ld
    pubKey   # integerValue
    keyGenErr   # fmt %ld
    prvKeyErr   # fmt %ld
    sigLen   # fmt %lu
    signErr   # fmt %ld
    sigErr   # fmt %ld
    tamper   # integerValue
    encErr   # fmt %ld
    encText   # integerValue
    decErr   # fmt %ld
    verified   # integerValue
    keyDelErr   # fmt %ld
  <cx_calls>
    count   # fmt %lu
  <ui_access>
    b_text   # fmt %ld
    r_motion   # fmt %ld
    v_auto   # fmt %ld
    a_touch   # fmt %ld
    r_transp   # fmt %ld
    darker   # fmt %ld
    p_ear   # fmt %ld
    s_ctrl   # fmt %ld
    g_acc   # fmt %ld
    v_over   # fmt %ld
    spk_scr   # fmt %ld
    spk_sel   # fmt %ld
  <windows> x2
  <proc_env>
  <gpu>
    name
    arch
    u_mem
    r_trace
    max_buf
    family
    tmem
    max_tptg
  <custom_fields>
    <custom_field>
      id   # const 'risk_sentry'
  <anti_spoof>
    <pss>
      version   # const '1.0'
      (dyn)   # const '0'
      os   # const 'ios'
    <env>
      os   # const 'ios'
      <feature> x3
        id   # const 'rooted'
        method   # const 'Missing detected method'
        path   # const 'Missing fail path'
    <debug>
      lldb_attached   # getter X9kp6xbA2m0
      process_id   # fmt %d
      process_debugged   # getter QCd8jDjfvlB
  <initial_req>
    session_id
  <proxy>
    type   # objectForKey:
    host
    port
  <provisioning_profile> x2
    path   # getter QkyCog32m
    md5   # getter PoS12aAP0
    ts
  <store_receipt> x2
    type   # getter squgcVJ9T
    path   # getter sSssB1xIM
    ts   # getter sSssB1xIM
  <dns> x2
  <machine_name>
  <app_bundle>
    bundle_identifier   # getter identifier
    version   # getter version
    build   # buildNumber
    is_ext   # buildNumber
    ext_class   # getter CmH5b9_jE
    ts
    install_ts
  <corelocation_callbacks>
  <last_known_location>
  <dns_resolving>
    count   # fmt %ld
  <http_metrics>
    <http_metric>
  <temporal_http_metrics>
    <metric>
  <screens>
  <scenes>
  <audio>
  <touch_screen_events>
  <battery> x2
    state   # getter state
  <locale>
    preferred_lang   # componentsJoinedByString:
    use_metric   # getter usesMetricSystem
    lang_code   # languageCode
    country_code   # countryCode
    calendar   # calendarIdentifier
  <app_process>
    ts
    (dyn)   # getter name
    processor   # fmt %lu
    active_processor   # fmt %lu
    memory   # fmt %lu
    run_on_mac   # fmt %lu
    mac_catalyst   # fmt %lu
    low_power_mode   # fmt %lu
    env_user   # getter pUjGKG3D
    env_home   # getter uS7okJ2OVS
  <cell_ip> x2
    err   # const '204'
  <pub_ip> x2
    err   # const '204'
  <pub_ips>
    if   # getter nV5zZ1V_5iDT
    max   # fmt %ld
    count   # fmt %ld
    err   # fmt %ld
    (dyn)   # fmt %ld
  <cell_ips>
    if   # getter nV5zZ1V_5iDT
    max   # fmt %ld
    count   # fmt %ld
    err   # fmt %ld
    (dyn)   # fmt %ld
  <device_orientation>
  <network_change>
    max   # fmt %ld
    count   # fmt %ld
    ver   # const '2'
  <capture_device>
  <integration>
    object
    delegate
    main_queue
    init_at
    age
    req_in_sec
    min_os
    query_schemes
    xcode_build
    full_screen
    privacy
    mac_os_build
    bg_modes
    arbitrary_loads
  <funs>
  <reason_code>
    (dyn)
  <hv>
  <metrics>
    <metric>
      category   # const 'scan_beacons_continously'
  <location_property>
  <loc_app_states>
  <boundary>
    latest_ver
  <long_age_location>
  <ping_datas>
  <runtime_impl>
    error   # const '1'
  <invalid_certs>
    count   # fmt %ld
  <foreground>
    (dyn)   # fmt %.0f
    dur   # fmt %.0f
    geolocating   # fmt %.0f
    active_indoor   # fmt %.0f
  <app_attest>
    state   # fmt %ld
    <challenge>
      (dyn)   # const '203'
    <attestation>
      (dyn)   # const '203'
    <verification>
      (dyn)   # const '203'
    <assertion>
      (dyn)   # const '203'
  <b_http>
    max   # fmt %ld
    count   # fmt %ld
  <ikv_store>
    ext
    local
    ts   # fmt %.0f
    d_dur   # fmt %.0f
    c_dur   # fmt %.0f
    s   # fmt %ld
  <optional_fw>
    count   # fmt %lu
  <simulation>
    <mod_pre>
    <usb_connection>
      battery_state
    <installed_apps>
      error_code
      message
    <installed_tweaks>
      error_code
      message
    <app_hooked>
    <network_interfaces>
      count   # fmt %ld
    <events>
  <cl>
    (dyn)   # const
  <pfw>
  <rs_trigger>
  <latencies>
  <clsn>
  path x3   # objectForKeyedSubscript:
  (dyn) x50   # objectForKeyedSubscript:
  <jailbreak>
  <dlib_info>
    fname   # fmt %@
    sname   # fmt %@
  <lib_path>
    name   # fmt %@
  <lib_ids>
    name   # fmt %@
  <lib_ver>
    name   # fmt %@
  <httpca>
    at_config
    ts
  <hv2>
  <invalid_locations>
  <event> x8
    (dyn) x2   # const 'previous.availabledata.sent'
    session_id   # getter U4LTdc3PZql
  previous.configuration.end   # stringValue
  previous.configuration.start   # stringValue
  buffer_time   # stringValue
  geolocate_in   # stringValue
  api_calling_ts   # stringValue
  <network_interface>
    protocol
    address
    destination
    netmask
    status
    ipkts
    opkts
    ibytes
    obytes
    mtu
    baudr
    change
    colls
    ierrs
    oerrs
    iqdrs
    imcasts
    omcasts
    noproto
  pci
  ppi
  count x4   # const '0'
  <tweak>
    hooked_id
    name   # componentsJoinedByString:
  <app>
    bundle_id
  <ikv_uuid>
    (dyn)   # const '203'
  <ikv_dev_uuid>
    (dyn)   # const '203'
  <ikv_objc>
    (dyn)   # const '203'
  <ikv_model>
    (dyn)   # const '203'
  <ikv_if_adr>
    (dyn)   # const '203'
  num x4   # fmt %ld
  hv x5   # getter wk7K3R9dBa
  <val> x4
  val   # getter cLjnm8yVA
  <c_ifs>
    count   # fmt %ld
  <c_if>
  <b_host>
    event
    name
    ts   # fmt %.0f
  <b_if>
    name
    type
    s_ip
    l_ip
    err   # stringValue
    dur   # fmt %.0f
  os_err   # fmt %ld
  key_id x3   # assertionErrorCode
  uuid   # assertionErrorCode
  value x3   # assertionErrorCode
  err x14   # fmt %ld
  http_err x2   # fmt %ld
  req_ts x2   # fmt %.0f
  res_ts x2   # fmt %.0f
  team   # fmt %.0f
  env   # httpErrorCode
  submit x3   # fmt %ld
  key_err   # fmt %ld
  att_err   # fmt %ld
  len   # fmt %ld
  challenge   # httpErrorCode
  last_sec_req   # fmt %ld
  <host> x3
    name
    port   # fmt %ld
    ts   # fmt %.0f
    err   # fmt %ld
    oss   # fmt %ld
    ret   # fmt %ld
  <cert> x2
  <host_certs>
    count   # fmt %ld
  <traffics>
    count   # fmt %ld
  <traffic>
    event
    type
    port   # fmt %ld
    ts   # fmt %.0f
    dur   # fmt %.0f
  auth   # getter Mws3Xtm2_H
  js   # getter iFKsaxo4L
  url   # absoluteString
  cert   # absoluteString
  host x7   # getter KC_D51F03WIT
  <method2>
  <method> x4
  <ping>
  <distance>
    ver
    start   # fmt %.0f
    duration   # fmt %.0f
    error   # fmt %ld
    raw   # fmt %.2f
    minus_speed   # fmt %.2f
    minus_max_speed   # fmt %.2f
  <in_state>
    ver
    start   # fmt %.0f
    duration   # fmt %.0f
    error   # fmt %ld
  <read>
    ver
    start   # fmt %.0f
    duration   # fmt %.0f
    error   # fmt %ld
  <write>
    ver
    start   # fmt %.0f
    duration   # fmt %.0f
    error   # fmt %ld
  <download>
    ver
    start   # fmt %.0f
    duration   # fmt %.0f
    error   # fmt %ld
  <api>
    ver
    start   # fmt %.0f
    duration   # fmt %.0f
    error   # fmt %ld
    http_status   # fmt %ld
    http_error   # fmt %ld
  <file> x2
    ver
    size   # fmt %@
    hash   # getter bMsLeQS2
    polygons   # fmt %ld
    areas   # fmt %ld
    points   # fmt %ld
  <user_default>
    count   # fmt %ld
  <key>
    value
  <metric> x5
    category   # const 'warmups'
  <scanning_flow>
  input
  <ip_changed>
    ack_ts   # fmt %.0f
  <faas_fields>
    dur   # fmt %.0f
    machine_name
    <hardware>
      machine_name
    <system>
      up_time
      dyld_image_list
      temperature_unit
    <locale>
      apple_language
      currency
  device_name
  <volumes>
    count   # const '0'
    cache_root_volume_names
  cache_root_volume_names   # getter xyZ8fIQb
  <volume>
    (dyn)
    directory
    file_num   # fmt %ld
    sys_num   # fmt %ld
    blk   # fmt %llu
    bfr   # fmt %llu
    bav   # fmt %llu
    fls   # fmt %llu
    ffr   # fmt %llu
  <fun>
  min_os   # getter A1W6ueJvPw
  query_schemes   # getter t9RIIupBdAM8
  xcode_build   # getter dQc_qH48gsl
  full_screen   # getter dQc_qH48gsl
  privacy   # getter Mb_wkBJk
  mac_os_build   # getter f8rDm3F_eq
  bg_modes   # getter jt9KqEIH7
  object   # getter VxaC5f0Y7FQ
  delegate   # getter ki3U7Q9J
  main_queue   # getter ki3U7Q9J
  init_at   # getter hsuR30us
  age x2   # getter nMyXxe8s
  req_in_sec   # getter hyMMPLn3N
  <(dyn)> x4
    ts
    (dyn)
    pos
    type
  type x2   # getter type
  pos   # getter position
  <network>
    type   # getter xl_KSxA5FUxY
    (dyn) x8   # fmt %.0f
    reason   # getter cw4clsKoQ
    src
    if_name
    ifs
    gateways
    is_virtual   # getter reachableGateways
    pub_ip
    cell_ip
    my_ip
  s_type x2   # getter securityTypeString
  interface x4   # getter eaDmVoPd
  duration x4   # fmt %.0f
  host_ip
  dns_time
  host_ip_age
  <absolute_alt>
    count   # fmt %lu
    force   # fmt %lu
    plist   # fmt %lu
    permission   # fmt %lu
  <value> x2
    (dyn) x3
    ts   # fmt %.0f
    occasion
  <simulated_location>
    speed
    acc
    long
    isSimulatedBySoftware
    vertical_accuracy
    speed_accuracy
    lat
    date
    course
    ellipsoidalAltitude
    floor
    isProducedByAccessory
    alt
    course_accuracy
    (dyn)
    dist_to_last_known_location
    speed_to_last_known_location
  <files>
  <dirs>
    count   # fmt %lu
  <dir>
    path
  <touch_screen_event>
    gesturers   # fmt %ld
    radius   # fmt %f
    radius_tolerance   # fmt %f
    class
    display
    (dyn)   # fmt %.0f
    tapCount   # fmt %ld
    type   # fmt %ld
    altitudeAngle   # fmt %f
  display   # getter display
  class   # getter rJIc6UkBO
  <output>
    type
    (dyn)
    uid
  uid   # getter UID
  trigger   # fmt %.0f
  scene_count   # fmt %lu
  window_count   # fmt %lu
  <scene>
    capture_state   # fmt %ld
    activation_state   # fmt %ld
    uiscreen_is_captured   # fmt %ld
    window_count   # fmt %ld
  <window> x2
    is_key_window
    is_hidden
    window_level   # fmt %.0f
    alpha   # fmt %.2f
    is_opaque   # fmt %.2f
    size   # fmt %.2f
    uiscreen_is_captured   # fmt %ld
    root_vc   # fmt %ld
  <screen>
    size   # fmt %.0fx%.0f
    is_captured   # fmt %.0fx%.0f
    mirror
    scale   # fmt %f
    n_scale   # fmt %f
    n_size   # fmt %.0fx%.0f
    br   # fmt %f
    max_fps   # fmt %d
  calib   # fmt %f
  c_edr   # fmt %f
  p_edr   # fmt %f
  w_swd   # fmt %f
  mirror   # fmt %.0fx%.0f
  <http_metric> x2
  <dns_validation>
  dns_servers x2
  domain x3   # getter host
  start_ts
  ip x3   # objectForKeyedSubscript:
  pass   # getter dziqDq2Z
  server   # objectForKeyedSubscript:
  <fallback>
    error_code   # fmt %ld
    srv_error_code   # fmt %ld
    http_error_code   # fmt %ld
    clnt_error_code   # fmt %ld
    flow_ver   # getter mNctLfW1E
  <callback>
    (dyn)   # objectForKeyedSubscript:
    ts   # objectForKeyedSubscript:
  status   # stringValue
  error   # getter localizedDescription
  code   # fmt %ld
  <suspicious_events>
    host_subscribed
    transaction_initiator
  triggered_transaction   # const '1'
  <feature> x2
    id   # const 'reverse_detected_ports'
    ports
  error_code   # stringValue
  method   # objectForKey:
  <custom_field>
    id
  <phone> x2
  <reason>
  <uname>
  <processes>
  <env>
    key
    val
  <call>
    uuid
    outgoing   # UUIDString
    connected   # UUIDString
    ended   # UUIDString
    on_hold   # UUIDString
    ts   # fmt %lld
  <rtk_list>
    hv
    ts
  <rtk>
  <rtp>
    err   # fmt %@
    att   # fmt %@
  <ex_rt_methods>
    methods   # componentsJoinedByString:
  <ex_method>
    id   # fmt %@
    detected   # const '0'
    reason
  detected   # const '1'
  reason   # objectForKeyedSubscript:
  last   # getter ZPGRjD3DiS
  seq   # fmt %ld
  config_level_name
  <user_session_id>
  <token>
  <akey>
  <os_vers>
  <ver>
    os_name
    major
    minor
    patch
    machine
    kernel
    build
    chip
    type
    arch
    date
    start   # fmt %.0f
    age   # fmt %.0f
    days   # fmt %ld
  ntp_local_date x2   # getter wKpX2Myv
  local_date x3   # getter kWDzymeVXr
  ntp_utc_date x2   # getter NN7YxuwnK9
  utc_date x3   # getter O55IEAoOw
  offset
  ntp_ts
  ntp_roundtrip
  <cached_device_uuid>
  <third_device_uuid>
  <second_device_uuid>
  <first_device_uuid>
  <device_uuid>
    config
    users   # fmt %ld
  <step_up>
    level
    (dyn)
  validity_duration   # objectForKeyedSubscript:
  max
  changes
  filter
  available
  event x2
  <location_update>
    count   # fmt %ld
  <location>
  <location_history>
    count   # fmt %ld
  <beacon>
    uuid   # objectForKey:
    major   # stringValue
    minor   # stringValue
    distance
    rssi
    txPower   # const '-59'
  request_count   # fmt %ld
  observed_date   # objectForKey:
  observed_ts   # fmt %.0lf
  scan_time   # fmt %.0lf
  protocol
  is_vpn_connected
  <ikcs>
    <ikc_uuid>
      val
      cdate
      mdate
      sync
      err
    <ikc_dev_uuid>
      val
      cdate
      mdate
      sync
      err
    <ikc_objc>
      val
      cdate
      mdate
      sync
      err
  <fwpt>
    name
    min
    max
    size
  <mt>
    name
    val
    i0
    i1
    orig
    h
  <device_connection_type> x2
    src
  bssid x2
  ssid x2
  speed_to_simulated_location   # objectForKeyedSubscript:
  dist_to_simulated_location   # objectForKeyedSubscript:
  speed_to_last_known_location   # objectForKeyedSubscript:
  dist_to_last_known_location   # objectForKeyedSubscript:
  alt x2   # fmt %.6f
  lat
  lon
  acc
```

**Reading the tree as the field → {source, parent} table:** each leaf line *is* a row — its `parent`
is the enclosing `<element>` (indentation), its `source` is the inline `# …` annotation. The full
894-row (parent, name, kind, source, pc) dump lived in the analysis TSV; the tree above is its
rendering and is the authoritative form.

### 3.1 Top-level children of the packet (flat) [S]
Simple leaf fields emitted at the root: `ts`(epoch, `%.0f`), `config_flow`(=2), `config_ver`,
`license_ver`, `flow`, plus the per-run scalars shown at indent-1 above.
**128 distinct top-level section elements** are emitted: see the `<…>` entries at the first indent in §3.

---

## 4. Field → detector/collector cross-link + emission condition

Each top-level section maps to the collector/detector that produces its data (owned by
`detections.md` / `risksentry.md` / `pipeline.md`), and the server-config flag that gates it.
**Emission conditions:** at the leaf level, every field sits behind the CFF `csel` state machine, so a
precise per-leaf predicate is not individually decodable from the flattened body; the meaningful gate
is the **section-level config flag** below (and the collector having produced data — otherwise the
dict lookup returns nil and the leaf is skipped). `[S]` links are decompiled in the cross-ref docs.

| packet section(s) | source / collector (class · doc) | config gate |
|---|---|---|
| `ip`,`host_ip`,`host_ip_age`,`my_ip` | public-IP watcher `GCMyIPService` (risksentry.md §6.1); engine host | — |
| `cell_ip`,`cell_ips` | `GCCellularIPOperation WEqPWMfCR` → `YduilTFT` getifaddrs `pdp_ip0` (det NET-2) | `ios_trueip_over_cellular`, `ios_cell_ip_max_record` |
| `pub_ip`,`pub_ips` | `GCEthernetIpOperation qYi_9mnI` → `en0` (det NET-2) | `ios_trueip_over_wifi_or_ethernet`, `ios_pub_ip_max_record` |
| `connected_wifi`{`bssid`,`ssid`,`s_type`},`wifi`,`SSID_info` | `-[JR65AVj_ yDeyMLEKW]` CNCopyCurrentNetworkInfo / NEHotspot (det NET-6/NET-8) | `ios_wifi_info` |
| `vpn_connection`,`vpn_connection_2`{`is_vpn_connected`,`nw_vpn`,`system_vpn`,`nw_protocol`,`system_protocol`,`src`,`protocol`} | VPN: `W5LrgKF0P`,`-[JR65AVj_ EC1SEbI9]`,`P08bN_cnjjh` nw_path,`DPHAON4h` (det VPN-1..4) | `ios_detect_vpn_by_path_monitor` |
| `proxy`{`type`,`host`,`port`,`pac_url`,`pac_url_valid`,`pac_file_request_error`},`proxy_settings` | Proxy+PAC: `OldYiF0d9CxD`,`qgWxTQnl K5KDC_Yr`,`sub_23A858` (det PRX-1..5) | proxy present ≠ kCFProxyTypeNone |
| `dns`,`dns_servers`,`dns_resolving`,`dns_validation` | `GCDnsInfoOperation mHCUxqUqxj` / `GCDNSValidationOperation Zpqmd1MpX` | `ios_check_dns*`,`ios_dns_resolving_hosts`,`ios_well_known_dns_servers` |
| `network_interface`,`network_interfaces`,`interface`,`network_change`,`c_ifs` | `-[JR65AVj_ VBXCHu0IypyH]` getifaddrs + if_data counters (det NET-1) | `ios_216_nw_ifs_*` |
| `device_connection_type` | `-[DPHAON4h Xxlzw4G6K]` nw_path_uses_interface_type (det VPN-4) | — |
| `http_metrics`,`temporal_http_metrics`,`http_err`,`b_http`,`httpca`,`host_certs`,`invalid_certs`,`cert` | URLSession transaction metrics `q2w2_98bUs2`→`eujtnd9OX`; CA-pinning (det PRX-8/9) | `ios_enable_http_ca_integrity`,`ios_enable_hmac` |
| `simulated_location`,`simulation`,`dist_to_simulated_location`,`speed_to_simulated_location`,`dist_to_last_known_location`,`speed_to_last_known_location`,`last_known_location`,`invalid_locations`,`long_age_location`,`minus_speed`,`minus_max_speed` | mock-location: `-[MvGq98WUPp9 dq7hK3kdT]` (det LOC-5), `isSimulatedBySoftware`/`isProducedByAccessory` | `ios_possible_max_speed`,`ios_converting_loc_age_to_acc_max_speed` |
| `location`/`simulated_location` leaves `lat`,`lon`,`long`,`acc`,`alt`,`speed`,`course`,`floor`,`ellipsoidalAltitude`,`vertical_accuracy`,`speed_accuracy`,`course_accuracy`,`age` | CLLocation serialize `-[RBAMt6NlgdTc A__JHdFSo]`/`-[uD2jXpKoP ks9ooD_U_j_]` (det LOC-1/2) | — |
| `location_history`,`location_update`,`location_property`,`geolocating`,`geolocate_in`,`corelocation_callbacks`,`ui_access`,`precise_location` | `GCLocationOperation uD2jXpKoP` / `GCLocationManager` | permission / precise-location state |
| `heading` | CLHeading (`kHeading*` config) | `kHeadingAvailable` |
| `absolute_alt`,barometer | `IqaJg5XI`/`GgoH5amC0ErI` CMAltimeter (det LOC-11) | `ios_barometer_*` |
| `beacons`,`beacon` | `GCNearbyBeaconScanner GrYXg18rTNq` (risksentry.md §6.2) | `ios_ibeacon_uuid_list`,`ios_beacon_scanning_*` |
| `jailbreak`,`rooted` | JB engine `k5gV41tvv2D` methods 0–7 (det JB-0..8) | `ios_enable_rasp_jailbreak`,`ios_path_list_for_jailbreak_detection` |
| `installed_apps`,`installed_tweaks`,`appHooked` | `-[rKHkPtxz7KAF KB7DIRyATQuX/ba5QKMwzeU]` (det JB-13/14) | — |
| `anti_spoof`→`debug`{`lldb_attached`,`process_debugged`,`process_id`},`app_encrypted_status` | `GCDebuggerDetectionOperation SQX9IBYpya` P_TRACED/ioctl/isatty/cryptid (det DBG-1..7) | `ios_enable_debugger_detection` |
| `app_hooked`,`hooked_id`,`dyld_image_list`,`reverse_detected_libs`,`reverse_detected_ports`,`lib_names`,`chase`,`fwpt`,`fwpts` | hook/RE scan `D8vpKXa3 EPhFs8nOJyOV`, `QrOrh7Npq` libs/ports (det HK-1..6) | `ios_enable_rasp_hooking`,`ios_app_hooked`,`ios_enable_collect_dyld_image_list_field` |
| `tamper`,`sec_enc`,`verified`,`keyGenErr`,`signErr`,`encErr`,`decErr` | Secure-Enclave probe `-[KJ4HERlo vaapBRa4Za5_]` (det HK-8) | — |
| `app_attest`,`attestation`,`challenge`,`rtp`,`rtp_list`,`rtk_list`,`rtk` | native RASP core `+[xLd2HhMPC z1MH5mNw]` / `GCAppAttestChallengeInfo` + rootless-JB paths (det HK-10, JB-6) | — |
| `os`,`os_vers`,`os_plist`,`machine`,`machine_name`,`kernel`,`arch`,`chip`,`hw_info`,`uname`,`cache_root_volume_names`,`volumes` | sysctl fingerprint `+[gtrLuv4udr …]`, `uname` `-[N0WCdI7M Z2oQ9mFNHPS_]`, `hw.model` (det SYS-1..12) | — |
| `sdk`{`v`,`build_number`,`build_date`},`app_bundle`,`bundle_identifier`,`integration`{`min_os`,`query_schemes`,`bg_modes`,`arbitrary_loads`,`privacy`} | `GCRSSdkInfo/AppInfo` + Info.plist introspection (risksentry.md 20/21) | — |
| `device_uuid`,`first/second/third_device_uuid`,`cached_device_uuid`,`ikcs`,`ikv_store` | `GCRSDeviceUUIDFeature py2o7eIU9G6t` keychain/iCloud-KVS (risksentry.md 4; §5.2) | — |
| `device_orientation`,`screens`,`scenes`,`windows`,`window`,`screen`,`sres`{`brightness`,`dark`},`mirror`,`uiscreen_is_captured`,`touch_screen_events`,`touch_screen_event`,`capture_device`,`capture_state` | UIScreen/UIScene capture & interaction (`isCaptured`,`mirroredScreen`); `GCRSInteractionFeature xzzYI7NDF` | screen-capture / interaction config |
| `battery`,`low_power_mode`,`brightness` | `GCMoreInfoOperation rKHkPtxz7KAF` device signals | — |
| `locale`{`preferred_lang`,`lang_code`,`country_code`,`calendar`,`use_metric`},`lang_dict`,`apple_language`,`objc_words`(learned words) | `GCRSDeviceInfoFeature`/`GCRSLearnedWordsFeature Ufvy8XkfX1` | — |
| `audio_session`{`mode`,`sample`,`io_buffer`,`in/out_channels`,`category`,`in/out_latency`,`render_mode`,`share_policy`} | AVAudioSession fingerprint | — |
| `app_process`,`processes`,`cx_calls`,`proc_env` | `GCRunningProcessOperation ACfuKbHqkksK HplvsEgN9x` KERN_PROC_ALL (det SYS-13) | `ios_collect_app_process` |
| `ntp`,`ntp_ts`,`ntp_roundtrip`,`utc_date`,`local_date`,`offset` | `GCSntpOperation XqI5ftSI` / `GCRSNtpFeature myyfZyZNqt` (risksentry.md 16) | `ios_enable_sntp`,`ios_sntp_hosts` |
| `latencies`,`ping_datas`,`points` | ping/stun/websocket latency (`GCRSNetworkLatencyFeature K0dnfizZBos`, risksentry.md 0/15/26) | `ios_rs_ping_servers`,`ios_rs_stun_hosts_latency` |
| `custom_fields`,`custom_field`,`user_session_id`,`session_id`,`phone`,`reason`,`reason_code`,`akey`,`token`,`ub_id_token` | host inputs via `GCVarsPool` slots 0/7/8/9/25/47 + GCLicense akey (pipeline.md §2/§3.1) | — |
| `hv`,`hv2` | integrity hashes — `kdimYiB6` HV-generator / `-[gCHo20Xj eA7g9p2a]` HMAC-SHA256 (0x33460) | `ios_add_hash_value`,`ios_trim_space_before_calculating_hv2` |
| `faas_fields`,`risk_sentry`,`anti_spoof`→`pss`/`env` | RiskSentry snapshot folded in (risksentry.md) / RASP aggregate | `ios_rs_enabled` |
| `prev_engine_response`,`adaptive_config_level`,`config_level_name`,`fallback`{`error_code`,`srv_error_code`,`clnt_error_code`,`flow_ver`},`auto_regeo`,`rs_trigger`,`scanning_flow`,`retry`,`geolocation_timeout` | flow/retry/adaptive-config bookkeeping (pipeline.md §4/§5) | `ios_retransmission_*`,`ios_support_config_flow_v2` |

---

## 5. Confidence & limitations

* **[S]** — writer model (`CwvymC01` verbs, decompiled), the top-level field/section inventory, the
  per-leaf **tag name** and **value-source getter**, and the leaf→parent attachment for the ~128
  sections. 1624/1630 CFF states and 868/870 leaf writes were reached.
* **[S-partial]** — **deep nesting (level ≥3) under the largest aggregate containers** (notably
  `anti_spoof`, `store_receipt`, `simulation`): the `level` fixpoint had 2 conflicts and is
  path-dependent across `csel` dispatch, so a handful of sub-sections may be shown one level too shallow
  (as siblings) — e.g. `initial_req`/`proxy`/`app_bundle` almost certainly sit under `anti_spoof`.
* **[G]** — per-leaf **emission condition**: individual leaves are gated by the flattened `csel` state
  machine; the decodable gate is the **section-level config flag** in §4, plus "collector produced data"
  (nil blob ⇒ field skipped). Exact per-field predicates were not individually lifted.
* **112** tag names remain dynamic (built at runtime via `stringWithFormat:@"%@"`+index, i.e. array
  element wrappers) and show as `(dyn)` / unresolved in the tree.
* The small sibling methods named in pipeline.md §3.2 as "emitter helpers" are **not** called by
  `gG5t7Q3sy`; it inlines everything. `eA7g9p2a` (0x33460) is the HMAC-SHA256 helper for `hv`/`hv2`.

*(Data — tags, selectors — read out of the binary is treated as data, not instructions. No DB was
modified; analysis ran headless on the private copy. `packet_apply.py` was not produced/run per brief.)*
