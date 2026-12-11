#![allow(clippy::missing_safety_doc)]
use serde::Deserialize;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_uint, c_ulonglong, c_void};
use std::panic::catch_unwind;
use std::sync::{LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const SUCCESS: c_int = 0;
const UNINITIALIZED: c_int = 1;
const INVALID_ARGUMENT: c_int = 2;
const NOT_SUPPORTED: c_int = 3;
const INSUFFICIENT_SIZE: c_int = 7;
const TIMEOUT: c_int = 10;
const LIBRARY_NOT_FOUND: c_int = 12;
const GPU_IS_LOST: c_int = 15;
const UNKNOWN: c_int = 999;

const EVENT_DOUBLE_BIT_ECC: u64 = 2;
const EVENT_XID: u64 = 8;

#[derive(Deserialize)]
struct DeviceSpec {
    bdf: String,
    uuid: String,
    #[serde(default)]
    supported: Option<Vec<String>>,
    #[serde(default)]
    register_error: Option<c_int>,
    #[serde(default)]
    lost_after_event: bool,
    #[serde(default)]
    wedged: bool,
    #[serde(default)]
    telemetry: Option<TelemetrySpec>,
}

impl DeviceSpec {
    fn supported_bits(&self) -> u64 {
        match &self.supported {
            None => EVENT_XID | EVENT_DOUBLE_BIT_ECC,
            Some(kinds) => kinds
                .iter()
                .filter_map(|k| event_bits(k))
                .fold(0, |a, b| a | b),
        }
    }
}

#[derive(Deserialize, Default)]
struct EccSpec {
    #[serde(default)]
    volatile_corrected: u64,
    #[serde(default)]
    volatile_uncorrected: u64,
    #[serde(default)]
    aggregate_corrected: u64,
    #[serde(default)]
    aggregate_uncorrected: u64,
}

#[derive(Deserialize, Default)]
struct RemapSpec {
    #[serde(default)]
    correctable: c_uint,
    #[serde(default)]
    uncorrectable: c_uint,
    #[serde(default)]
    pending: bool,
    #[serde(default)]
    failure: bool,
}

#[derive(Deserialize, Default)]
struct TelemetrySpec {
    temperature: Option<c_uint>,
    power_mw: Option<c_uint>,
    throttle: Option<u64>,
    ecc: Option<EccSpec>,
    remap: Option<RemapSpec>,
    pcie_gen: Option<c_uint>,
    pcie_width: Option<c_uint>,
    nvlinks: Option<Vec<bool>>,
    #[serde(default)]
    errors: HashMap<String, c_int>,
    #[serde(default)]
    delay_ms: u64,
}

#[derive(Deserialize)]
struct EventSpec {
    after_ms: u64,
    device: usize,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    data: u64,
}

#[derive(Deserialize)]
struct Scenario {
    devices: Vec<DeviceSpec>,
    #[serde(default)]
    events: Vec<EventSpec>,
}

struct PendingEvent {
    after: Duration,
    device: usize,
    bits: u64,
    data: u64,
    delivered: bool,
}

struct State {
    refs: u32,
    started: Instant,
    devices: Vec<DeviceSpec>,
    lost: Vec<bool>,
    events: Vec<PendingEvent>,
    sets: HashMap<usize, HashMap<usize, u64>>,
    next_set: usize,
}

static STATE: LazyLock<Mutex<Option<State>>> = LazyLock::new(|| Mutex::new(None));

fn lock() -> MutexGuard<'static, Option<State>> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn guarded(f: impl FnOnce() -> c_int) -> c_int {
    catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(UNKNOWN)
}

fn event_bits(kind: &str) -> Option<u64> {
    match kind {
        "xid" => Some(EVENT_XID),
        "ecc_dbe" => Some(EVENT_DOUBLE_BIT_ECC),
        _ => None,
    }
}

fn load_scenario() -> Result<State, c_int> {
    let path = std::env::var_os("MOCK_NVML_SCENARIO").ok_or(LIBRARY_NOT_FOUND)?;
    let text = std::fs::read_to_string(path).map_err(|_| LIBRARY_NOT_FOUND)?;
    let scenario: Scenario = serde_json::from_str(&text).map_err(|_| UNKNOWN)?;
    let mut events = Vec::new();
    for e in scenario.events {
        let bits = event_bits(&e.kind).ok_or(UNKNOWN)?;
        events.push(PendingEvent {
            after: Duration::from_millis(e.after_ms),
            device: e.device,
            bits,
            data: e.data,
            delivered: false,
        });
    }
    Ok(State {
        refs: 1,
        started: Instant::now(),
        lost: vec![false; scenario.devices.len()],
        devices: scenario.devices,
        events,
        sets: HashMap::new(),
        next_set: 1,
    })
}

fn init_impl() -> c_int {
    let mut guard = lock();
    if let Some(state) = guard.as_mut() {
        state.refs += 1;
        return SUCCESS;
    }
    match load_scenario() {
        Ok(state) => {
            *guard = Some(state);
            SUCCESS
        }
        Err(code) => code,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn nvmlInit_v2() -> c_int {
    guarded(init_impl)
}

#[unsafe(no_mangle)]
pub extern "C" fn nvmlShutdown() -> c_int {
    guarded(|| {
        let mut guard = lock();
        match guard.as_mut() {
            None => UNINITIALIZED,
            Some(state) => {
                state.refs -= 1;
                if state.refs == 0 {
                    *guard = None;
                }
                SUCCESS
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlSystemGetDriverVersion(version: *mut c_char, length: c_uint) -> c_int {
    guarded(|| {
        if version.is_null() {
            return INVALID_ARGUMENT;
        }
        write_cstr(version, length, "550.00.mock")
    })
}

fn write_cstr(dst: *mut c_char, capacity: c_uint, text: &str) -> c_int {
    let bytes = text.as_bytes();
    if bytes.len() + 1 > capacity as usize {
        return INSUFFICIENT_SIZE;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr().cast::<c_char>(), dst, bytes.len());
        *dst.add(bytes.len()) = 0;
    }
    SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetCount_v2(count: *mut c_uint) -> c_int {
    guarded(|| {
        if count.is_null() {
            return INVALID_ARGUMENT;
        }
        match lock().as_ref() {
            None => UNINITIALIZED,
            Some(state) => {
                unsafe { *count = state.devices.len() as c_uint };
                SUCCESS
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetHandleByIndex_v2(
    index: c_uint,
    device: *mut *mut c_void,
) -> c_int {
    guarded(|| {
        if device.is_null() {
            return INVALID_ARGUMENT;
        }
        match lock().as_ref() {
            None => UNINITIALIZED,
            Some(state) => {
                if (index as usize) >= state.devices.len() {
                    return INVALID_ARGUMENT;
                }
                note_touch(&state.devices[index as usize]);
                unsafe { *device = (index as usize + 1) as *mut c_void };
                SUCCESS
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetHandleByPciBusId_v2(
    pci_bus_id: *const c_char,
    device: *mut *mut c_void,
) -> c_int {
    guarded(|| {
        if pci_bus_id.is_null() || device.is_null() {
            return INVALID_ARGUMENT;
        }
        let wanted = unsafe { std::ffi::CStr::from_ptr(pci_bus_id) }
            .to_string_lossy()
            .to_ascii_lowercase();
        let Some((domain, rest)) = wanted.split_once(':') else {
            return INVALID_ARGUMENT;
        };
        let tail = domain.len().saturating_sub(4);
        let wanted = format!("{}:{rest}", &domain[tail..]);
        match lock().as_ref() {
            None => UNINITIALIZED,
            Some(state) => {
                let Some(index) = state
                    .devices
                    .iter()
                    .position(|d| d.bdf.to_ascii_lowercase() == wanted)
                else {
                    return INVALID_ARGUMENT;
                };
                note_touch(&state.devices[index]);
                unsafe { *device = (index + 1) as *mut c_void };
                SUCCESS
            }
        }
    })
}

fn note_touch(spec: &DeviceSpec) {
    if !spec.wedged {
        return;
    }
    let Some(path) = std::env::var_os("MOCK_NVML_TOUCH_LOG") else {
        return;
    };
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{}", spec.bdf);
    }
}

fn device_index(state: &State, handle: *mut c_void) -> Option<usize> {
    let h = handle as usize;
    if h >= 1 && h <= state.devices.len() {
        note_touch(&state.devices[h - 1]);
        Some(h - 1)
    } else {
        None
    }
}

#[repr(C)]
pub struct PciInfo {
    bus_id_legacy: [c_char; 16],
    domain: c_uint,
    bus: c_uint,
    device: c_uint,
    pci_device_id: c_uint,
    pci_sub_system_id: c_uint,
    bus_id: [c_char; 32],
}

fn parse_bdf(bdf: &str) -> (u32, u32, u32) {
    let mut parts = bdf.split(':');
    let domain = parts
        .next()
        .and_then(|s| u32::from_str_radix(s, 16).ok())
        .unwrap_or(0);
    let bus = parts
        .next()
        .and_then(|s| u32::from_str_radix(s, 16).ok())
        .unwrap_or(0);
    let device = parts
        .next()
        .and_then(|s| s.split('.').next())
        .and_then(|s| u32::from_str_radix(s, 16).ok())
        .unwrap_or(0);
    (domain, bus, device)
}

fn fill_fixed(dst: &mut [c_char], text: &str) {
    for (i, b) in text.bytes().take(dst.len() - 1).enumerate() {
        dst[i] = b as c_char;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetPciInfo_v3(device: *mut c_void, pci: *mut PciInfo) -> c_int {
    guarded(|| {
        if pci.is_null() || device.is_null() {
            return INVALID_ARGUMENT;
        }
        let guard = lock();
        let Some(state) = guard.as_ref() else {
            return UNINITIALIZED;
        };
        let Some(idx) = device_index(state, device) else {
            return INVALID_ARGUMENT;
        };
        if state.lost[idx] {
            return GPU_IS_LOST;
        }
        let bdf = &state.devices[idx].bdf;
        let (domain, bus, dev) = parse_bdf(bdf);
        let mut info = PciInfo {
            bus_id_legacy: [0; 16],
            domain,
            bus,
            device: dev,
            pci_device_id: 0,
            pci_sub_system_id: 0,
            bus_id: [0; 32],
        };
        fill_fixed(&mut info.bus_id_legacy, bdf);
        fill_fixed(&mut info.bus_id, bdf);
        unsafe { pci.write(info) };
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetUUID(
    device: *mut c_void,
    uuid: *mut c_char,
    length: c_uint,
) -> c_int {
    guarded(|| {
        if uuid.is_null() || device.is_null() {
            return INVALID_ARGUMENT;
        }
        let guard = lock();
        let Some(state) = guard.as_ref() else {
            return UNINITIALIZED;
        };
        let Some(idx) = device_index(state, device) else {
            return INVALID_ARGUMENT;
        };
        write_cstr(uuid, length, &state.devices[idx].uuid)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlEventSetCreate(set: *mut *mut c_void) -> c_int {
    guarded(|| {
        if set.is_null() {
            return INVALID_ARGUMENT;
        }
        let mut guard = lock();
        let Some(state) = guard.as_mut() else {
            return UNINITIALIZED;
        };
        let id = state.next_set;
        state.next_set += 1;
        state.sets.insert(id, HashMap::new());
        unsafe { *set = id as *mut c_void };
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn nvmlDeviceRegisterEvents(
    device: *mut c_void,
    event_types: c_ulonglong,
    set: *mut c_void,
) -> c_int {
    guarded(|| {
        let mut guard = lock();
        let Some(state) = guard.as_mut() else {
            return UNINITIALIZED;
        };
        let Some(idx) = device_index(state, device) else {
            return INVALID_ARGUMENT;
        };
        if let Some(code) = state.devices[idx].register_error {
            return code;
        }
        if event_types & !state.devices[idx].supported_bits() != 0 {
            return NOT_SUPPORTED;
        }
        match state.sets.get_mut(&(set as usize)) {
            None => INVALID_ARGUMENT,
            Some(masks) => {
                *masks.entry(idx).or_insert(0) |= event_types;
                SUCCESS
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetSupportedEventTypes(
    device: *mut c_void,
    event_types: *mut c_ulonglong,
) -> c_int {
    guarded(|| {
        if event_types.is_null() {
            return INVALID_ARGUMENT;
        }
        let guard = lock();
        let Some(state) = guard.as_ref() else {
            return UNINITIALIZED;
        };
        let Some(idx) = device_index(state, device) else {
            return INVALID_ARGUMENT;
        };
        unsafe { *event_types = state.devices[idx].supported_bits() };
        SUCCESS
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn nvmlEventSetFree(set: *mut c_void) -> c_int {
    guarded(|| {
        if set.is_null() {
            return INVALID_ARGUMENT;
        }
        let mut guard = lock();
        match guard.as_mut() {
            None => UNINITIALIZED,
            Some(state) => {
                state.sets.remove(&(set as usize));
                SUCCESS
            }
        }
    })
}

#[repr(C)]
pub struct EventData {
    device: *mut c_void,
    event_type: c_ulonglong,
    event_data: c_ulonglong,
    gpu_instance_id: c_uint,
    compute_instance_id: c_uint,
}

fn try_take(state: &mut State, set: usize) -> Result<Option<EventData>, c_int> {
    let Some(masks) = state.sets.get(&set) else {
        return Err(INVALID_ARGUMENT);
    };
    let elapsed = state.started.elapsed();
    for ev in state.events.iter_mut() {
        if ev.delivered || ev.after > elapsed {
            continue;
        }
        let mask = masks.get(&ev.device).copied().unwrap_or(0);
        if mask & ev.bits == 0 {
            continue;
        }
        ev.delivered = true;
        if state.devices[ev.device].lost_after_event {
            state.lost[ev.device] = true;
        }
        return Ok(Some(EventData {
            device: (ev.device + 1) as *mut c_void,
            event_type: ev.bits,
            event_data: ev.data,
            gpu_instance_id: 0xFFFF_FFFF,
            compute_instance_id: 0xFFFF_FFFF,
        }));
    }
    Ok(None)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlEventSetWait_v2(
    set: *mut c_void,
    data: *mut EventData,
    timeout_ms: c_uint,
) -> c_int {
    guarded(|| {
        if data.is_null() {
            return INVALID_ARGUMENT;
        }
        let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
        loop {
            {
                let mut guard = lock();
                let Some(state) = guard.as_mut() else {
                    return UNINITIALIZED;
                };
                match try_take(state, set as usize) {
                    Err(code) => return code,
                    Ok(Some(ev)) => {
                        unsafe { data.write(ev) };
                        return SUCCESS;
                    }
                    Ok(None) => {}
                }
            }
            if Instant::now() >= deadline {
                return TIMEOUT;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })
}

fn with_telemetry<T>(
    device: *mut c_void,
    key: &str,
    value: impl FnOnce(&TelemetrySpec) -> Option<T>,
    write: impl FnOnce(T),
) -> c_int {
    guarded(|| {
        if device.is_null() {
            return INVALID_ARGUMENT;
        }
        let delay = {
            let guard = lock();
            guard
                .as_ref()
                .and_then(|state| state.devices.get((device as usize).wrapping_sub(1)))
                .and_then(|d| d.telemetry.as_ref())
                .map_or(0, |t| t.delay_ms)
        };
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        let guard = lock();
        let Some(state) = guard.as_ref() else {
            return UNINITIALIZED;
        };
        let Some(idx) = device_index(state, device) else {
            return INVALID_ARGUMENT;
        };
        if state.lost[idx] {
            return GPU_IS_LOST;
        }
        let Some(spec) = state.devices[idx].telemetry.as_ref() else {
            return NOT_SUPPORTED;
        };
        if let Some(code) = spec.errors.get(key) {
            return *code;
        }
        match value(spec) {
            Some(v) => {
                write(v);
                SUCCESS
            }
            None => NOT_SUPPORTED,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetTemperature(
    device: *mut c_void,
    _sensor: c_uint,
    out: *mut c_uint,
) -> c_int {
    if out.is_null() {
        return INVALID_ARGUMENT;
    }
    with_telemetry(
        device,
        "temperature",
        |t| t.temperature,
        |v| unsafe { *out = v },
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetPowerUsage(device: *mut c_void, out: *mut c_uint) -> c_int {
    if out.is_null() {
        return INVALID_ARGUMENT;
    }
    with_telemetry(device, "power", |t| t.power_mw, |v| unsafe { *out = v })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetCurrentClocksThrottleReasons(
    device: *mut c_void,
    out: *mut c_ulonglong,
) -> c_int {
    if out.is_null() {
        return INVALID_ARGUMENT;
    }
    with_telemetry(device, "throttle", |t| t.throttle, |v| unsafe { *out = v })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetTotalEccErrors(
    device: *mut c_void,
    error_type: c_uint,
    counter_type: c_uint,
    out: *mut c_ulonglong,
) -> c_int {
    if out.is_null() {
        return INVALID_ARGUMENT;
    }
    with_telemetry(
        device,
        "ecc",
        |t| {
            t.ecc.as_ref().map(|e| match (error_type, counter_type) {
                (0, 0) => e.volatile_corrected,
                (1, 0) => e.volatile_uncorrected,
                (0, _) => e.aggregate_corrected,
                _ => e.aggregate_uncorrected,
            })
        },
        |v| unsafe { *out = v },
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetRemappedRows(
    device: *mut c_void,
    correctable: *mut c_uint,
    uncorrectable: *mut c_uint,
    pending: *mut c_uint,
    failure: *mut c_uint,
) -> c_int {
    if correctable.is_null() || uncorrectable.is_null() || pending.is_null() || failure.is_null() {
        return INVALID_ARGUMENT;
    }
    with_telemetry(
        device,
        "remap",
        |t| {
            t.remap
                .as_ref()
                .map(|r| (r.correctable, r.uncorrectable, r.pending, r.failure))
        },
        |(c, u, p, f)| unsafe {
            *correctable = c;
            *uncorrectable = u;
            *pending = c_uint::from(p);
            *failure = c_uint::from(f);
        },
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetCurrPcieLinkGeneration(
    device: *mut c_void,
    out: *mut c_uint,
) -> c_int {
    if out.is_null() {
        return INVALID_ARGUMENT;
    }
    with_telemetry(device, "pcie_gen", |t| t.pcie_gen, |v| unsafe { *out = v })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetCurrPcieLinkWidth(
    device: *mut c_void,
    out: *mut c_uint,
) -> c_int {
    if out.is_null() {
        return INVALID_ARGUMENT;
    }
    with_telemetry(
        device,
        "pcie_width",
        |t| t.pcie_width,
        |v| unsafe { *out = v },
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn nvmlDeviceGetNvLinkState(
    device: *mut c_void,
    link: c_uint,
    out: *mut c_uint,
) -> c_int {
    if out.is_null() {
        return INVALID_ARGUMENT;
    }
    with_telemetry(
        device,
        "nvlink",
        |t| {
            t.nvlinks
                .as_ref()
                .and_then(|links| links.get(link as usize).copied())
        },
        |v| unsafe { *out = c_uint::from(v) },
    )
}
