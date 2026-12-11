use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::mem::ManuallyDrop;
use std::path::Path;

use nvml_wrapper::bitmasks::event::EventTypes;
use nvml_wrapper::enums::event::XidError;
use nvml_wrapper::error::NvmlError;
use nvml_wrapper::event::EventSet;
use nvml_wrapper::{Device, Nvml};

use crate::classify::policy::NVML_UNKNOWN_XID;
use crate::classify::{Bdf, TriggerKind};
use crate::event::NvmlEvent;

pub trait NvmlEvents: Send {
    fn wait(&mut self, timeout_ms: u32) -> Result<Option<NvmlEvent>, String>;

    fn skipped(&self) -> Vec<String> {
        Vec::new()
    }
}

struct LiveEvents {
    set: ManuallyDrop<EventSet<'static>>,
    nvml: *mut Nvml,
    bdfs: BTreeMap<usize, Bdf>,
    skipped: Vec<String>,
}

unsafe impl Send for LiveEvents {}

impl Drop for LiveEvents {
    fn drop(&mut self) {
        unsafe {
            ManuallyDrop::drop(&mut self.set);
            drop(Box::from_raw(self.nvml));
        }
    }
}

fn init(lib: Option<&Path>) -> Result<Nvml, String> {
    let mut builder = Nvml::builder();
    if let Some(path) = lib {
        builder.lib_path(OsStr::new(path));
    }
    builder
        .init()
        .map_err(|e| format!("NVML init failed: {e} ({e:?})"))
}

pub(crate) fn normalize_bus_id(raw: &str) -> Option<Bdf> {
    let raw = raw.trim();
    let (domain, rest) = raw.split_once(':')?;
    let domain = match domain.len().checked_sub(4) {
        Some(split) if split > 0 => {
            let (high, low) = (domain.get(..split)?, domain.get(split..)?);
            if !high.bytes().all(|b| b == b'0') {
                return None;
            }
            low
        }
        _ => domain,
    };
    Bdf::parse(&format!("{domain}:{rest}"))
}

struct Registered {
    set: EventSet<'static>,
    bdfs: BTreeMap<usize, Bdf>,
    skipped: Vec<String>,
}

fn handle_key(device: &Device<'_>) -> usize {
    unsafe { device.handle() as usize }
}

fn fresh_set(
    nvml: &'static Nvml,
    accepted: &[(Device<'static>, EventTypes)],
) -> Result<EventSet<'static>, String> {
    let mut set = nvml
        .create_event_set()
        .map_err(|e| format!("NVML event set create failed: {e}"))?;
    for (device, events) in accepted {
        set = device
            .register_events(*events, set)
            .map_err(|e| format!("NVML event set rebuild failed: {e}"))?;
    }
    Ok(set)
}

fn register_all(raw: *mut Nvml, skip: &dyn Fn(&Bdf) -> bool) -> Result<Registered, String> {
    let nvml: &'static Nvml = unsafe { &*raw };
    let count = nvml
        .device_count()
        .map_err(|e| format!("NVML device count failed: {e}"))?;
    let wanted = EventTypes::CRITICAL_XID_ERROR | EventTypes::DOUBLE_BIT_ECC_ERROR;
    let mut set = fresh_set(nvml, &[])?;
    let mut accepted: Vec<(Device<'static>, EventTypes)> = Vec::new();
    let mut bdfs = BTreeMap::new();
    let mut skipped = Vec::new();
    for index in 0..count {
        let device = match nvml.device_by_index(index) {
            Ok(device) => device,
            Err(e) => {
                skipped.push(format!("index={index} reason=lookup failed: {e}"));
                continue;
            }
        };
        let Some(bdf) = device
            .pci_info()
            .ok()
            .and_then(|info| normalize_bus_id(&info.bus_id))
        else {
            skipped.push(format!("index={index} reason=no PCI bus id"));
            continue;
        };
        if skip(&bdf) {
            skipped.push(format!(
                "index={index} bdf={} reason=quarantined, NVML does not touch it",
                bdf.as_str()
            ));
            continue;
        }
        let events = match device.supported_event_types() {
            Ok(supported) => wanted & supported,
            Err(_) => wanted,
        };
        if events.is_empty() {
            skipped.push(format!(
                "index={index} bdf={} reason=no Xid or DBE events supported",
                bdf.as_str()
            ));
            continue;
        }
        set = match device.register_events(events, set) {
            Ok(set) => {
                bdfs.insert(handle_key(&device), bdf);
                accepted.push((device, events));
                set
            }
            Err(e) => {
                skipped.push(format!(
                    "index={index} bdf={} reason=register events failed: {e}",
                    bdf.as_str()
                ));
                fresh_set(nvml, &accepted)?
            }
        };
    }
    if count > 0 && accepted.is_empty() && skipped.iter().all(|s| !s.contains("quarantined")) {
        return Err(format!(
            "no NVML device accepted event registration: {}",
            skipped.join("; ")
        ));
    }
    Ok(Registered { set, bdfs, skipped })
}

pub fn open_nvml(
    lib: Option<&Path>,
    skip: &dyn Fn(&Bdf) -> bool,
) -> Result<Box<dyn NvmlEvents>, String> {
    let nvml = init(lib)?;
    let raw = Box::into_raw(Box::new(nvml));
    match register_all(raw, skip) {
        Ok(registered) => Ok(Box::new(LiveEvents {
            set: ManuallyDrop::new(registered.set),
            nvml: raw,
            bdfs: registered.bdfs,
            skipped: registered.skipped,
        })),
        Err(reason) => {
            unsafe { drop(Box::from_raw(raw)) };
            Err(reason)
        }
    }
}

pub fn nvml_device_count(lib: Option<&Path>) -> Result<u32, String> {
    let nvml = init(lib)?;
    nvml.device_count()
        .map_err(|e| format!("NVML device count failed: {e}"))
}

impl NvmlEvents for LiveEvents {
    fn wait(&mut self, timeout_ms: u32) -> Result<Option<NvmlEvent>, String> {
        if self.bdfs.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(u64::from(timeout_ms)));
            return Ok(None);
        }
        let data = match self.set.wait(timeout_ms) {
            Ok(data) => data,
            Err(NvmlError::Timeout) => return Ok(None),
            Err(e) => return Err(format!("NVML event wait failed: {e}")),
        };
        let kind = if data.event_type.contains(EventTypes::CRITICAL_XID_ERROR) {
            let code = match data.event_data {
                Some(XidError::Value(v)) => u32::try_from(v).unwrap_or(NVML_UNKNOWN_XID),
                _ => NVML_UNKNOWN_XID,
            };
            TriggerKind::NvmlXid { code }
        } else if data.event_type.contains(EventTypes::DOUBLE_BIT_ECC_ERROR) {
            TriggerKind::NvmlDbe
        } else {
            return Ok(None);
        };
        let bdf = self.bdfs.get(&handle_key(&data.device)).cloned();
        Ok(Some(NvmlEvent { bdf, kind }))
    }

    fn skipped(&self) -> Vec<String> {
        self.skipped.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_id_with_long_domain_is_normalized() {
        assert_eq!(
            normalize_bus_id("00000000:3B:00.0"),
            Bdf::parse("0000:3b:00.0")
        );
        assert_eq!(normalize_bus_id("0000:af:00.0"), Bdf::parse("0000:af:00.0"));
        assert_eq!(normalize_bus_id("garbage"), None);
    }

    #[test]
    fn nonzero_high_domain_digits_are_rejected() {
        assert_eq!(normalize_bus_id("00010000:3b:00.0"), None);
        assert_eq!(normalize_bus_id("10000000:3b:00.0"), None);
    }

    #[test]
    fn non_ascii_bus_id_does_not_panic() {
        assert_eq!(normalize_bus_id("\u{e9}\u{e9}\u{e9}:3b:00.0"), None);
        assert_eq!(normalize_bus_id("000\u{e9}0000:3b:00.0"), None);
        assert_eq!(normalize_bus_id("\u{e9}:3b:00.0"), None);
    }
}
