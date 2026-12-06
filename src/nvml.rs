use std::ffi::OsStr;
use std::mem::ManuallyDrop;
use std::path::Path;

use nvml_wrapper::Nvml;
use nvml_wrapper::bitmasks::event::EventTypes;
use nvml_wrapper::enums::event::XidError;
use nvml_wrapper::error::NvmlError;
use nvml_wrapper::event::EventSet;

use crate::classify::{Bdf, TriggerKind};
use crate::event::NvmlEvent;

const UNKNOWN_XID: u32 = 999;

pub trait NvmlEvents: Send {
    fn wait(&mut self, timeout_ms: u32) -> Result<Option<NvmlEvent>, String>;
}

struct LiveEvents {
    set: ManuallyDrop<EventSet<'static>>,
    nvml: *mut Nvml,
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

fn normalize_bus_id(raw: &str) -> Option<Bdf> {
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

fn register_all(raw: *mut Nvml) -> Result<ManuallyDrop<EventSet<'static>>, String> {
    let nvml: &'static Nvml = unsafe { &*raw };
    let count = nvml
        .device_count()
        .map_err(|e| format!("NVML device count failed: {e}"))?;
    let mut set = nvml
        .create_event_set()
        .map_err(|e| format!("NVML event set create failed: {e}"))?;
    let wanted = EventTypes::CRITICAL_XID_ERROR | EventTypes::DOUBLE_BIT_ECC_ERROR;
    for index in 0..count {
        let device = nvml
            .device_by_index(index)
            .map_err(|e| format!("NVML device {index} lookup failed: {e}"))?;
        set = device
            .register_events(wanted, set)
            .map_err(|e| format!("NVML register events on device {index} failed: {e}"))?;
    }
    Ok(ManuallyDrop::new(set))
}

pub fn open_nvml(lib: Option<&Path>) -> Result<Box<dyn NvmlEvents>, String> {
    let nvml = init(lib)?;
    let raw = Box::into_raw(Box::new(nvml));
    match register_all(raw) {
        Ok(set) => Ok(Box::new(LiveEvents { set, nvml: raw })),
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
        let data = match self.set.wait(timeout_ms) {
            Ok(data) => data,
            Err(NvmlError::Timeout) => return Ok(None),
            Err(e) => return Err(format!("NVML event wait failed: {e}")),
        };
        let kind = if data.event_type.contains(EventTypes::CRITICAL_XID_ERROR) {
            let code = match data.event_data {
                Some(XidError::Value(v)) => u32::try_from(v).unwrap_or(UNKNOWN_XID),
                _ => UNKNOWN_XID,
            };
            TriggerKind::NvmlXid { code }
        } else if data.event_type.contains(EventTypes::DOUBLE_BIT_ECC_ERROR) {
            TriggerKind::NvmlDbe
        } else {
            return Ok(None);
        };
        let bdf = data
            .device
            .pci_info()
            .ok()
            .and_then(|info| normalize_bus_id(&info.bus_id));
        Ok(Some(NvmlEvent { bdf, kind }))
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
