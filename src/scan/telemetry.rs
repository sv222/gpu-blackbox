use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

use nvml_wrapper::bitmasks::device::ThrottleReasons;
use nvml_wrapper::enum_wrappers::device::{EccCounter, MemoryError, TemperatureSensor};
use nvml_wrapper::error::NvmlError;
use nvml_wrapper::{Device, Nvml};
use nvml_wrapper_sys::bindings::NvmlLib;
use serde::Serialize;

use crate::classify::Bdf;
use crate::nvml::nvml_bus_id;

const MAX_NVLINKS: u32 = 18;
const DEFAULT_LIB: &str = "libnvidia-ml.so.1";

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct Throttle {
    pub bits: u64,
    pub reasons: Vec<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct EccCounters {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volatile_corrected: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volatile_uncorrected: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregate_corrected: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aggregate_uncorrected: Option<u64>,
}

impl EccCounters {
    fn is_empty(&self) -> bool {
        *self == EccCounters::default()
    }
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct RowRemap {
    pub correctable: u32,
    pub uncorrectable: u32,
    pub pending: bool,
    pub failure: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PcieLink {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct NvLinks {
    pub active: u32,
    pub inactive: u32,
    pub links: Vec<bool>,
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct GpuTelemetry {
    pub bdf: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power_mw: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub throttle: Option<Throttle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ecc: Option<EccCounters>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_remap: Option<RowRemap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcie: Option<PcieLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nvlink: Option<NvLinks>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub errors: BTreeMap<String, String>,
}

pub struct LiveTelemetry {
    nvml: Nvml,
    raw: Option<NvmlLib>,
}

fn field<T>(
    errors: &mut BTreeMap<String, String>,
    name: &str,
    result: Result<T, NvmlError>,
) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(e) => {
            errors.insert(name.to_string(), e.to_string());
            None
        }
    }
}

fn throttle_of(reasons: ThrottleReasons) -> Throttle {
    Throttle {
        bits: reasons.bits(),
        reasons: reasons
            .iter_names()
            .map(|(name, _)| name.to_ascii_lowercase())
            .collect(),
    }
}

fn nvlinks_of(device: &Device<'_>, errors: &mut BTreeMap<String, String>) -> Option<NvLinks> {
    let mut links = Vec::new();
    for link in 0..MAX_NVLINKS {
        match device.link_wrapper_for(link).is_active() {
            Ok(active) => links.push(active),
            Err(e) => {
                if links.is_empty() {
                    errors.insert("nvlink".to_string(), e.to_string());
                }
                break;
            }
        }
    }
    if links.is_empty() {
        return None;
    }
    let active = links.iter().filter(|a| **a).count() as u32;
    Some(NvLinks {
        active,
        inactive: links.len() as u32 - active,
        links,
    })
}

impl LiveTelemetry {
    pub fn open(lib: Option<&Path>) -> Result<LiveTelemetry, String> {
        let mut builder = Nvml::builder();
        if let Some(path) = lib {
            builder.lib_path(OsStr::new(path));
        }
        let nvml = builder
            .init()
            .map_err(|e| format!("NVML init failed: {e}"))?;
        let raw =
            unsafe { NvmlLib::new(lib.map_or(OsStr::new(DEFAULT_LIB), Path::as_os_str)) }.ok();
        Ok(LiveTelemetry { nvml, raw })
    }

    fn row_remap(&self, device: &Device<'_>) -> Result<RowRemap, String> {
        let raw = self.raw.as_ref().ok_or("NVML raw library not loaded")?;
        let sym = raw
            .nvmlDeviceGetRemappedRows
            .as_ref()
            .map_err(|e| e.to_string())?;
        let (mut corr, mut unc, mut pending, mut failure) = (0u32, 0u32, 0u32, 0u32);
        let code = unsafe {
            sym(
                device.handle(),
                &mut corr,
                &mut unc,
                &mut pending,
                &mut failure,
            )
        };
        if code != 0 {
            return Err(format!("NVML error {code}"));
        }
        Ok(RowRemap {
            correctable: corr,
            uncorrectable: unc,
            pending: pending != 0,
            failure: failure != 0,
        })
    }

    pub fn sample_device(&self, device: &Device<'_>, bdf: &Bdf) -> GpuTelemetry {
        let mut errors = BTreeMap::new();
        let temperature_c = field(
            &mut errors,
            "temperature_c",
            device.temperature(TemperatureSensor::Gpu),
        );
        let power_mw = field(&mut errors, "power_mw", device.power_usage());
        let throttle =
            field(&mut errors, "throttle", device.current_throttle_reasons()).map(throttle_of);
        let mut ecc = EccCounters::default();
        let mut ecc_error = None;
        for (slot, kind, counter) in [
            (0, MemoryError::Corrected, EccCounter::Volatile),
            (1, MemoryError::Uncorrected, EccCounter::Volatile),
            (2, MemoryError::Corrected, EccCounter::Aggregate),
            (3, MemoryError::Uncorrected, EccCounter::Aggregate),
        ] {
            match device.total_ecc_errors(kind, counter) {
                Ok(value) => match slot {
                    0 => ecc.volatile_corrected = Some(value),
                    1 => ecc.volatile_uncorrected = Some(value),
                    2 => ecc.aggregate_corrected = Some(value),
                    _ => ecc.aggregate_uncorrected = Some(value),
                },
                Err(e) => ecc_error = Some(e.to_string()),
            }
        }
        if let Some(e) = ecc_error {
            errors.insert("ecc".to_string(), e);
        }
        let row_remap = match self.row_remap(device) {
            Ok(remap) => Some(remap),
            Err(e) => {
                errors.insert("row_remap".to_string(), e);
                None
            }
        };
        let generation = field(
            &mut errors,
            "pcie_generation",
            device.current_pcie_link_gen(),
        );
        let width = field(&mut errors, "pcie_width", device.current_pcie_link_width());
        let pcie =
            (generation.is_some() || width.is_some()).then_some(PcieLink { generation, width });
        let nvlink = nvlinks_of(device, &mut errors);
        GpuTelemetry {
            bdf: bdf.as_str().to_string(),
            temperature_c,
            power_mw,
            throttle,
            ecc: (!ecc.is_empty()).then_some(ecc),
            row_remap,
            pcie,
            nvlink,
            errors,
        }
    }

    pub fn sample<G>(
        &self,
        gpus: Option<&[Bdf]>,
        skip: impl Fn(&Bdf) -> bool,
        enter: impl Fn(&Bdf) -> G,
        beat: impl Fn(),
    ) -> Result<Vec<GpuTelemetry>, String> {
        let mut out = Vec::new();
        let mut tried = 0usize;
        if let Some(list) = gpus {
            for bdf in list {
                beat();
                if skip(bdf) {
                    continue;
                }
                tried += 1;
                let _guard = enter(bdf);
                let Ok(device) = self.nvml.device_by_pci_bus_id(nvml_bus_id(bdf)) else {
                    continue;
                };
                out.push(self.sample_device(&device, bdf));
            }
            beat();
            return lookups_failed(tried, out);
        }
        let count = self
            .nvml
            .device_count()
            .map_err(|e| format!("NVML device count failed: {e}"))?;
        for index in 0..count {
            beat();
            let Ok(device) = self.nvml.device_by_index(index) else {
                tried += 1;
                continue;
            };
            let Some(bdf) = device
                .pci_info()
                .ok()
                .and_then(|info| crate::nvml::normalize_bus_id(&info.bus_id))
            else {
                tried += 1;
                continue;
            };
            if skip(&bdf) {
                continue;
            }
            tried += 1;
            let _guard = enter(&bdf);
            out.push(self.sample_device(&device, &bdf));
        }
        beat();
        lookups_failed(tried, out)
    }
}

fn lookups_failed(tried: usize, out: Vec<GpuTelemetry>) -> Result<Vec<GpuTelemetry>, String> {
    if tried > 0 && out.is_empty() {
        return Err(format!("NVML lookup failed for all {tried} GPUs"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_are_left_out_and_errors_are_listed() {
        let mut t = GpuTelemetry {
            bdf: "0000:3b:00.0".to_string(),
            temperature_c: Some(61),
            ..GpuTelemetry::default()
        };
        t.errors
            .insert("power_mw".to_string(), "not supported".to_string());
        let json = serde_json::to_value(&t).unwrap();
        assert_eq!(json["temperature_c"], 61);
        assert!(json.get("power_mw").is_none());
        assert!(json.get("ecc").is_none());
        assert_eq!(json["errors"]["power_mw"], "not supported");
    }

    #[test]
    fn one_failed_lookup_does_not_fail_the_sample_of_the_other_gpus() {
        let one = vec![GpuTelemetry {
            bdf: "0000:3b:00.0".to_string(),
            ..GpuTelemetry::default()
        }];
        assert_eq!(lookups_failed(3, one.clone()), Ok(one));
        assert!(lookups_failed(3, Vec::new()).is_err());
        assert_eq!(lookups_failed(0, Vec::new()), Ok(Vec::new()));
    }

    #[test]
    fn throttle_bits_are_named() {
        let t = throttle_of(ThrottleReasons::GPU_IDLE | ThrottleReasons::HW_SLOWDOWN);
        assert_eq!(t.bits, 0x1 | 0x8);
        assert_eq!(t.reasons, ["gpu_idle", "hw_slowdown"]);
    }
}
