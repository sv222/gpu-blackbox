use nvml_wrapper::Nvml;
use nvml_wrapper::bitmasks::event::EventTypes;
use nvml_wrapper::enums::event::XidError;
use nvml_wrapper::error::NvmlError;
use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

static LOCK: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

const ENV: &str = "MOCK_NVML_SCENARIO";

fn lib_path() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|d| d.join("libmock_nvml.so"))
        .find(|p| p.exists())
        .unwrap_or_else(|| panic!("run cargo build -p mock-nvml first"))
}

fn write_scenario(dir: &tempfile::TempDir, json: &str) -> PathBuf {
    let p = dir.path().join("scenario.json");
    std::fs::write(&p, json).unwrap();
    p
}

const TWO_DEVICES: &str = r#"{"devices":[
{"bdf":"0000:3b:00.0","uuid":"GPU-00000000-0000-0000-0000-000000000001"},
{"bdf":"0000:af:00.0","uuid":"GPU-00000000-0000-0000-0000-000000000002"}],
"events":[{"after_ms":300,"device":0,"type":"xid","data":79}]}"#;

#[test]
fn init_and_enumerate() {
    let _guard = serial();
    let dir = tempfile::tempdir().unwrap();
    let sc = write_scenario(&dir, TWO_DEVICES);
    unsafe { std::env::set_var(ENV, &sc) };
    let lib = lib_path();
    let nvml = Nvml::builder().lib_path(OsStr::new(&lib)).init().unwrap();
    assert_eq!(nvml.device_count().unwrap(), 2);
    let d0 = nvml.device_by_index(0).unwrap();
    assert!(d0.pci_info().unwrap().bus_id.contains("3b:00"));
    assert_eq!(
        d0.uuid().unwrap(),
        "GPU-00000000-0000-0000-0000-000000000001"
    );
}

#[test]
fn xid_delivered_once() {
    let _guard = serial();
    let dir = tempfile::tempdir().unwrap();
    let sc = write_scenario(&dir, TWO_DEVICES);
    unsafe { std::env::set_var(ENV, &sc) };
    let lib = lib_path();
    let nvml = Nvml::builder().lib_path(OsStr::new(&lib)).init().unwrap();
    let set = nvml.create_event_set().unwrap();
    let d0 = nvml.device_by_index(0).unwrap();
    let set = d0
        .register_events(
            EventTypes::CRITICAL_XID_ERROR | EventTypes::DOUBLE_BIT_ECC_ERROR,
            set,
        )
        .unwrap();
    let ev = set.wait(2000).unwrap();
    assert_eq!(ev.event_type, EventTypes::CRITICAL_XID_ERROR);
    assert_eq!(ev.event_data, Some(XidError::Value(79)));
    match set.wait(200) {
        Err(NvmlError::Timeout) => {}
        other => panic!("expected timeout, got {other:?}"),
    }
}

#[test]
fn missing_env_fails_init() {
    let _guard = serial();
    unsafe { std::env::remove_var(ENV) };
    let lib = lib_path();
    assert!(Nvml::builder().lib_path(OsStr::new(&lib)).init().is_err());
}

#[test]
fn drop_does_not_panic() {
    let _guard = serial();
    let dir = tempfile::tempdir().unwrap();
    let sc = write_scenario(&dir, TWO_DEVICES);
    unsafe { std::env::set_var(ENV, &sc) };
    let lib = lib_path();
    let nvml = Nvml::builder().lib_path(OsStr::new(&lib)).init().unwrap();
    let set = nvml.create_event_set().unwrap();
    drop(set);
    drop(nvml);
}
