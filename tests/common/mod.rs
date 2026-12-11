use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

static BUILT: OnceLock<()> = OnceLock::new();

fn find_lib(exe: &Path) -> Option<PathBuf> {
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("libmock_nvml.so"))
        .find(|path| path.exists())
}

fn build_mock(exe: &Path) {
    let profile_dir = exe
        .ancestors()
        .find(|dir| {
            dir.file_name()
                .is_some_and(|name| name == "debug" || name == "release")
        })
        .expect("test binary is not under a debug or release directory");
    let target_dir = profile_dir.parent().unwrap();
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut build = Command::new(cargo);
    build
        .args(["build", "-p", "mock-nvml", "--locked", "--target-dir"])
        .arg(target_dir)
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    if profile_dir
        .file_name()
        .is_some_and(|name| name == "release")
    {
        build.arg("--release");
    }
    let status = build.status().expect("cannot run cargo to build mock-nvml");
    assert!(status.success(), "cargo build -p mock-nvml failed");
}

pub fn mock_lib() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    if let Some(path) = find_lib(&exe) {
        return path;
    }
    BUILT.get_or_init(|| build_mock(&exe));
    find_lib(&exe)
        .unwrap_or_else(|| panic!("libmock_nvml.so not found after cargo build -p mock-nvml"))
}
