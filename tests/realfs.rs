#![cfg(target_os = "linux")]

use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

use gpu_blackbox::fs::{RealFs, RootFs};

#[test]
fn real_fd_scan_sees_dev_null() {
    let file = File::open("/dev/null").unwrap();
    let fs = RealFs::new(PathBuf::from("/"));
    let path = format!("/proc/self/fd/{}", file.as_raw_fd());
    assert_eq!(fs.read_link(&path).unwrap(), "/dev/null");
    assert_eq!(fs.stat_rdev(&path).unwrap(), Some((1, 3)));
}

#[test]
fn real_pipe_has_no_rdev() {
    let (reader, _writer) = std::io::pipe().unwrap();
    let fs = RealFs::new(PathBuf::from("/"));
    let path = format!("/proc/self/fd/{}", reader.as_raw_fd());
    assert!(fs.read_link(&path).unwrap().starts_with("pipe:"));
    assert_eq!(fs.stat_rdev(&path).unwrap(), None);
}
