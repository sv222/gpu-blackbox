use std::io;

pub mod fixture;
pub mod real;

pub use fixture::FixtureFs;
pub use real::RealFs;

pub trait RootFs: Send + Sync {
    fn read_to_string(&self, path: &str, cap: usize) -> io::Result<String>;
    fn read_bytes(&self, path: &str, cap: usize) -> io::Result<Vec<u8>>;
    fn read_dir(&self, path: &str) -> io::Result<Vec<String>>;
    fn read_link(&self, path: &str) -> io::Result<String>;
    fn stat_rdev(&self, path: &str) -> io::Result<Option<(u32, u32)>>;
    fn stat_file_id(&self, path: &str) -> io::Result<(u64, u64)>;
    fn exists(&self, path: &str) -> bool;
    fn is_char_device(&self, path: &str) -> bool;
    fn open_read(&self, path: &str) -> io::Result<std::fs::File>;
    fn open_rw(&self, path: &str) -> io::Result<std::fs::File>;
    fn open_append(&self, path: &str) -> io::Result<std::fs::File>;
    fn open_write_existing(&self, path: &str) -> io::Result<std::fs::File>;
}
