use crate::fs::RootFs;
use crate::kmsg::LineFramer;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const INITIAL_BUF: usize = 8192;
const MAX_BUF: usize = 65536;

#[derive(Debug, PartialEq, Eq)]
pub enum ReadOutcome {
    Record(String),
    WouldBlock,
    Overrun,
    Eof,
}

pub trait RecordSource: Send {
    fn next_record(&mut self) -> io::Result<ReadOutcome>;
    fn wait(&mut self, timeout_ms: i32) -> io::Result<()>;
}

fn poll_readable(fd: RawFd, timeout_ms: i32) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

fn grow_buffer(current: usize) -> Option<usize> {
    let next = current.checked_mul(2)?;
    (next <= MAX_BUF).then_some(next)
}

pub struct DeviceReader {
    file: File,
    buf: Vec<u8>,
}

impl DeviceReader {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        Ok(Self::from_file(file))
    }

    pub fn from_file(file: File) -> Self {
        Self {
            file,
            buf: vec![0; INITIAL_BUF],
        }
    }
}

impl RecordSource for DeviceReader {
    fn next_record(&mut self) -> io::Result<ReadOutcome> {
        loop {
            match self.file.read(&mut self.buf) {
                Ok(0) => return Ok(ReadOutcome::Eof),
                Ok(n) => {
                    let text = String::from_utf8_lossy(&self.buf[..n]).into_owned();
                    return Ok(ReadOutcome::Record(text));
                }
                Err(e) => match e.raw_os_error() {
                    Some(libc::EAGAIN) => return Ok(ReadOutcome::WouldBlock),
                    Some(libc::EPIPE) => return Ok(ReadOutcome::Overrun),
                    Some(libc::EINTR) => continue,
                    Some(libc::EINVAL) => match grow_buffer(self.buf.len()) {
                        Some(next) => self.buf.resize(next, 0),
                        None => return Err(e),
                    },
                    _ => return Err(e),
                },
            }
        }
    }

    fn wait(&mut self, timeout_ms: i32) -> io::Result<()> {
        poll_readable(self.file.as_raw_fd(), timeout_ms)
    }
}

pub struct FileReader {
    fd: RawFd,
    framer: LineFramer<BufReader<File>>,
}

impl FileReader {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        Ok(Self::from_file(file))
    }

    pub fn from_file(file: File) -> Self {
        let fd = file.as_raw_fd();
        Self {
            fd,
            framer: LineFramer::new(BufReader::new(file)),
        }
    }
}

impl RecordSource for FileReader {
    fn next_record(&mut self) -> io::Result<ReadOutcome> {
        match self.framer.next() {
            Some(Ok(record)) => Ok(ReadOutcome::Record(record)),
            Some(Err(e)) if e.kind() == io::ErrorKind::WouldBlock => Ok(ReadOutcome::WouldBlock),
            Some(Err(e)) => Err(e),
            None => Ok(ReadOutcome::Eof),
        }
    }

    fn wait(&mut self, timeout_ms: i32) -> io::Result<()> {
        poll_readable(self.fd, timeout_ms)
    }
}

pub fn open_source(fs: &dyn RootFs, path: &str) -> io::Result<Box<dyn RecordSource>> {
    let file = fs.open_read(path)?;
    if fs.is_char_device(path) {
        Ok(Box::new(DeviceReader::from_file(file)))
    } else {
        Ok(Box::new(FileReader::from_file(file)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn drain(reader: &mut dyn RecordSource) -> Vec<ReadOutcome> {
        let mut out = Vec::new();
        loop {
            let o = reader.next_record().unwrap();
            let done = matches!(o, ReadOutcome::Eof | ReadOutcome::WouldBlock);
            out.push(o);
            if done {
                return out;
            }
        }
    }

    #[test]
    fn file_reader_eof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kmsg.txt");
        std::fs::write(&path, "6,1,1,-;a\n SUBSYSTEM=pci\n6,2,2,-;b\n6,3,3,-;c\n").unwrap();
        let mut reader = FileReader::open(&path).unwrap();
        let outcomes = drain(&mut reader);
        assert_eq!(
            outcomes,
            vec![
                ReadOutcome::Record("6,1,1,-;a\n SUBSYSTEM=pci\n".into()),
                ReadOutcome::Record("6,2,2,-;b\n".into()),
                ReadOutcome::Record("6,3,3,-;c\n".into()),
                ReadOutcome::Eof,
            ]
        );
    }

    #[test]
    fn fifo_reader_wouldblock_then_record() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kmsg.fifo");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let mut reader = FileReader::open(&path).unwrap();
        let mut writer = OpenOptions::new().write(true).open(&path).unwrap();

        assert_eq!(reader.next_record().unwrap(), ReadOutcome::WouldBlock);

        writer.write_all(b"6,1,1,-;a\n").unwrap();
        assert_eq!(
            reader.next_record().unwrap(),
            ReadOutcome::Record("6,1,1,-;a\n".into())
        );
        assert_eq!(reader.next_record().unwrap(), ReadOutcome::WouldBlock);

        writer.write_all(b"6,2,2,-;b\n").unwrap();
        assert_eq!(
            reader.next_record().unwrap(),
            ReadOutcome::Record("6,2,2,-;b\n".into())
        );
        assert_eq!(reader.next_record().unwrap(), ReadOutcome::WouldBlock);

        drop(writer);
        assert_eq!(reader.next_record().unwrap(), ReadOutcome::Eof);
    }

    #[test]
    fn open_source_picks_file_reader_for_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("k.txt"), "6,1,1,-;a\n").unwrap();
        let fs = crate::fs::RealFs::new(dir.path().to_path_buf());
        let mut source = open_source(&fs, "/k.txt").unwrap();
        assert_eq!(
            source.next_record().unwrap(),
            ReadOutcome::Record("6,1,1,-;a\n".into())
        );
        assert_eq!(source.next_record().unwrap(), ReadOutcome::Eof);
    }

    #[test]
    fn fifo_without_writer_is_eof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kmsg.fifo");
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let fs = crate::fs::RealFs::new(dir.path().to_path_buf());
        let mut source = open_source(&fs, "/kmsg.fifo").unwrap();
        assert_eq!(source.next_record().unwrap(), ReadOutcome::Eof);
    }

    #[test]
    fn einval_grows_buffer() {
        let mut size = INITIAL_BUF;
        let mut steps = vec![size];
        while let Some(next) = grow_buffer(size) {
            size = next;
            steps.push(size);
        }
        assert_eq!(steps, vec![8192, 16384, 32768, 65536]);
        assert_eq!(grow_buffer(65536), None);
    }

    #[test]
    #[ignore]
    fn device_reader_reads_live_kmsg() {
        let mut reader = DeviceReader::open(Path::new("/dev/kmsg")).unwrap();
        let mut records = 0;
        loop {
            match reader.next_record().unwrap() {
                ReadOutcome::Record(_) => records += 1,
                ReadOutcome::Overrun => continue,
                ReadOutcome::WouldBlock => break,
                ReadOutcome::Eof => break,
            }
        }
        assert!(records >= 1);
    }
}
