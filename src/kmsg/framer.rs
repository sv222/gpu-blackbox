use std::io::{self, BufRead};

pub struct LineFramer<R: BufRead> {
    reader: R,
    partial: Vec<u8>,
    pending: Option<String>,
}

impl<R: BufRead> LineFramer<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            partial: Vec::new(),
            pending: None,
        }
    }

    fn take_line(&mut self) -> String {
        let bytes = std::mem::take(&mut self.partial);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl<R: BufRead> Iterator for LineFramer<R> {
    type Item = io::Result<String>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let read = match self.reader.read_until(b'\n', &mut self.partial) {
                Ok(n) => n,
                Err(e) => return Some(Err(e)),
            };
            if read == 0 && self.partial.is_empty() {
                return self.pending.take().map(Ok);
            }
            let line = self.take_line();
            if line.starts_with(' ') {
                if let Some(pending) = self.pending.as_mut() {
                    pending.push_str(&line);
                    continue;
                }
            }
            if let Some(done) = self.pending.replace(line) {
                return Some(Ok(done));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor, Read};

    #[test]
    fn framer_joins_continuations() {
        let data = "6,1,1,-;a\n SUBSYSTEM=pci\n DEVICE=+pci:x\n6,2,2,-;b\n SUBSYSTEM=pci\n6,3,3,-;c\n";
        let items: Vec<String> = LineFramer::new(Cursor::new(data))
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(items.len(), 3);
        assert!(items[0].contains(" DEVICE="));
        assert_eq!(items[0], "6,1,1,-;a\n SUBSYSTEM=pci\n DEVICE=+pci:x\n");
        assert_eq!(items[2], "6,3,3,-;c\n");
    }

    #[test]
    fn framer_handles_eof_without_newline() {
        let items: Vec<String> = LineFramer::new(Cursor::new("6,1,1,-;a\n6,2,2,-;b"))
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(items, vec!["6,1,1,-;a\n", "6,2,2,-;b"]);
    }

    #[test]
    fn framer_tolerates_invalid_utf8() {
        let items: Vec<String> = LineFramer::new(Cursor::new(b"6,1,1,-;a\xffb\n".to_vec()))
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(items.len(), 1);
        assert!(items[0].contains('\u{fffd}'));
    }

    enum Step {
        Data(&'static [u8]),
        Block,
    }

    struct Scripted {
        steps: Vec<Step>,
    }

    impl Read for Scripted {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.steps.is_empty() {
                return Ok(0);
            }
            match self.steps.remove(0) {
                Step::Data(d) => {
                    buf[..d.len()].copy_from_slice(d);
                    Ok(d.len())
                }
                Step::Block => Err(io::ErrorKind::WouldBlock.into()),
            }
        }
    }

    #[test]
    fn framer_keeps_partial_line_across_wouldblock() {
        let reader = BufReader::new(Scripted {
            steps: vec![Step::Data(b"6,1,2,-;he"), Step::Block, Step::Data(b"llo\n")],
        });
        let mut framer = LineFramer::new(reader);
        let first = framer.next().unwrap();
        assert_eq!(first.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(framer.next().unwrap().unwrap(), "6,1,2,-;hello\n");
        assert!(framer.next().is_none());
    }
}
