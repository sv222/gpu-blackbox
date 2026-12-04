use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevClass {
    Drm,
    Nvidia,
    NvidiaUvm,
    NvidiaCaps,
    Kfd,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Majors {
    pub drm: u32,
    pub nvidia: u32,
    pub nvidia_uvm: Option<u32>,
    pub nvidia_caps: Option<u32>,
    pub kfd: Option<u32>,
}

impl Default for Majors {
    fn default() -> Self {
        Majors {
            drm: 226,
            nvidia: 195,
            nvidia_uvm: None,
            nvidia_caps: None,
            kfd: None,
        }
    }
}

impl Majors {
    pub fn class_of(&self, major: u32) -> Option<DevClass> {
        if major == self.drm {
            Some(DevClass::Drm)
        } else if major == self.nvidia {
            Some(DevClass::Nvidia)
        } else if Some(major) == self.nvidia_uvm {
            Some(DevClass::NvidiaUvm)
        } else if Some(major) == self.nvidia_caps {
            Some(DevClass::NvidiaCaps)
        } else if Some(major) == self.kfd {
            Some(DevClass::Kfd)
        } else {
            None
        }
    }
}

pub fn parse_proc_devices(text: &str) -> Majors {
    let mut majors = Majors::default();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("Block devices") {
            break;
        }
        let mut parts = line.split_whitespace();
        let (Some(num), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let Ok(num) = num.parse::<u32>() else {
            continue;
        };
        match name {
            "drm" => majors.drm = num,
            "nvidia" => majors.nvidia = num,
            "nvidia-uvm" => majors.nvidia_uvm = Some(num),
            "nvidia-caps" => majors.nvidia_caps = Some(num),
            "kfd" => majors.kfd = Some(num),
            _ => {}
        }
    }
    majors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_devices_dynamic_majors() {
        let text = "Character devices:\n  1 mem\n195 nvidia\n226 drm\n235 nvidia-uvm\n240 kfd\n\nBlock devices:\n  8 sd\n";
        let m = parse_proc_devices(text);
        assert_eq!(m.nvidia_uvm, Some(235));
        assert_eq!(m.kfd, Some(240));
        assert_eq!(m.drm, 226);
        assert_eq!(m.nvidia, 195);
        assert_eq!(m.class_of(235), Some(DevClass::NvidiaUvm));
        assert_eq!(m.class_of(226), Some(DevClass::Drm));
        assert_eq!(m.class_of(8), None);
    }

    #[test]
    fn proc_devices_defaults_and_garbage() {
        let m = parse_proc_devices("garbage\n x y z\n\u{0}\n");
        assert_eq!(m, Majors::default());
        assert_eq!(m.class_of(195), Some(DevClass::Nvidia));
    }

    #[test]
    fn proc_devices_block_section_ignored() {
        let m = parse_proc_devices("Character devices:\n195 nvidia\nBlock devices:\n240 kfd\n");
        assert_eq!(m.kfd, None);
    }
}
