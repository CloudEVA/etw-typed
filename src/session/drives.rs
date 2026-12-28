use std::time::{Duration, Instant};

use windows_sys::Win32::Storage::FileSystem::{GetLogicalDrives, QueryDosDeviceW};

use super::wide;

// a volume can be mounted, or get another letter, while the session runs
const RELOAD_AFTER: Duration = Duration::from_secs(5);

// from `\Device\HarddiskVolume3` to `C:`
pub(super) struct Drives {
    letters: Vec<(String, String)>,
    loaded: Instant,
}

impl Drives {
    pub fn load() -> Self {
        // SAFETY: takes no arguments.
        let mask = unsafe { GetLogicalDrives() };
        let present = ('A'..='Z').enumerate().filter(|(bit, _)| (mask >> bit) & 1 != 0);
        let letters = present.filter_map(|(_, letter)| {
            let drive = format!("{letter}:");
            device_of(&drive).map(|device| (device, drive))
        });
        Self { letters: letters.collect(), loaded: Instant::now() }
    }

    // a path on a device without a drive letter, such as a share, is left as logged
    pub fn map(&mut self, path: &mut String) {
        if self.loaded.elapsed() >= RELOAD_AFTER {
            *self = Self::load();
        }
        if let Some(mapped) = self.dos_path(path) {
            *path = mapped;
        }
    }

    fn dos_path(&self, path: &str) -> Option<String> {
        if let Some(dos) = path.strip_prefix(r"\??\") {
            return Some(dos.to_owned());
        }
        self.letters.iter().find_map(|(device, drive)| {
            let (head, tail) = path.split_at_checked(device.len())?;
            (head.eq_ignore_ascii_case(device) && tail.starts_with('\\')).then(|| format!("{drive}{tail}"))
        })
    }
}

fn device_of(drive: &str) -> Option<String> {
    let mut target = [0; 1024];
    // SAFETY: the name is NUL-terminated, and the buffer is passed with its length.
    let written = unsafe { QueryDosDeviceW(wide(drive).as_ptr(), target.as_mut_ptr(), target.len() as u32) };
    // the current mapping comes first, older ones after a NUL
    let current = target[..written as usize].split(|&unit| unit == 0).next()?;
    (!current.is_empty()).then(|| String::from_utf16_lossy(current))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped(path: &str) -> String {
        let letters = [(r"\Device\HarddiskVolume1", "D:"), (r"\Device\HarddiskVolume3", "C:")]
            .map(|(device, drive)| (device.to_owned(), drive.to_owned()));
        let mut path = path.to_owned();
        Drives { letters: letters.into(), loaded: Instant::now() }.map(&mut path);
        path
    }

    // a path gets the drive letter of its volume
    #[test]
    fn volume_becomes_drive_letter() {
        assert_eq!(mapped(r"\Device\HarddiskVolume3\Tools\sampler.exe"), r"C:\Tools\sampler.exe");
        assert_eq!(mapped(r"\device\harddiskvolume1\sampler.exe"), r"D:\sampler.exe");
        assert_eq!(mapped(r"\??\E:\Tools\sampler.exe"), r"E:\Tools\sampler.exe");
    }

    // a path without a matching drive letter is left as logged
    #[test]
    fn unmapped_path_unchanged() {
        for path in [
            r"\Device\HarddiskVolume10\sampler.exe",
            r"\Device\Mup\files.example.com\tools\sampler.exe",
            "\\Device\\HarddiskVolume\u{e9}\\sampler.exe",
            "Registry",
            "",
        ] {
            assert_eq!(mapped(path), path);
        }
    }

    // a changed drive letter is picked up once the table is stale
    #[test]
    fn stale_drive_table_reloaded() {
        let windows = std::env::var("SystemRoot").unwrap();
        let (drive, folder) = windows.split_at(2);
        let device = device_of(drive).unwrap();
        for (age, letter) in [(Duration::ZERO, "?:"), (RELOAD_AFTER, drive)] {
            let loaded = Instant::now().checked_sub(age).unwrap();
            let mut drives = Drives { letters: vec![(device.clone(), "?:".to_owned())], loaded };
            let mut path = format!("{device}{folder}");
            drives.map(&mut path);
            assert!(path.eq_ignore_ascii_case(&format!("{letter}{folder}")), "{path}");
        }
    }

    // the Windows volume maps to its drive letter
    #[test]
    fn windows_drive_resolved() {
        let windows = std::env::var("SystemRoot").unwrap();
        let (drive, folder) = windows.split_at(2);
        let mut path = format!("{}{folder}", device_of(drive).unwrap());
        Drives::load().map(&mut path);
        assert!(path.eq_ignore_ascii_case(&windows), "{path}");
    }
}
