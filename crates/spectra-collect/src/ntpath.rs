//! Windows kernel paths → DOS paths. Drivers, BAM, Prefetch and Code Integrity
//! events name files as `\Device\HarddiskVolume3\…`, `\SystemRoot\…`, `\??\C:\…`
//! or `System32\drivers\x.sys`; the report uses `C:\…` so that rules and people
//! see one form.

/// Where the kernel names point on this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Roots {
    /// `C:\Windows`.
    pub system_root: String,
    /// `("\Device\HarddiskVolume3", "C:")`, from `QueryDosDeviceW`.
    pub devices: Vec<(String, String)>,
}

fn strip_prefix_ignore_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

fn is_drive_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

impl Roots {
    /// DOS form of `path`; unknown forms are returned unchanged.
    pub fn to_dos(&self, path: &str) -> String {
        let path = path.trim().trim_matches('"');
        for prefix in [r"\??\", r"\\?\"] {
            if let Some(rest) = strip_prefix_ignore_case(path, prefix) {
                return if strip_prefix_ignore_case(rest, r"UNC\").is_some() {
                    path.to_owned()
                } else {
                    self.to_dos(rest)
                };
            }
        }
        for prefix in [r"\SystemRoot\", r"%SystemRoot%\", r"%windir%\"] {
            if let Some(rest) = strip_prefix_ignore_case(path, prefix) {
                return format!("{}\\{rest}", self.system_root);
            }
        }
        if let Some(rest) = strip_prefix_ignore_case(path, r"\Device\") {
            let after_device = rest.find('\\').unwrap_or(rest.len());
            let device = &path[..r"\Device\".len() + after_device];
            if let Some((_, letter)) = self
                .devices
                .iter()
                .find(|(d, _)| d.eq_ignore_ascii_case(device))
            {
                return format!("{letter}{}", &path[device.len()..]);
            }
            return path.to_owned();
        }
        if is_drive_path(path) {
            return path.to_owned();
        }
        if let Some(rest) = path.strip_prefix('\\') {
            // `\Windows\…`: on the system drive.
            let drive = self.system_root.get(..2).unwrap_or("C:");
            return format!("{drive}\\{rest}");
        }
        if path.is_empty() {
            return String::new();
        }
        // `System32\drivers\x.sys` in a service's ImagePath: relative to the system root.
        format!("{}\\{path}", self.system_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots() -> Roots {
        Roots {
            system_root: r"C:\Windows".into(),
            devices: vec![
                (r"\Device\HarddiskVolume3".into(), "C:".into()),
                (r"\Device\HarddiskVolume12".into(), "D:".into()),
            ],
        }
    }

    #[test]
    fn kernel_paths_become_dos_paths() {
        let r = roots();
        let cases = [
            (
                r"\SystemRoot\system32\ntoskrnl.exe",
                r"C:\Windows\system32\ntoskrnl.exe",
            ),
            (
                r"\systemroot\System32\drivers\x.sys",
                r"C:\Windows\System32\drivers\x.sys",
            ),
            (r"\??\C:\Tools\drv.sys", r"C:\Tools\drv.sys"),
            (r"\\?\D:\x.sys", r"D:\x.sys"),
            (
                r"System32\drivers\acpi.sys",
                r"C:\Windows\System32\drivers\acpi.sys",
            ),
            (r"\Windows\System32\x.dll", r"C:\Windows\System32\x.dll"),
            (
                r"\Device\HarddiskVolume3\Users\p\a.exe",
                r"C:\Users\p\a.exe",
            ),
            (r"\device\harddiskvolume12\Games\b.exe", r"D:\Games\b.exe"),
            // A device number that is a prefix of another must not match.
            (
                r"\Device\HarddiskVolume1\x.exe",
                r"\Device\HarddiskVolume1\x.exe",
            ),
            (r"\??\UNC\server\share\x.sys", r"\??\UNC\server\share\x.sys"),
            (r#""C:\Program Files\x\x.sys""#, r"C:\Program Files\x\x.sys"),
            (r"%SystemRoot%\x.sys", r"C:\Windows\x.sys"),
        ];
        for (kernel, dos) in cases {
            assert_eq!(r.to_dos(kernel), dos, "{kernel}");
        }
    }
}
