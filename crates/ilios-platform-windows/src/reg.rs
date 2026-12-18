//! Safe registry access: RAII keys, value enumeration and value rendering.

use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_NOTIFY, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
    REG_SAM_FLAGS, REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW,
};
use windows::core::PCWSTR;

use crate::util::{from_wide, wide};

/// Registry view to open (64-bit native or the WOW64 32-bit view).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub(crate) enum View {
    #[default]
    Native64,
    Wow32,
}

/// Open registry key, closed on drop.
#[derive(Debug)]
pub(crate) struct RegKey(HKEY);

// SAFETY: registry handles are process-wide and usable from any thread.
unsafe impl Send for RegKey {}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: we own the key handle and close it once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

/// Split `HKLM\Software\...` into a predefined root and the sub path.
/// Accepts short (`HKLM`, `HKCU`, `HKU`, `HKCR`) and long (`HKEY_LOCAL_MACHINE`)
/// root names, case-insensitively.
pub(crate) fn split_root(path: &str) -> Option<(HKEY, &'static str, &str)> {
    let (root, rest) = match path.split_once('\\') {
        Some((r, rest)) => (r, rest),
        None => (path, ""),
    };
    let (hk, short) = match root.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => (HKEY_LOCAL_MACHINE, "HKLM"),
        "HKCU" | "HKEY_CURRENT_USER" => (HKEY_CURRENT_USER, "HKCU"),
        "HKU" | "HKEY_USERS" => (HKEY_USERS, "HKU"),
        "HKCR" | "HKEY_CLASSES_ROOT" => (HKEY_CLASSES_ROOT, "HKCR"),
        _ => return None,
    };
    Some((hk, short, rest))
}

fn sam(view: View, extra: REG_SAM_FLAGS) -> REG_SAM_FLAGS {
    let v = match view {
        View::Native64 => KEY_WOW64_64KEY,
        View::Wow32 => KEY_WOW64_32KEY,
    };
    KEY_READ | v | extra
}

impl RegKey {
    /// Open `path` (e.g. `HKLM\SOFTWARE\Microsoft`) for reading. Errors are Win32 codes.
    pub(crate) fn open(path: &str, view: View) -> Result<RegKey, u32> {
        let (root, _, sub) = split_root(path).ok_or(87u32)?;
        Self::open_under(root, sub, view, false)
    }

    /// Like [`RegKey::open`] but also requests `KEY_NOTIFY`.
    pub(crate) fn open_notify(path: &str, view: View) -> Result<RegKey, u32> {
        let (root, _, sub) = split_root(path).ok_or(87u32)?;
        Self::open_under(root, sub, view, true)
    }

    fn open_under(root: HKEY, sub: &str, view: View, notify: bool) -> Result<RegKey, u32> {
        let w = wide(sub);
        let mut out = HKEY::default();
        let extra = if notify { KEY_NOTIFY } else { REG_SAM_FLAGS(0) };
        // SAFETY: `w` is NUL-terminated and outlives the call; `out` is a valid out pointer.
        let rc = unsafe { RegOpenKeyExW(root, PCWSTR(w.as_ptr()), Some(0), sam(view, extra), &mut out) };
        if rc != ERROR_SUCCESS {
            return Err(rc.0);
        }
        Ok(RegKey(out))
    }

    /// Open a sub key of this key.
    pub(crate) fn open_sub(&self, sub: &str, view: View) -> Result<RegKey, u32> {
        Self::open_under(self.0, sub, view, false)
    }

    pub(crate) fn raw(&self) -> HKEY {
        self.0
    }

    /// Names of the direct sub keys.
    pub(crate) fn subkeys(&self) -> Result<Vec<String>, u32> {
        let (max_sub, _, _) = self.info()?;
        let mut out = Vec::new();
        let mut buf = vec![0u16; max_sub as usize + 2];
        let mut i = 0u32;
        loop {
            let mut len = buf.len() as u32;
            // SAFETY: buf is valid for `len` u16s; other out params are optional.
            let rc = unsafe { RegEnumKeyExW(self.0, i, Some(windows::core::PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None) };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_MORE_DATA {
                buf.resize(buf.len() * 2 + 256, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return Err(rc.0);
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            i += 1;
        }
        Ok(out)
    }

    /// (max sub key name len, max value name len, max value data len)
    fn info(&self) -> Result<(u32, u32, u32), u32> {
        let (mut sk, mut vn, mut vd) = (0u32, 0u32, 0u32);
        // SAFETY: only out params, all valid.
        let rc = unsafe {
            RegQueryInfoKeyW(self.0, None, None, None, None, Some(&mut sk), None, None, Some(&mut vn), Some(&mut vd), None, None)
        };
        if rc != ERROR_SUCCESS {
            return Err(rc.0);
        }
        Ok((sk, vn, vd))
    }

    /// All values of this key, in enumeration order.
    pub(crate) fn values(&self) -> Result<Vec<(String, RegValue)>, u32> {
        let (_, max_name, max_data) = self.info()?;
        let mut name = vec![0u16; max_name as usize + 2];
        let mut data = vec![0u8; max_data as usize + 8];
        let mut out = Vec::new();
        let mut i = 0u32;
        loop {
            let mut nlen = name.len() as u32;
            let mut dlen = data.len() as u32;
            let mut ty = 0u32;
            // SAFETY: buffers are valid for the given lengths.
            let rc = unsafe {
                RegEnumValueW(
                    self.0,
                    i,
                    Some(windows::core::PWSTR(name.as_mut_ptr())),
                    &mut nlen,
                    None,
                    Some(&mut ty),
                    Some(data.as_mut_ptr()),
                    Some(&mut dlen),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_MORE_DATA {
                // Value grew between RegQueryInfoKey and now.
                name.resize(name.len() * 2 + 256, 0);
                data.resize(data.len() * 2 + 4096, 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return Err(rc.0);
            }
            out.push((String::from_utf16_lossy(&name[..nlen as usize]), RegValue { kind: ty, data: data[..dlen as usize].to_vec() }));
            i += 1;
        }
        Ok(out)
    }

    /// Read one value. `Ok(None)` when it does not exist.
    pub(crate) fn value(&self, name: &str) -> Result<Option<RegValue>, u32> {
        let w = wide(name);
        let mut ty = REG_VALUE_TYPE(0);
        let mut len = 0u32;
        // SAFETY: size query; `w` is NUL-terminated.
        let rc = unsafe { RegQueryValueExW(self.0, PCWSTR(w.as_ptr()), None, Some(&mut ty), None, Some(&mut len)) };
        if rc.0 == 2 {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            return Err(rc.0);
        }
        loop {
            let mut buf = vec![0u8; len as usize + 8];
            let mut l2 = buf.len() as u32;
            // SAFETY: `buf` is valid for `l2` bytes.
            let rc: WIN32_ERROR =
                unsafe { RegQueryValueExW(self.0, PCWSTR(w.as_ptr()), None, Some(&mut ty), Some(buf.as_mut_ptr()), Some(&mut l2)) };
            if rc == ERROR_MORE_DATA {
                len = l2.max(len * 2);
                continue;
            }
            if rc.0 == 2 {
                return Ok(None);
            }
            if rc != ERROR_SUCCESS {
                return Err(rc.0);
            }
            buf.truncate(l2 as usize);
            return Ok(Some(RegValue { kind: ty.0, data: buf }));
        }
    }

    pub(crate) fn string(&self, name: &str) -> Option<String> {
        self.value(name).ok().flatten().and_then(|v| v.as_string())
    }

    pub(crate) fn dword(&self, name: &str) -> Option<u32> {
        self.value(name).ok().flatten().and_then(|v| v.as_u64()).map(|v| v as u32)
    }
}

/// Raw registry value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RegValue {
    pub kind: u32,
    pub data: Vec<u8>,
}

impl RegValue {
    pub(crate) fn type_name(&self) -> &'static str {
        type_name(self.kind)
    }

    fn utf16(&self) -> Vec<u16> {
        self.data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
    }

    /// REG_SZ / REG_EXPAND_SZ (and REG_MULTI_SZ joined by `\n`) as text.
    pub(crate) fn as_string(&self) -> Option<String> {
        match self.kind {
            1 | 2 => Some(from_wide(&self.utf16())),
            7 => Some(self.multi().join("\n")),
            _ => None,
        }
    }

    pub(crate) fn multi(&self) -> Vec<String> {
        self.utf16().split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match (self.kind, self.data.len()) {
            (4, n) if n >= 4 => Some(u32::from_le_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]) as u64),
            (5, n) if n >= 4 => Some(u32::from_be_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]) as u64),
            (11, n) if n >= 8 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&self.data[..8]);
                Some(u64::from_le_bytes(b))
            }
            _ => None,
        }
    }

    /// Human-readable rendering, capped at `max` characters.
    pub(crate) fn display(&self, max: usize) -> String {
        let s = match self.kind {
            1 | 2 | 7 => self.as_string().unwrap_or_default(),
            4 | 5 | 11 => match self.as_u64() {
                Some(v) => format!("{v} (0x{v:X})"),
                None => hex(&self.data),
            },
            _ => hex(&self.data),
        };
        crate::util::cap(&s, max)
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `REG_*` name of a registry value type.
pub(crate) fn type_name(kind: u32) -> &'static str {
    match kind {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        8 => "REG_RESOURCE_LIST",
        9 => "REG_FULL_RESOURCE_DESCRIPTOR",
        10 => "REG_RESOURCE_REQUIREMENTS_LIST",
        11 => "REG_QWORD",
        _ => "REG_UNKNOWN",
    }
}

/// Convenience: read a string value from `path`.
pub(crate) fn read_string(path: &str, name: &str) -> Option<String> {
    RegKey::open(path, View::Native64).ok()?.string(name)
}

/// Convenience: read a DWORD value from `path`.
pub(crate) fn read_dword(path: &str, name: &str) -> Option<u32> {
    RegKey::open(path, View::Native64).ok()?.dword(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_rendering() {
        let sz = RegValue { kind: 1, data: "abc\0".encode_utf16().flat_map(|c| c.to_le_bytes()).collect() };
        assert_eq!(sz.as_string().unwrap(), "abc");
        let multi = RegValue { kind: 7, data: "a\0b\0\0".encode_utf16().flat_map(|c| c.to_le_bytes()).collect() };
        assert_eq!(multi.display(100), "a\nb");
        let dw = RegValue { kind: 4, data: 1u32.to_le_bytes().to_vec() };
        assert_eq!(dw.display(100), "1 (0x1)");
        let bin = RegValue { kind: 3, data: vec![0xde, 0xad, 0xbe, 0xef] };
        assert_eq!(bin.display(4), "dead…");
        assert_eq!(bin.type_name(), "REG_BINARY");
    }

    #[test]
    fn root_parsing() {
        assert_eq!(split_root(r"HKLM\Software\X").map(|r| (r.1, r.2)), Some(("HKLM", r"Software\X")));
        assert_eq!(split_root(r"HKEY_CURRENT_USER\Environment").map(|r| r.1), Some("HKCU"));
        assert!(split_root(r"HKXX\a").is_none());
    }

    #[test]
    fn reads_real_registry() {
        let v = read_string(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild");
        assert!(v.is_some_and(|b| b.chars().all(|c| c.is_ascii_digit())));
        let k = RegKey::open(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion", View::Native64).unwrap();
        assert!(k.values().unwrap().iter().any(|(n, _)| n == "ProductName"));
        assert!(!k.subkeys().unwrap().is_empty());
    }
}
