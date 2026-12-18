//! Small COM helpers: apartment-per-call threads and an owning VARIANT.

use std::mem::ManuallyDrop;

use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Variant::{
    VAR_CHANGE_FLAGS, VARIANT, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I4, VT_NULL, VariantChangeType, VariantClear,
};
use windows::core::BSTR;

/// Run `f` on a fresh OS thread inside a multithreaded COM apartment.
///
/// COM state never leaks into tokio's blocking pool this way. Call from a
/// blocking context (`spawn_blocking`).
pub(crate) fn with_com<R: Send + 'static>(f: impl FnOnce() -> Result<R, String> + Send + 'static) -> Result<R, String> {
    let h = std::thread::Builder::new()
        .name("ilios-com".into())
        .spawn(move || {
            // SAFETY: initialises COM for this new thread only; balanced below.
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_err() {
                return Err(format!("CoInitializeEx failed: 0x{:08X}", hr.0 as u32));
            }
            let r = f();
            // SAFETY: balanced with the successful CoInitializeEx above; all
            // COM objects created by `f` were dropped when it returned.
            unsafe { CoUninitialize() };
            r
        })
        .map_err(|e| e.to_string())?;
    h.join().map_err(|_| "COM worker thread panicked".to_string())?
}

/// BSTR to String (lossy).
pub(crate) fn bstr(b: &BSTR) -> String {
    String::from_utf16_lossy(b)
}

/// A VARIANT that is cleared on drop.
#[derive(Default)]
pub(crate) struct Var(pub VARIANT);

impl Drop for Var {
    fn drop(&mut self) {
        // SAFETY: the VARIANT is valid (zeroed or written by COM / our ctors).
        unsafe {
            let _ = VariantClear(&mut self.0);
        }
    }
}

impl Var {
    /// VT_I4.
    pub(crate) fn i4(v: i32) -> Self {
        let mut x = VARIANT::default();
        // SAFETY: writing the discriminant and the matching union member.
        unsafe {
            (*x.Anonymous.Anonymous).vt = VT_I4;
            (*x.Anonymous.Anonymous).Anonymous.lVal = v;
        }
        Var(x)
    }

    /// VT_EMPTY (used for optional COM arguments).
    pub(crate) fn empty() -> Self {
        Var::default()
    }

    fn vt(&self) -> u16 {
        // SAFETY: vt is always valid to read.
        unsafe { self.0.Anonymous.Anonymous.vt.0 }
    }

    pub(crate) fn is_null(&self) -> bool {
        let vt = self.vt();
        vt == VT_EMPTY.0 || vt == VT_NULL.0
    }

    /// Boolean (VT_BOOL), or numeric != 0.
    pub(crate) fn as_bool(&self) -> Option<bool> {
        if self.vt() == VT_BOOL.0 {
            // SAFETY: vt says boolVal is the active member.
            return Some(unsafe { self.0.Anonymous.Anonymous.Anonymous.boolVal.0 } != 0);
        }
        self.as_i64().map(|v| v != 0)
    }

    /// Any numeric VARIANT (or numeric string) as i64.
    pub(crate) fn as_i64(&self) -> Option<i64> {
        if self.is_null() {
            return None;
        }
        self.as_string()?.trim().parse::<i64>().ok()
    }

    /// Convert to text with VariantChangeType (numbers, BSTR, bools).
    pub(crate) fn as_string(&self) -> Option<String> {
        if self.is_null() {
            return None;
        }
        if self.vt() == VT_BSTR.0 {
            // SAFETY: vt says bstrVal is the active member.
            return Some(unsafe { bstr(&self.0.Anonymous.Anonymous.Anonymous.bstrVal) });
        }
        if self.vt() == VT_BOOL.0 {
            return self.as_bool().map(|b| b.to_string());
        }
        let mut out = Var::default();
        // SAFETY: both VARIANTs are valid; `out` is cleared on drop.
        unsafe { VariantChangeType(&mut out.0, &self.0, VAR_CHANGE_FLAGS(0), VT_BSTR) }.ok()?;
        // SAFETY: conversion succeeded, so bstrVal is the active member.
        let b: &ManuallyDrop<BSTR> = unsafe { &out.0.Anonymous.Anonymous.Anonymous.bstrVal };
        Some(bstr(b))
    }
}

impl Var {
    /// Best-effort JSON rendering (bool, integer, string, or null).
    pub(crate) fn to_json(&self) -> serde_json::Value {
        if self.is_null() {
            return serde_json::Value::Null;
        }
        if self.vt() == VT_BOOL.0 {
            return self.as_bool().into();
        }
        if self.vt() == VT_BSTR.0 {
            return self.as_string().into();
        }
        if self.vt() & 0x2000 != 0 {
            return serde_json::Value::String("<array>".into()); // VT_ARRAY: not needed by callers
        }
        match self.as_i64() {
            Some(n) => n.into(),
            None => self.as_string().into(),
        }
    }
}

/// Run a WQL query in `namespace` and return the requested properties of
/// every instance. Call from inside [`with_com`].
pub(crate) fn wmi_query(
    namespace: &str,
    wql: &str,
    props: &[&str],
) -> Result<Vec<std::collections::BTreeMap<String, serde_json::Value>>, WmiError> {
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, CoSetProxyBlanket, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
    };
    use windows::Win32::System::Wmi::{
        IWbemClassObject, IWbemLocator, WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE, WbemLocator,
    };
    // SAFETY (whole block): standard WMI client sequence on a COM thread;
    // interfaces are reference counted by the windows crate, VARIANTs are
    // owned by `Var`.
    unsafe {
        let loc: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER).map_err(WmiError::from)?;
        let e = BSTR::new();
        let svc = loc.ConnectServer(&BSTR::from(namespace), &e, &e, &e, 0, &e, None).map_err(WmiError::from)?;
        // RPC_C_AUTHN_WINNT = 10, RPC_C_AUTHZ_NONE = 0
        CoSetProxyBlanket(&svc, 10, 0, windows::core::PCWSTR::null(), RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE)
            .map_err(WmiError::from)?;
        let en = svc
            .ExecQuery(&BSTR::from("WQL"), &BSTR::from(wql), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None)
            .map_err(WmiError::from)?;
        let mut out = Vec::new();
        loop {
            let mut objs: [Option<IWbemClassObject>; 1] = [None];
            let mut n = 0u32;
            let hr = en.Next(WBEM_INFINITE, &mut objs, &mut n);
            if hr.is_err() {
                return Err(WmiError { hresult: hr.0 as u32, text: windows::core::Error::from(hr).message() });
            }
            let Some(obj) = objs[0].take().filter(|_| n == 1) else { break };
            let mut row = std::collections::BTreeMap::new();
            for p in props {
                let mut v = Var::default();
                let w = crate::util::wide(p);
                if obj.Get(windows::core::PCWSTR(w.as_ptr()), 0, &mut v.0, None, None).is_ok() {
                    row.insert((*p).to_string(), v.to_json());
                }
            }
            out.push(row);
        }
        Ok(out)
    }
}

/// A WMI failure with its HRESULT (e.g. 0x8004100E = namespace not found).
#[derive(Debug, Clone)]
pub(crate) struct WmiError {
    pub hresult: u32,
    pub text: String,
}

impl From<windows::core::Error> for WmiError {
    fn from(e: windows::core::Error) -> Self {
        WmiError { hresult: e.code().0 as u32, text: e.message() }
    }
}

impl std::fmt::Display for WmiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self.hresult {
            0x8004100E => " (WBEM_E_INVALID_NAMESPACE)",
            0x80041003 => " (WBEM_E_ACCESS_DENIED)",
            0x80041010 => " (WBEM_E_INVALID_CLASS)",
            0x80070005 => " (E_ACCESSDENIED)",
            _ => "",
        };
        write!(f, "WMI error 0x{:08X}{name}: {}", self.hresult, self.text.trim())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wmi_os_query() {
        let rows = with_com(|| {
            wmi_query(r"ROOT\CIMV2", "SELECT Caption, BuildNumber FROM Win32_OperatingSystem", &["Caption", "BuildNumber"])
                .map_err(|e| e.to_string())
        })
        .unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0]["Caption"].as_str().unwrap().contains("Windows"));
        let err = with_com(|| Ok(wmi_query(r"ROOT\DoesNotExist", "SELECT * FROM X", &[]).unwrap_err())).unwrap();
        assert_eq!(err.hresult, 0x8004100E);
    }

    #[test]
    fn variant_roundtrip() {
        let v = Var::i4(42);
        assert_eq!(v.as_i64(), Some(42));
        assert_eq!(v.as_string().as_deref(), Some("42"));
        assert_eq!(v.as_bool(), Some(true));
        assert!(Var::empty().is_null());
        assert_eq!(with_com(|| Ok(7)).unwrap(), 7);
    }
}
