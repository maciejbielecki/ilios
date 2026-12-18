//! Build-time helper that gives the ILIOS Windows executables a `VERSIONINFO`
//! resource (Explorer → Properties → Details) without any external tool.
//!
//! `windres` / `rc.exe` are not reliably installed (the rustup
//! `x86_64-pc-windows-gnu` toolchain does not ship `windres`, and `rc.exe`
//! is not on `PATH` outside a Visual Studio prompt), so the resource is
//! serialized here:
//!
//! * GNU targets (`*-windows-gnu`, `*-windows-gnullvm`): a COFF object with a
//!   `.rsrc` section (resource directory + `VS_VERSIONINFO`), the same shape
//!   `windres` produces, passed to the linker as an extra input object.
//! * MSVC targets: a `.res` file, which `link.exe` accepts as an input.
//!
//! Only the executables get it (`cargo:rustc-link-arg-bins`). For non-Windows
//! targets [`embed_version_info`] does nothing. Any failure is a build error:
//! an executable must never be produced silently without its resource.
//!
//! Usage from a `build.rs`:
//!
//! ```no_run
//! ilios_winres::embed_version_info("ILIOS Agent", "ilios-agent");
//! ```

use std::path::PathBuf;

/// `RT_VERSION`.
const RT_VERSION: u16 = 16;
/// Resource language: English (United States). Matches the string table.
const LANG_EN_US: u16 = 0x0409;
/// Code page of the string table: UTF-16 (1200).
const CP_UNICODE: u16 = 1200;

/// The strings and numbers that end up in the resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionInfo {
    /// Numeric four-part version for the fixed block (`VS_FIXEDFILEINFO`).
    pub version: [u16; 4],
    /// The version as written in the manifest (`0.1.0`, `1.2.0-rc.1`).
    pub version_text: String,
    pub file_description: String,
    pub product_name: String,
    /// Executable name without extension.
    pub internal_name: String,
    /// Executable file name (`ilios-agent.exe`).
    pub original_filename: String,
    pub legal_copyright: String,
    /// Set the `VS_FF_PRERELEASE` flag (the version has a `-pre` suffix).
    pub prerelease: bool,
}

/// Embed the resource into the binaries of the package whose build script
/// calls this. Reads the Cargo build-script environment (`CARGO_PKG_*`,
/// `CARGO_CFG_TARGET_*`, `OUT_DIR`). Panics (= build error) on any failure.
pub fn embed_version_info(file_description: &str, exe_stem: &str) {
    println!("cargo:rerun-if-changed=build.rs");
    if env("CARGO_CFG_TARGET_OS") != "windows" {
        return;
    }
    let version_text = env("CARGO_PKG_VERSION");
    let version = numeric_version(&version_text).unwrap_or_else(|e| panic!("ilios-winres: {e}"));
    let info = VersionInfo {
        version,
        prerelease: version_text.contains('-'),
        version_text,
        file_description: file_description.to_string(),
        product_name: "ILIOS".to_string(),
        internal_name: exe_stem.to_string(),
        original_filename: format!("{exe_stem}.exe"),
        legal_copyright: legal_copyright(&env("CARGO_PKG_AUTHORS"), &env("CARGO_PKG_LICENSE")),
    };
    let blob = version_info_blob(&info);
    let out = PathBuf::from(env("OUT_DIR"));
    let target_env = env("CARGO_CFG_TARGET_ENV");
    let (path, bytes) = if target_env == "msvc" {
        (out.join(format!("{exe_stem}-version.res")), res_file(&blob))
    } else {
        let arch = env("CARGO_CFG_TARGET_ARCH");
        let machine = Machine::from_arch(&arch).unwrap_or_else(|| panic!("ilios-winres: unsupported Windows architecture {arch:?}"));
        (out.join(format!("{exe_stem}-version.o")), coff_object(&blob, machine))
    };
    std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("ilios-winres: cannot write {}: {e}", path.display()));
    println!("cargo:rustc-link-arg-bins={}", path.display());
}

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("ilios-winres: environment variable {name} is not set (not run from a build script?)"))
}

/// `ILIOS contributors; licensed under AGPL-3.0-or-later` from the manifest's
/// `authors` (colon-separated in `CARGO_PKG_AUTHORS`) and `license`.
pub fn legal_copyright(authors: &str, license: &str) -> String {
    let authors: Vec<&str> = authors.split(':').map(str::trim).filter(|a| !a.is_empty()).collect();
    match (authors.is_empty(), license.trim().is_empty()) {
        (false, false) => format!("{}; licensed under {}", authors.join(", "), license.trim()),
        (false, true) => authors.join(", "),
        (true, false) => format!("Licensed under {}", license.trim()),
        (true, true) => String::new(),
    }
}

/// `MAJOR.MINOR.PATCH[-pre][+build]` → `[MAJOR, MINOR, PATCH, 0]`.
pub fn numeric_version(v: &str) -> Result<[u16; 4], String> {
    let core = v.split(['-', '+']).next().unwrap_or_default();
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(format!("version {v:?} is not MAJOR.MINOR.PATCH"));
    }
    let mut out = [0u16; 4];
    for (i, p) in parts.iter().enumerate() {
        out[i] = p.parse().map_err(|_| format!("version {v:?}: component {p:?} is not a number from 0 to 65535"))?;
    }
    Ok(out)
}

fn utf16z(s: &str) -> Vec<u8> {
    s.encode_utf16().chain(std::iter::once(0)).flat_map(u16::to_le_bytes).collect()
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

/// One node of the version-info tree: `wLength, wValueLength, wType, szKey,
/// padding, Value, padding, Children`.
fn node(key: &str, value: &[u8], value_len: u16, text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = vec![0u8; 4];
    b.extend_from_slice(&u16::from(text).to_le_bytes());
    b.extend(utf16z(key));
    pad4(&mut b);
    b.extend_from_slice(value);
    for c in children {
        pad4(&mut b);
        b.extend_from_slice(c);
    }
    let len = u16::try_from(b.len()).expect("version resource larger than 64 KiB");
    b[0..2].copy_from_slice(&len.to_le_bytes());
    b[2..4].copy_from_slice(&value_len.to_le_bytes());
    b
}

fn string_entry(key: &str, value: &str) -> Vec<u8> {
    let v = utf16z(value);
    node(key, &v, (v.len() / 2) as u16, true, &[])
}

/// The `VS_VERSIONINFO` structure (the resource data itself).
pub fn version_info_blob(i: &VersionInfo) -> Vec<u8> {
    let [a, b, c, d] = i.version.map(u32::from);
    let ms = (a << 16) | b;
    let ls = (c << 16) | d;
    let mut fixed = Vec::with_capacity(52);
    for v in [
        0xFEEF_04BD_u32,                    // dwSignature
        0x0001_0000,                        // dwStrucVersion
        ms,                                 // dwFileVersionMS
        ls,                                 // dwFileVersionLS
        ms,                                 // dwProductVersionMS
        ls,                                 // dwProductVersionLS
        0x3F,                               // dwFileFlagsMask
        if i.prerelease { 0x2 } else { 0 }, // dwFileFlags (VS_FF_PRERELEASE)
        0x0004_0004,                        // dwFileOS = VOS_NT_WINDOWS32
        0x1,                                // dwFileType = VFT_APP
        0,                                  // dwFileSubtype
        0,                                  // dwFileDateMS
        0,                                  // dwFileDateLS
    ] {
        fixed.extend_from_slice(&v.to_le_bytes());
    }
    let mut strings = vec![
        string_entry("FileDescription", &i.file_description),
        string_entry("FileVersion", &i.version_text),
        string_entry("InternalName", &i.internal_name),
    ];
    if !i.legal_copyright.is_empty() {
        strings.push(string_entry("LegalCopyright", &i.legal_copyright));
    }
    strings.push(string_entry("OriginalFilename", &i.original_filename));
    strings.push(string_entry("ProductName", &i.product_name));
    strings.push(string_entry("ProductVersion", &i.version_text));
    let table_key = format!("{LANG_EN_US:04X}{CP_UNICODE:04X}");
    let table = node(&table_key, &[], 0, true, &strings);
    let sfi = node("StringFileInfo", &[], 0, true, &[table]);
    let translation = ((u32::from(CP_UNICODE) << 16) | u32::from(LANG_EN_US)).to_le_bytes();
    let var = node("Translation", &translation, 4, false, &[]);
    let vfi = node("VarFileInfo", &[], 0, true, &[var]);
    node("VS_VERSION_INFO", &fixed, fixed.len() as u16, false, &[sfi, vfi])
}

/// A `.res` file (what `rc.exe` writes) holding one `RT_VERSION` resource
/// with ID 1. `link.exe` accepts it as an input file.
pub fn res_file(blob: &[u8]) -> Vec<u8> {
    fn header(out: &mut Vec<u8>, data_size: u32, ty: u16, name: u16, flags: u16, lang: u16) {
        out.extend_from_slice(&data_size.to_le_bytes());
        out.extend_from_slice(&32u32.to_le_bytes()); // HeaderSize
        out.extend_from_slice(&[0xFF, 0xFF]);
        out.extend_from_slice(&ty.to_le_bytes());
        out.extend_from_slice(&[0xFF, 0xFF]);
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
        out.extend_from_slice(&flags.to_le_bytes()); // MemoryFlags
        out.extend_from_slice(&lang.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // Version
        out.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    }
    let mut out = Vec::new();
    header(&mut out, 0, 0, 0, 0, 0); // the empty entry every .res file starts with
    header(&mut out, blob.len() as u32, RT_VERSION, 1, 0x0030, LANG_EN_US); // MOVEABLE | PURE
    out.extend_from_slice(blob);
    pad4(&mut out);
    out
}

/// COFF machine of the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Machine {
    X86_64,
    X86,
    Aarch64,
}

impl Machine {
    /// From `CARGO_CFG_TARGET_ARCH`.
    pub fn from_arch(arch: &str) -> Option<Machine> {
        match arch {
            "x86_64" => Some(Machine::X86_64),
            "x86" => Some(Machine::X86),
            "aarch64" => Some(Machine::Aarch64),
            _ => None,
        }
    }

    fn id(self) -> u16 {
        match self {
            Machine::X86_64 => 0x8664,
            Machine::X86 => 0x014C,
            Machine::Aarch64 => 0xAA64,
        }
    }

    /// Relocation type for a 32-bit image-relative address (RVA).
    fn rva32_reloc(self) -> u16 {
        match self {
            Machine::X86_64 => 0x0003,  // IMAGE_REL_AMD64_ADDR32NB
            Machine::X86 => 0x0007,     // IMAGE_REL_I386_DIR32NB
            Machine::Aarch64 => 0x0002, // IMAGE_REL_ARM64_ADDR32NB
        }
    }
}

/// Offset of the `IMAGE_RESOURCE_DATA_ENTRY` inside the `.rsrc` section.
const DATA_ENTRY_OFFSET: u32 = 72;
/// Offset of the resource data inside the `.rsrc` section.
const DATA_OFFSET: u32 = 88;

/// Raw `.rsrc` section: a three-level resource directory (type `RT_VERSION`
/// → name 1 → language en-US) and the data. The data entry's `OffsetToData`
/// is an RVA; it holds the section-relative offset and gets a relocation.
pub fn rsrc_section(blob: &[u8]) -> Vec<u8> {
    fn dir(out: &mut Vec<u8>, id: u32, target: u32) {
        out.extend_from_slice(&[0u8; 12]); // Characteristics, TimeDateStamp, Major/MinorVersion
        out.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
        out.extend_from_slice(&1u16.to_le_bytes()); // NumberOfIdEntries
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(&target.to_le_bytes());
    }
    const SUBDIR: u32 = 0x8000_0000;
    let mut s = Vec::new();
    dir(&mut s, u32::from(RT_VERSION), SUBDIR | 24);
    dir(&mut s, 1, SUBDIR | 48);
    dir(&mut s, u32::from(LANG_EN_US), DATA_ENTRY_OFFSET);
    debug_assert_eq!(s.len() as u32, DATA_ENTRY_OFFSET);
    s.extend_from_slice(&DATA_OFFSET.to_le_bytes()); // OffsetToData (relocated to an RVA)
    s.extend_from_slice(&(blob.len() as u32).to_le_bytes()); // Size
    s.extend_from_slice(&0u32.to_le_bytes()); // CodePage
    s.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    debug_assert_eq!(s.len() as u32, DATA_OFFSET);
    s.extend_from_slice(blob);
    while !s.len().is_multiple_of(8) {
        s.push(0);
    }
    s
}

/// A COFF object file with the `.rsrc` section, one section symbol and one
/// image-relative relocation, as `windres` emits it.
pub fn coff_object(blob: &[u8], machine: Machine) -> Vec<u8> {
    let section = rsrc_section(blob);
    let raw_ptr: u32 = 20 + 40;
    let reloc_ptr = raw_ptr + section.len() as u32;
    let sym_ptr = reloc_ptr + 10;
    let mut o = Vec::new();
    // IMAGE_FILE_HEADER
    o.extend_from_slice(&machine.id().to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    o.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp (reproducible)
    o.extend_from_slice(&sym_ptr.to_le_bytes());
    o.extend_from_slice(&2u32.to_le_bytes()); // NumberOfSymbols (section symbol + aux record)
    o.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    o.extend_from_slice(&0u16.to_le_bytes()); // Characteristics
    // IMAGE_SECTION_HEADER
    o.extend_from_slice(b".rsrc\0\0\0");
    o.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    o.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    o.extend_from_slice(&(section.len() as u32).to_le_bytes());
    o.extend_from_slice(&raw_ptr.to_le_bytes());
    o.extend_from_slice(&reloc_ptr.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    o.extend_from_slice(&1u16.to_le_bytes()); // NumberOfRelocations
    o.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    // INITIALIZED_DATA | ALIGN_4BYTES | MEM_READ (what windres uses)
    o.extend_from_slice(&0x4030_0040u32.to_le_bytes());
    debug_assert_eq!(o.len() as u32, raw_ptr);
    o.extend_from_slice(&section);
    // IMAGE_RELOCATION
    o.extend_from_slice(&DATA_ENTRY_OFFSET.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes()); // SymbolTableIndex: the section symbol
    o.extend_from_slice(&machine.rva32_reloc().to_le_bytes());
    // Symbol 0: `.rsrc`, section 1, IMAGE_SYM_CLASS_STATIC, one aux record
    o.extend_from_slice(b".rsrc\0\0\0");
    o.extend_from_slice(&0u32.to_le_bytes()); // Value
    o.extend_from_slice(&1i16.to_le_bytes()); // SectionNumber
    o.extend_from_slice(&0u16.to_le_bytes()); // Type
    o.push(3); // StorageClass = STATIC
    o.push(1); // NumberOfAuxSymbols
    // Aux: section definition
    o.extend_from_slice(&(section.len() as u32).to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes()); // NumberOfRelocations
    o.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    o.extend_from_slice(&0u32.to_le_bytes()); // CheckSum
    o.extend_from_slice(&0u16.to_le_bytes()); // Number
    o.push(0); // Selection
    o.extend_from_slice(&[0u8; 3]);
    // String table: just its size field.
    o.extend_from_slice(&4u32.to_le_bytes());
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> VersionInfo {
        VersionInfo {
            version: [0, 1, 0, 0],
            version_text: "0.1.0".into(),
            file_description: "ILIOS Agent".into(),
            product_name: "ILIOS".into(),
            internal_name: "ilios-agent".into(),
            original_filename: "ilios-agent.exe".into(),
            legal_copyright: legal_copyright("ILIOS contributors", "AGPL-3.0-or-later"),
            prerelease: false,
        }
    }

    fn u16_at(b: &[u8], o: usize) -> u16 {
        u16::from_le_bytes([b[o], b[o + 1]])
    }
    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
    }

    #[test]
    fn versions_and_copyright() {
        assert_eq!(numeric_version("0.1.0"), Ok([0, 1, 0, 0]));
        assert_eq!(numeric_version("1.2.3-rc.1+abc"), Ok([1, 2, 3, 0]));
        assert_eq!(numeric_version("1.2.3.4"), Ok([1, 2, 3, 4]));
        assert!(numeric_version("1.70000.0").is_err());
        assert!(numeric_version("x.1").is_err());
        assert!(numeric_version("1.2.3.4.5").is_err());
        assert_eq!(legal_copyright("ILIOS contributors", "AGPL-3.0-or-later"), "ILIOS contributors; licensed under AGPL-3.0-or-later");
        assert_eq!(legal_copyright("A:B", ""), "A, B");
        assert_eq!(legal_copyright("", "MIT"), "Licensed under MIT");
    }

    #[test]
    fn version_blob_layout() {
        let b = version_info_blob(&info());
        assert_eq!(u16_at(&b, 0) as usize, b.len());
        assert_eq!(u16_at(&b, 2), 52); // fixed block length
        assert_eq!(&b[6..6 + 32], &utf16z("VS_VERSION_INFO")[..]);
        // key (6 + 32 = 38) padded to 40, then VS_FIXEDFILEINFO
        assert_eq!(u32_at(&b, 40), 0xFEEF_04BD);
        assert_eq!((u32_at(&b, 48), u32_at(&b, 52)), (0x0000_0001, 0x0000_0000)); // 0.1.0.0
        let text = String::from_utf16_lossy(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>());
        for s in [
            "StringFileInfo",
            "040904B0",
            "FileDescription\0\0ILIOS Agent",
            "OriginalFilename\0ilios-agent.exe",
            "ProductName\0\0ILIOS",
            "LegalCopyright\0ILIOS contributors; licensed under AGPL-3.0-or-later",
            "VarFileInfo",
            "Translation",
        ] {
            assert!(text.contains(s), "{s:?} missing in {text:?}");
        }
        assert!(!text.contains("CompanyName"));
        assert!(b.len().is_multiple_of(4));
    }

    #[test]
    fn res_and_coff_layout() {
        let blob = version_info_blob(&info());
        let res = res_file(&blob);
        assert_eq!(&res[..8], &[0, 0, 0, 0, 32, 0, 0, 0]);
        assert_eq!(u32_at(&res, 32) as usize, blob.len());
        assert_eq!((u16_at(&res, 42), u16_at(&res, 46)), (RT_VERSION, 1));
        assert_eq!(&res[64..64 + blob.len()], &blob[..]);

        let sec = rsrc_section(&blob);
        assert_eq!(u32_at(&sec, 16), 16); // type id RT_VERSION
        assert_eq!(u32_at(&sec, 20), 0x8000_0000 | 24);
        assert_eq!(u32_at(&sec, 64), 0x0409);
        assert_eq!(u32_at(&sec, 72), DATA_OFFSET);
        assert_eq!(u32_at(&sec, 76) as usize, blob.len());
        assert_eq!(&sec[88..88 + blob.len()], &blob[..]);

        let o = coff_object(&blob, Machine::X86_64);
        assert_eq!(u16_at(&o, 0), 0x8664);
        assert_eq!(&o[20..28], b".rsrc\0\0\0");
        assert_eq!(&o[60..60 + sec.len()], &sec[..]);
        let reloc = 60 + sec.len();
        assert_eq!((u32_at(&o, reloc), u16_at(&o, reloc + 8)), (DATA_ENTRY_OFFSET, 3));
        let sym = u32_at(&o, 8) as usize;
        assert_eq!(sym, reloc + 10);
        assert_eq!(o.len(), sym + 36 + 4);
        assert_eq!(Machine::from_arch("aarch64").map(Machine::rva32_reloc), Some(2));
        assert_eq!(Machine::from_arch("riscv64"), None);
    }
}
