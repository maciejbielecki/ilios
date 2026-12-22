//! Writes small ZIP archives for tests (also used by the unit tests of
//! `src/intake/zip.rs`).

use std::io::Write as _;

const EOCD: u32 = 0x0605_4b50;
const EOCD64: u32 = 0x0606_4b50;
const LOCATOR64: u32 = 0x0706_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

/// Every second file is stored, the others are deflated. `zip64` = use the
/// 64-bit records.
pub fn build(files: &[(&str, &[u8])], zip64: bool) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut dir: Vec<u8> = Vec::new();
    for (i, (name, body)) in files.iter().enumerate() {
        let mut crc = flate2::Crc::new();
        crc.update(body);
        let stored = i % 2 == 1;
        let packed = if stored {
            body.to_vec()
        } else {
            let mut d = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            let _ = d.write_all(body);
            d.finish().unwrap_or_default()
        };
        let method: u16 = if stored { 0 } else { 8 };
        let offset = out.len() as u64;
        // sizes only in the directory (bit 3), like streaming writers do
        out.extend(LOCAL.to_le_bytes());
        out.extend([20, 0, 8, 0]);
        out.extend(method.to_le_bytes());
        out.extend([0; 16]);
        out.extend((name.len() as u16).to_le_bytes());
        out.extend([0; 2]);
        out.extend(name.as_bytes());
        out.extend(&packed);
        dir.extend(CENTRAL.to_le_bytes());
        dir.extend([20, 0, 20, 0, 8, 0]);
        dir.extend(method.to_le_bytes());
        dir.extend([0; 4]);
        dir.extend(crc.sum().to_le_bytes());
        dir.extend((packed.len() as u32).to_le_bytes());
        dir.extend((body.len() as u32).to_le_bytes());
        dir.extend((name.len() as u16).to_le_bytes());
        dir.extend((if zip64 { 12u16 } else { 0 }).to_le_bytes());
        dir.extend([0; 10]);
        dir.extend((if zip64 { 0xffff_ffff } else { offset as u32 }).to_le_bytes());
        dir.extend(name.as_bytes());
        if zip64 {
            dir.extend([1, 0, 8, 0]);
            dir.extend(offset.to_le_bytes());
        }
    }
    let (start, n) = (out.len() as u64, files.len() as u64);
    out.extend(&dir);
    let mut end = |n: u16, start: u32| {
        out.extend(EOCD.to_le_bytes());
        out.extend([0; 4]);
        out.extend(n.to_le_bytes());
        out.extend(n.to_le_bytes());
        out.extend((dir.len() as u32).to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend([0; 2]);
    };
    if !zip64 {
        end(n as u16, start as u32);
        return out;
    }
    let at = out.len() as u64;
    out.extend(EOCD64.to_le_bytes());
    out.extend(44u64.to_le_bytes());
    out.extend([0; 12]);
    for v in [n, n, dir.len() as u64, start] {
        out.extend(v.to_le_bytes());
    }
    out.extend(LOCATOR64.to_le_bytes());
    out.extend([0; 4]);
    out.extend(at.to_le_bytes());
    out.extend(1u32.to_le_bytes());
    out.extend(EOCD.to_le_bytes());
    out.extend([0; 4]);
    out.extend([0xff; 12]);
    out.extend([0; 2]);
    out
}
