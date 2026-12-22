//! Reading the entries of a downloaded ZIP archive one after the other.
//!
//! Only what the OSV archives need: the methods "stored" and "deflate" and
//! the 64-bit fields of archives with more than 65535 entries. The archive
//! comes from the network: every size is checked, nothing is extracted to
//! disk, and an entry is held in memory only up to the caller's limit.

use std::io::{self, BufReader, Read, Seek, SeekFrom};

const EOCD: u32 = 0x0605_4b50;
const EOCD64: u32 = 0x0606_4b50;
const LOCATOR64: u32 = 0x0706_4b50;
const CENTRAL: u32 = 0x0201_4b50;
const LOCAL: u32 = 0x0403_4b50;

fn bad(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("not a usable ZIP archive: {what}"))
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    b.get(i..i + 2).map_or(0, |s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from(u16_at(b, i)) | u32::from(u16_at(b, i + 2)) << 16
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from(u32_at(b, i)) | u64::from(u32_at(b, i + 4)) << 32
}

/// Entry of the central directory.
#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    method: u16,
    flags: u16,
    crc: u32,
    packed: u64,
    pub size: u64,
    offset: u64,
}

/// An open archive: `list` walks the directory, `data` reads the contents.
pub struct Archive<R: Read + Seek> {
    list: BufReader<io::Take<R>>,
    data: R,
    left: u64,
}

impl<R: Read + Seek> Archive<R> {
    /// `list` and `data` are two independent handles to the same file.
    pub fn open(mut list: R, data: R) -> io::Result<Self> {
        let len = list.seek(SeekFrom::End(0))?;
        // the end record is followed by a comment of at most 65535 bytes
        let tail_len = len.min(22 + 65_535 + 20);
        list.seek(SeekFrom::Start(len - tail_len))?;
        let mut tail = vec![0; tail_len as usize];
        list.read_exact(&mut tail)?;
        let end = (0..tail.len().saturating_sub(21)).rev().find(|&i| u32_at(&tail, i) == EOCD).ok_or_else(|| bad("no directory"))?;
        let (mut entries, mut start) = (u64::from(u16_at(&tail, end + 10)), u64::from(u32_at(&tail, end + 16)));
        if (entries == 0xffff || start == 0xffff_ffff) && end >= 20 && u32_at(&tail, end - 20) == LOCATOR64 {
            let mut rec = [0u8; 56];
            list.seek(SeekFrom::Start(u64_at(&tail, end - 12)))?;
            list.read_exact(&mut rec)?;
            if u32_at(&rec, 0) != EOCD64 {
                return Err(bad("damaged 64-bit directory"));
            }
            (entries, start) = (u64_at(&rec, 32), u64_at(&rec, 48));
        }
        let room = len.checked_sub(start).ok_or_else(|| bad("the directory is outside the file"))?;
        // an entry of the directory has at least 46 bytes
        if entries > room / 46 {
            return Err(bad("wrong number of entries"));
        }
        list.seek(SeekFrom::Start(start))?;
        Ok(Archive { list: BufReader::new(list.take(room)), data, left: entries })
    }

    /// The next entry of the directory.
    pub fn next_entry(&mut self) -> io::Result<Option<Entry>> {
        if self.left == 0 {
            return Ok(None);
        }
        self.left -= 1;
        let mut h = [0u8; 46];
        self.list.read_exact(&mut h)?;
        if u32_at(&h, 0) != CENTRAL {
            return Err(bad("damaged directory"));
        }
        let mut rest = vec![0; usize::from(u16_at(&h, 28)) + usize::from(u16_at(&h, 30)) + usize::from(u16_at(&h, 32))];
        self.list.read_exact(&mut rest)?;
        let (name, more) = rest.split_at(usize::from(u16_at(&h, 28)));
        let mut e = Entry {
            name: String::from_utf8_lossy(name).into_owned(),
            method: u16_at(&h, 10),
            flags: u16_at(&h, 8),
            crc: u32_at(&h, 16),
            packed: u64::from(u32_at(&h, 20)),
            size: u64::from(u32_at(&h, 24)),
            offset: u64::from(u32_at(&h, 42)),
        };
        let mut extra = &more[..usize::from(u16_at(&h, 30))];
        while extra.len() >= 4 {
            let n = usize::from(u16_at(extra, 2)).min(extra.len() - 4);
            if u16_at(extra, 0) == 1 {
                // the 64-bit values of the fields that are full, in this order
                let mut v = extra[4..4 + n].as_chunks::<8>().0.iter().map(|c| u64_at(c, 0));
                for f in [&mut e.size, &mut e.packed, &mut e.offset] {
                    if *f == 0xffff_ffff {
                        *f = v.next().ok_or_else(|| bad("damaged directory"))?;
                    }
                }
            }
            extra = &extra[4 + n..];
        }
        Ok(Some(e))
    }

    /// The content of an entry, checked against its size and checksum.
    pub fn read(&mut self, e: &Entry, max: u64) -> io::Result<Vec<u8>> {
        if e.size > max {
            return Err(bad("an entry is too large"));
        }
        if e.flags & 1 != 0 {
            return Err(bad("an entry is encrypted"));
        }
        let mut h = [0u8; 30];
        self.data.seek(SeekFrom::Start(e.offset))?;
        self.data.read_exact(&mut h)?;
        if u32_at(&h, 0) != LOCAL {
            return Err(bad("damaged entry"));
        }
        self.data.seek_relative(i64::from(u16_at(&h, 26)) + i64::from(u16_at(&h, 28)))?;
        let packed = (&mut self.data).take(e.packed);
        let mut out = Vec::new();
        // one byte more than announced shows that the size was wrong
        match e.method {
            0 => packed.take(e.size + 1).read_to_end(&mut out)?,
            8 => flate2::read::DeflateDecoder::new(packed).take(e.size + 1).read_to_end(&mut out)?,
            _ => return Err(bad("unknown compression method")),
        };
        let mut crc = flate2::Crc::new();
        crc.update(&out);
        if out.len() as u64 != e.size || crc.sum() != e.crc {
            return Err(bad("damaged entry"));
        }
        Ok(out)
    }
}

#[cfg(test)]
#[path = "../../tests/pipeline_common/zip_build.rs"]
mod zip_build;

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::zip_build::build;
    use super::*;

    fn read_all(z: &[u8], max: u64) -> io::Result<Vec<(String, Vec<u8>)>> {
        let mut a = Archive::open(Cursor::new(z.to_vec()), Cursor::new(z.to_vec()))?;
        let mut out = Vec::new();
        while let Some(e) = a.next_entry()? {
            let body = a.read(&e, max)?;
            out.push((e.name, body));
        }
        Ok(out)
    }

    #[test]
    fn reads_deflated_and_stored_entries_with_and_without_64_bit_records() {
        let long = b"{\"id\": \"A\"}".repeat(500);
        let files: [(&str, &[u8]); 3] = [("A.json", &long), ("B.json", b"stored"), ("empty.json", b"")];
        for zip64 in [false, true] {
            let got = read_all(&build(&files, zip64), 10_000).unwrap();
            assert_eq!(got.len(), 3);
            for ((n, b), (en, eb)) in got.iter().zip(files) {
                assert_eq!((n.as_str(), b.as_slice()), (en, eb));
            }
        }
        assert!(read_all(&build(&files, false), 100).is_err(), "limit per entry");
        assert!(read_all(&build(&[], false), 100).unwrap().is_empty());
    }

    #[test]
    fn damaged_archives_are_errors_not_panics() {
        let z = build(&[("A.json", &b"hello hello hello".repeat(20)), ("B.json", b"stored")], true);
        for cut in 0..z.len() {
            let _ = read_all(&z[..cut], 10_000);
        }
        let mut wrong = 0;
        for i in 0..z.len() {
            for bit in [0x01, 0x80, 0xff] {
                let mut m = z.clone();
                m[i] ^= bit;
                wrong += usize::from(read_all(&m, 10_000).is_err());
            }
        }
        assert!(wrong > z.len(), "changes are noticed");
        assert!(read_all(b"", 10).is_err());
        assert!(read_all(&[0xff; 4096], 10).is_err());
    }
}
