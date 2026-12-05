//! Shared incremental CRC-32C for CASFS wire formats.
const fn table() -> [u32; 256] {
    let mut tab = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u32;
        let mut j = 0;
        while j < 8 {
            v = (v >> 1) ^ (0x82f63b78 & 0u32.wrapping_sub(v & 1));
            j += 1;
        }
        tab[i] = v;
        i += 1;
    }
    tab
}
const CRC: [u32; 256] = table();


pub(crate) struct Crc32c(u32);

impl Crc32c {
    pub(crate) fn new() -> Self { Self(u32::MAX) }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 >> 8) ^ CRC[usize::from((self.0 as u8) ^ b)];
        }
    }

    pub(crate) fn finish(self) -> u32 { !self.0 }
}
