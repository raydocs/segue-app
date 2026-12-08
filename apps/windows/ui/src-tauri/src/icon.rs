//! The app and tray icon, drawn in code so the repository carries no image
//! files. `build.rs` includes this module to write the `.ico` that Windows
//! embeds in `Segue.exe`.

/// A blue-to-indigo disc with a white wing mark, as straight RGBA rows.
pub fn rgba(size: u32) -> Vec<u8> {
    let s = size as f32;
    let mut pixels = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let (fx, fy) = ((x as f32 + 0.5) / s, (y as f32 + 0.5) / s);
            let (dx, dy) = (fx - 0.5, fy - 0.5);
            let distance = (dx * dx + dy * dy).sqrt();
            let coverage = ((0.5 - distance) * s).clamp(0.0, 1.0);
            let t = (fx + fy) / 2.0;
            let mut rgb = [
                59.0 + (99.0 - 59.0) * t,
                130.0 + (102.0 - 130.0) * t,
                246.0 + (241.0 - 246.0) * t,
            ];
            // Wing: a shallow chevron across the middle of the disc.
            let wing = (fy - (0.46 + dx.abs() * 0.55)).abs() < 0.075 && dx.abs() < 0.32;
            if wing {
                rgb = [255.0, 255.0, 255.0];
            }
            pixels.extend_from_slice(&[
                rgb[0] as u8,
                rgb[1] as u8,
                rgb[2] as u8,
                (coverage * 255.0) as u8,
            ]);
        }
    }
    pixels
}

/// An RGBA PNG with stored (uncompressed) deflate blocks, so no encoder
/// crate is needed.
#[allow(dead_code)]
pub fn png(size: u32) -> Vec<u8> {
    let rgba = rgba(size);
    let mut raw = Vec::with_capacity(rgba.len() + size as usize);
    for row in rgba.chunks((size * 4) as usize) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut zlib = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(0xffff).collect();
    for (i, block) in blocks.iter().enumerate() {
        zlib.push(u8::from(i + 1 == blocks.len()));
        let len = block.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in &raw {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    zlib.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    for (kind, data) in [(b"IHDR", ihdr), (b"IDAT", zlib), (b"IEND", Vec::new())] {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(&data);
        let crc = crc32(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    }
    out
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A one-image `.ico`: 32-bit BMP, bottom-up BGRA, empty AND mask.
#[allow(dead_code)]
pub fn ico(size: u32) -> Vec<u8> {
    let rgba = rgba(size);
    let mask_row = size.div_ceil(32) * 4;
    let image_len = 40 + size * size * 4 + mask_row * size;
    let mut out = Vec::with_capacity(22 + image_len as usize);
    out.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
    out.extend_from_slice(&[size as u8, size as u8, 0, 0, 1, 0, 32, 0]);
    out.extend_from_slice(&image_len.to_le_bytes());
    out.extend_from_slice(&22u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(size * 2).to_le_bytes());
    out.extend_from_slice(&[1, 0, 32, 0]);
    out.extend_from_slice(&[0; 24]);
    for y in (0..size).rev() {
        for x in 0..size {
            let i = ((y * size + x) * 4) as usize;
            out.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    out.resize(out.len() + (mask_row * size) as usize, 0);
    out
}
