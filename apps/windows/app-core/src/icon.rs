//! The app and tray icon, drawn in code so the repository carries no image
//! files. `build.rs` includes this module to write the `.ico` that Windows
//! embeds in `Segue.exe` and the installer uses.
//!
//! The drawing is the placeholder `assets/icon/segue.svg` (made with the
//! painter tool), cropped to its icon body: a blue-to-indigo rounded square
//! with a white double chevron. Change both together.

/// SVG units of the icon body: 100..924 on a 1024 canvas.
const BODY: (f32, f32) = (100.0, 824.0);
const CORNER: f32 = 185.0;
const STROKE_HALF: f32 = 60.0;
const CHEVRONS: [[(f32, f32); 3]; 2] = [
    [(337.0, 337.0), (497.0, 512.0), (337.0, 687.0)],
    [(527.0, 337.0), (687.0, 512.0), (527.0, 687.0)],
];
/// Samples per pixel side, so 16 px edges stay smooth.
const GRID: u32 = 4;

/// The icon body as straight RGBA rows, `size` x `size`.
pub fn rgba(size: u32) -> Vec<u8> {
    let scale = BODY.1 / size as f32;
    let mut pixels = Vec::with_capacity((size * size * 4) as usize);
    for py in 0..size {
        for px in 0..size {
            let (mut r, mut g, mut b, mut a) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            for sy in 0..GRID {
                for sx in 0..GRID {
                    let x = BODY.0 + (px as f32 + (sx as f32 + 0.5) / GRID as f32) * scale;
                    let y = BODY.0 + (py as f32 + (sy as f32 + 0.5) / GRID as f32) * scale;
                    if !in_body(x, y) {
                        continue;
                    }
                    let rgb = if in_glyph(x, y) {
                        [255.0, 255.0, 255.0]
                    } else {
                        let t = ((x - BODY.0) + (y - BODY.0)) / (2.0 * BODY.1);
                        [
                            59.0 + (99.0 - 59.0) * t,
                            130.0 + (102.0 - 130.0) * t,
                            246.0 + (241.0 - 246.0) * t,
                        ]
                    };
                    r += rgb[0];
                    g += rgb[1];
                    b += rgb[2];
                    a += 1.0;
                }
            }
            if a == 0.0 {
                pixels.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let samples = (GRID * GRID) as f32;
                pixels.extend_from_slice(&[
                    (r / a).round() as u8,
                    (g / a).round() as u8,
                    (b / a).round() as u8,
                    (a / samples * 255.0).round() as u8,
                ]);
            }
        }
    }
    pixels
}

fn in_body(x: f32, y: f32) -> bool {
    let (lo, hi) = (BODY.0 + CORNER, BODY.0 + BODY.1 - CORNER);
    let dx = (lo - x).max(x - hi).max(0.0);
    let dy = (lo - y).max(y - hi).max(0.0);
    let edge = BODY.0..=BODY.0 + BODY.1;
    edge.contains(&x) && edge.contains(&y) && dx * dx + dy * dy <= CORNER * CORNER
}

/// Within half the stroke width of a chevron segment (round caps and joins).
fn in_glyph(x: f32, y: f32) -> bool {
    CHEVRONS.iter().any(|points| {
        points.windows(2).any(|seg| {
            let ((ax, ay), (bx, by)) = (seg[0], seg[1]);
            let (vx, vy) = (bx - ax, by - ay);
            let t = (((x - ax) * vx + (y - ay) * vy) / (vx * vx + vy * vy)).clamp(0.0, 1.0);
            let (cx, cy) = (ax + t * vx - x, ay + t * vy - y);
            cx * cx + cy * cy <= STROKE_HALF * STROKE_HALF
        })
    })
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

/// An `.ico` with one 32-bit BMP image (bottom-up BGRA, empty AND mask)
/// per size, so Windows picks a sharp one for each place it shows the icon.
#[allow(dead_code)]
pub fn ico(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes.iter().map(|&size| bmp(size)).collect();
    let mut out = vec![0, 0, 1, 0];
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (&size, image) in sizes.iter().zip(&images) {
        // 256 is written as 0.
        let side = if size >= 256 { 0 } else { size as u8 };
        out.extend_from_slice(&[side, side, 0, 0, 1, 0, 32, 0]);
        out.extend_from_slice(&(image.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += image.len() as u32;
    }
    for image in &images {
        out.extend_from_slice(image);
    }
    out
}

#[allow(dead_code)]
fn bmp(size: u32) -> Vec<u8> {
    let rgba = rgba(size);
    let mask_row = size.div_ceil(32) * 4;
    let mut out = Vec::with_capacity((40 + size * size * 4 + mask_row * size) as usize);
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
