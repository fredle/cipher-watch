//! Icon pixels: GDI hands back top-down 32-bit BGRA rows; the window wants
//! 32x32 straight (non-premultiplied) RGBA, ready for
//! `egui::ColorImage::from_rgba_unmultiplied([32, 32], &rgba)`.
//! Plain functions, unit-tested on any OS.

/// Edge length of the icons handed to the window.
pub const ICON_SIZE: usize = 32;

/// True when the colour channels look premultiplied by alpha: no channel
/// exceeds its pixel's alpha, and some pixel is partly transparent (fully
/// opaque or fully transparent images are the same either way). Icon
/// resources are normally straight alpha, but bitmaps that went through
/// `DrawIconEx` / `AlphaBlend` are premultiplied, so this is detected
/// rather than assumed.
pub fn looks_premultiplied(bgra: &[u8]) -> bool {
    let mut partial = false;
    for p in bgra.chunks_exact(4) {
        let a = p[3];
        if p[0] > a || p[1] > a || p[2] > a {
            return false;
        }
        if a != 0 && a != 255 {
            partial = true;
        }
    }
    partial
}

/// Convert GDI's BGRA to straight RGBA. `mask` is the icon's AND mask read
/// as 32-bit pixels (non-zero = transparent); it is used only when the
/// colour bitmap has no alpha at all (old 24-bit style icons).
pub fn bgra_to_rgba(bgra: &[u8], mask: Option<&[u8]>) -> Vec<u8> {
    let has_alpha = bgra.chunks_exact(4).any(|p| p[3] != 0);
    let premultiplied = has_alpha && looks_premultiplied(bgra);
    let mut out = Vec::with_capacity(bgra.len());
    for (i, p) in bgra.chunks_exact(4).enumerate() {
        let (b, g, r) = (p[0], p[1], p[2]);
        let a = if has_alpha {
            p[3]
        } else {
            match mask.and_then(|m| m.get(i * 4..i * 4 + 3)) {
                Some(m) if m.iter().any(|&x| x != 0) => 0,
                _ => 255,
            }
        };
        if a == 0 {
            out.extend_from_slice(&[0, 0, 0, 0]);
        } else if premultiplied && a < 255 {
            let un =
                |c: u8| ((u32::from(c) * 255 + u32::from(a) / 2) / u32::from(a)).min(255) as u8;
            out.extend_from_slice(&[un(r), un(g), un(b), a]);
        } else {
            out.extend_from_slice(&[r, g, b, a]);
        }
    }
    out
}

/// Resize straight RGBA `w`x`h` to `ICON_SIZE`x`ICON_SIZE` by area
/// averaging with alpha weighting (so transparent pixels do not darken
/// edges). Used when Windows returns a different icon size (for example
/// 48 px at 150% scaling).
pub fn resize_to_icon(rgba: &[u8], w: usize, h: usize) -> Option<Vec<u8>> {
    if w == 0 || h == 0 || rgba.len() != w * h * 4 {
        return None;
    }
    if w == ICON_SIZE && h == ICON_SIZE {
        return Some(rgba.to_vec());
    }
    let n = ICON_SIZE;
    let mut out = vec![0u8; n * n * 4];
    for oy in 0..n {
        let y0 = oy * h / n;
        let y1 = ((oy + 1) * h / n).max(y0 + 1);
        for ox in 0..n {
            let x0 = ox * w / n;
            let x1 = ((ox + 1) * w / n).max(x0 + 1);
            let (mut r, mut g, mut b, mut a, mut count) = (0u64, 0u64, 0u64, 0u64, 0u64);
            for y in y0..y1 {
                for x in x0..x1 {
                    let p = &rgba[(y * w + x) * 4..(y * w + x) * 4 + 4];
                    let pa = u64::from(p[3]);
                    r += u64::from(p[0]) * pa;
                    g += u64::from(p[1]) * pa;
                    b += u64::from(p[2]) * pa;
                    a += pa;
                    count += 1;
                }
            }
            let o = &mut out[(oy * n + ox) * 4..(oy * n + ox) * 4 + 4];
            if let (Some(r), Some(g), Some(b)) = (
                (r + a / 2).checked_div(a),
                (g + a / 2).checked_div(a),
                (b + a / 2).checked_div(a),
            ) {
                o[0] = r as u8;
                o[1] = g as u8;
                o[2] = b as u8;
                o[3] = ((a + count / 2) / count) as u8;
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn straight_alpha_is_reordered_only() {
        // Light grey at half alpha: a channel above alpha means straight.
        let bgra = [10, 20, 200, 128, 0, 0, 0, 255];
        assert!(!looks_premultiplied(&bgra));
        assert_eq!(
            bgra_to_rgba(&bgra, None),
            vec![200, 20, 10, 128, 0, 0, 0, 255]
        );
    }

    #[test]
    fn premultiplied_alpha_is_undone() {
        // Pure red at alpha 128, premultiplied: (0, 0, 128, 128) in BGRA.
        let bgra = [0, 0, 128, 128, 255, 255, 255, 255];
        assert!(looks_premultiplied(&bgra));
        assert_eq!(
            bgra_to_rgba(&bgra, None),
            vec![255, 0, 0, 128, 255, 255, 255, 255]
        );
    }

    #[test]
    fn fully_transparent_pixels_are_zeroed() {
        let bgra = [9, 9, 9, 0, 1, 2, 3, 255];
        assert_eq!(bgra_to_rgba(&bgra, None), vec![0, 0, 0, 0, 3, 2, 1, 255]);
    }

    #[test]
    fn mask_supplies_alpha_for_icons_without_it() {
        let bgra = [1, 2, 3, 0, 4, 5, 6, 0];
        let mask = [255, 255, 255, 0, 0, 0, 0, 0]; // first transparent
        assert_eq!(
            bgra_to_rgba(&bgra, Some(&mask)),
            vec![0, 0, 0, 0, 6, 5, 4, 255]
        );
        // No mask: opaque.
        assert_eq!(bgra_to_rgba(&bgra, None)[3], 255);
    }

    #[test]
    fn resize_keeps_size_and_averages() {
        let same = vec![7u8; 32 * 32 * 4];
        assert_eq!(resize_to_icon(&same, 32, 32).unwrap(), same);
        // 64x64 opaque red with transparent right half -> 32x32 likewise.
        let mut big = vec![0u8; 64 * 64 * 4];
        for y in 0..64 {
            for x in 0..32 {
                big[(y * 64 + x) * 4..(y * 64 + x) * 4 + 4].copy_from_slice(&[255, 0, 0, 255]);
            }
        }
        let small = resize_to_icon(&big, 64, 64).unwrap();
        assert_eq!(small.len(), 32 * 32 * 4);
        assert_eq!(&small[0..4], &[255, 0, 0, 255]);
        assert_eq!(&small[(31) * 4..(31) * 4 + 4], &[0, 0, 0, 0]);
        // 48 -> 32 (150% scaling) works and does not darken.
        let mid = vec![200u8; 48 * 48 * 4];
        let m = resize_to_icon(&mid, 48, 48).unwrap();
        assert!(m.iter().all(|&c| c == 200));
        // 16 -> 32 upscales.
        assert_eq!(
            resize_to_icon(&[1u8; 16 * 16 * 4], 16, 16).unwrap().len(),
            4096
        );
        assert!(resize_to_icon(&[0u8; 3], 1, 1).is_none());
    }
}
