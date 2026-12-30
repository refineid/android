// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Local display copies only. Bitmap.getPixels and setPixels use straight
//! ARGB integers. Core consumes opaque BGRA and returns premultiplied BGRA.

use jni::Env;
use jni::objects::JIntArray;
use jni::sys::{jboolean, jint};
use refineid_emrtd::preview::{Bgra, Preview};

// Match the Android travel decoder's per-side and total allocation budgets.
const MAX_SIDE: usize = 4096;
const MAX_PIXELS: usize = 2_000_000;

fn bgra(color: jint) -> Bgra {
    let [alpha, red, green, blue] = color.to_be_bytes();
    Bgra {
        blue,
        green,
        red,
        alpha,
    }
}

fn argb(pixel: Bgra) -> jint {
    let alpha = u16::from(pixel.alpha);
    if alpha == 0 {
        return 0;
    }
    // Round to the nearest straight channel before Android premultiplies it again.
    let straight =
        |channel: u8| ((u16::from(channel) * u16::from(u8::MAX) + alpha.midpoint(0)) / alpha) as u8;
    jint::from_be_bytes([
        pixel.alpha,
        straight(pixel.red),
        straight(pixel.green),
        straight(pixel.blue),
    ])
}

struct Scratch {
    pixels: Vec<Bgra>,
    row: Vec<jint>,
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.pixels.fill(bgra(0));
        self.row.fill(0);
        std::hint::black_box(&self);
    }
}

pub(crate) fn mask_portrait(
    env: &Env,
    pixels: &JIntArray<'_>,
    width: jint,
    height: jint,
) -> Result<jboolean, jni::errors::Error> {
    let (Ok(width), Ok(height)) = (usize::try_from(width), usize::try_from(height)) else {
        return Ok(false);
    };
    if !(1..=MAX_SIDE).contains(&width) || !(1..=MAX_SIDE).contains(&height) {
        return Ok(false);
    }
    let count = width * height;
    if count > MAX_PIXELS || pixels.len(env)? != count {
        return Ok(false);
    }
    let mut scratch = Scratch {
        pixels: Vec::with_capacity(count),
        row: vec![0; width],
    };
    for start in (0..count).step_by(width) {
        pixels.get_region(env, start as jint, &mut scratch.row)?;
        scratch.pixels.extend(scratch.row.iter().copied().map(bgra));
    }
    let Some(preview) = Preview::new(&mut scratch.pixels, width, height) else {
        return Ok(false);
    };
    preview.portrait();
    for (index, row) in scratch.pixels.chunks_exact(width).enumerate() {
        for (out, pixel) in scratch.row.iter_mut().zip(row) {
            *out = argb(*pixel);
        }
        pixels.set_region(env, (index * width) as jint, &scratch.row)?;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::{argb, bgra};
    use refineid_emrtd::preview::Bgra;

    #[test]
    fn straight_argb_preserves_every_premultiplied_channel_after_rounding() {
        let scale = u16::from(u8::MAX);
        for alpha in 0..=u8::MAX {
            for red in 0..=alpha {
                let pixel = Bgra {
                    alpha,
                    red,
                    green: alpha - red,
                    blue: alpha,
                };
                let [a, r, g, b] = argb(pixel).to_be_bytes();
                let paint = |c: u8| (u16::from(c) * u16::from(a) + scale.midpoint(0)) / scale;
                assert_eq!(a, alpha);
                assert_eq!(paint(r), u16::from(red));
                assert_eq!(paint(g), u16::from(pixel.green));
                assert_eq!(paint(b), u16::from(pixel.blue));
                if alpha == u8::MAX {
                    assert!(bgra(argb(pixel)) == pixel);
                }
            }
        }
    }
}
