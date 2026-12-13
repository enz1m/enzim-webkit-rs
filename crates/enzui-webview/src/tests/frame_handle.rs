// Nonzero, position-dependent bytes detect missing, reordered or truncated pixels.
fn patterned_frame(w: u32, h: u32) -> Rgba8Frame {
    let pixels: Vec<u8> = (0..(w as usize * h as usize * 4))
        .map(|i| ((i * 7 + 13) % 255 + 1) as u8)
        .collect();
    Rgba8Frame::new(Generation::FIRST, FrameSeq(1), w, h, pixels)
        .expect("a patterned frame with w*h*4 bytes is valid")
}

/// A frame filled with one opaque colour, for assertions on painted output.
fn solid_frame(w: u32, h: u32, rgb: (u8, u8, u8)) -> Rgba8Frame {
    let mut pixels = Vec::with_capacity(w as usize * h as usize * 4);
    for _ in 0..(w as usize * h as usize) {
        pixels.extend_from_slice(&[rgb.0, rgb.1, rgb.2, 255]);
    }
    Rgba8Frame::new(Generation::FIRST, FrameSeq(1), w, h, pixels)
        .expect("a solid frame with w*h*4 bytes is valid")
}

/// The `Handle::Rgba` parts, or a panic naming the variant that arrived.
///
/// `from_rgba` must produce the decoded-pixel variant; a `Path` or `Bytes`
/// handle would mean the frame was routed through a file or an encoder -- a
/// different and far more expensive presentation path.
fn rgba_parts(handle: &iced_image::Handle) -> (u32, u32, Vec<u8>) {
    match handle {
        iced_image::Handle::Rgba {
            width,
            height,
            pixels,
            ..
        } => (*width, *height, pixels.to_vec()),
        other => panic!(
            "web_frame_handle must mint the decoded-RGBA variant so the \
             renderer uploads our pixels directly; got {other:?}"
        ),
    }
}
