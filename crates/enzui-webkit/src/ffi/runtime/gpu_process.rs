//! WebKit's GPU process: one sandboxed process that does GPU work for every
//! view of the runtime instead of each web process doing its own.
//!
//! On request it runs WebGL, and paints tiles and composites layers for every
//! page. A web process decides when it creates its first page, so a request
//! applies to views created after it.
use super::*;

thread_local! {
    static WEBGL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static COMPOSITING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static SOFTWARE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

unsafe extern "C" {
    fn enzui_wpe_gpu_compositing_available() -> ffi::GBoolean;
    fn enzui_wpe_gpu_render_node() -> *const std::ffi::c_char;
}

impl HeadlessDisplay {
    /// Select GPU-process compositing when a swap-chain buffer can be allocated,
    /// exported as DMA-BUF and imported on the primary display.
    ///
    /// Call before opening the first session. A failed check selects software
    /// rendering with WebGL disabled.
    pub fn prefer_gpu_process_compositing(&self) -> bool {
        // SAFETY: a live HeadlessDisplay keeps this call on the WPE owner thread.
        let available = unsafe { enzui_wpe_gpu_compositing_available() != ffi::G_FALSE };
        SOFTWARE.with(|software| software.set(!available));
        set_gpu_process_for_compositing(available);
        available
    }

    /// Use software rendering for views created after this call.
    /// Call on the same thread that owns the display and creates the views.
    pub fn use_software_compositing(&self) {
        SOFTWARE.with(|software| software.set(true));
        set_gpu_process_for_compositing(false);
    }

    /// The render node selected by the primary WPE display, if one is available.
    #[must_use]
    pub fn gpu_render_node(&self) -> Option<std::path::PathBuf> {
        use std::{
            ffi::{CStr, OsStr},
            os::unix::ffi::OsStrExt,
        };
        // SAFETY: this method runs on the live display's owning thread.
        let node = unsafe { enzui_wpe_gpu_render_node() };
        (!node.is_null()).then(|| {
            // SAFETY: the live display retains the NUL-terminated string.
            let bytes = unsafe { CStr::from_ptr(node) }.to_bytes();
            std::path::PathBuf::from(OsStr::from_bytes(bytes))
        })
    }
}

pub(in crate::ffi) fn software_compositing() -> bool {
    SOFTWARE.with(std::cell::Cell::get)
}

/// Run the WebGL of views created from now on in the GPU process.
///
/// Call on the native owner thread before creating the sessions it should
/// apply to; a web process that already shows a page keeps rendering WebGL
/// itself. The default is off.
pub fn set_gpu_process_for_webgl(enabled: bool) {
    WEBGL.with(|webgl| webgl.set(enabled));
}

/// Paint and composite the pages of views created from now on in the GPU
/// process.
///
/// Web processes then hold no GL context and no tile textures: one process
/// keeps the GPU memory of every page, and hardware-decoded video reaches it
/// without a copy. Call on the native owner thread before creating the
/// sessions it should apply to; a web process that already shows a page
/// keeps compositing itself. The default is off.
pub fn set_gpu_process_for_compositing(enabled: bool) {
    COMPOSITING.with(|compositing| compositing.set(enabled));
}

/// Apply the requests to a view before it loads anything; whether they hold.
pub(super) fn apply(web_view: *mut ffi::WebKitWebView) -> bool {
    if software_compositing() {
        return ["AcceleratedCompositing", "HardwareAcceleration", "WebGL"]
            .into_iter()
            .all(|feature| {
                // SAFETY: the view was just constructed on this thread.
                unsafe { crate::ffi::page::set_feature(web_view, feature, false) }
            });
    }
    let features = [
        (WEBGL.with(std::cell::Cell::get), "UseGPUProcessForWebGL"),
        (
            COMPOSITING.with(std::cell::Cell::get),
            "UseGPUProcessForCompositing",
        ),
    ];
    features
        .into_iter()
        .filter(|(requested, _)| *requested)
        .all(|(_, feature)| {
            // SAFETY: the view was just constructed on this thread.
            unsafe { crate::ffi::page::enable_feature(web_view, feature) }
        })
}
