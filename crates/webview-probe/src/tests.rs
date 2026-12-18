//! Source-adjacent tests: `cfg(test)`-only, with `App`/`Message` access and no
//! widened production visibility.

/// `WebViewClose` revokes authorities, joins natives, frees buffers; reopen mints later ids.
mod webview_close_teardown;
/// The `webview` route wire test proves the probe route reaches
/// `enzui_webkit::web` (policy, focus, frame, profile, view_id).
mod webview_route_wire;
