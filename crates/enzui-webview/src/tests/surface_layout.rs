// The surface's measured width cap and loading placeholder extent are
// pixel/geometry claims read from real layout and rendering. Builder-field
// assertions cannot detect the `Length::Fill` trap or a fixed child inside a
// derived-height parent.
//
// `include!`d by `web_view/tests.rs` - same module, unchanged test paths.

// ---------------------------------------------------------------------------
// 5. The surface width is capped - measured in laid-out pixels.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Placeholder extent: the loading placeholder fills the box it reserves.
// ---------------------------------------------------------------------------
