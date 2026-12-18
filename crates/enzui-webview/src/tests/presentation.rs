// A frame is presented, and the frame presented is the sink's displayed
// one: the surface-publication and bounded-delivery tests.
//
// This file is `include!`d by `web_view/tests.rs`, so every item below
// lands in the `web_view::tests` module itself - the test paths are
// exactly the ones the pre-split file produced. It is therefore not a
// module: it has no `//!` docs (an inner attribute cannot follow items
// in the including module) and no `use super::*;` (the including module
// already has one).

// ---------------------------------------------------------------------------
// 1. A frame is presented - positive control first.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 2. The bound is proven by mechanism through BoundedFrameSink,
//    presented by the widget. The widget presents the sink's displayed
//    frame (the latest), never a stale one.
// ---------------------------------------------------------------------------
