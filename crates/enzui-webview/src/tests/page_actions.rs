// Published-page actions: a published page control is addressable by an AT
// action. These tests prove the round trip through `resolve_action` to the same
// page-tree path.
//
// `include!`d by `web_view/tests.rs` in the same module as `page_a11y.rs`,
// which supplies `AtspiFixture`.

// ---------------------------------------------------------------------------
// Published-page actions: a published page control is addressable by an AT action.
//
// The page accessibility tests prove read-only publication; these prove the
// round trip. The collector advertises `Click` on a routable page node, the
// real `resolve_action` turns an AccessKit request into `Activate(id)`, and that
// id resolves back to the *same* page-tree path the node was published at.
// A tree that published perfect semantics and could not be operated passes
// every publication test and fails these.
// ---------------------------------------------------------------------------

