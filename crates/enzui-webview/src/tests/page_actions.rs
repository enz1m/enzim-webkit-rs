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

/// A page whose button carries a real machine-readable `click` action.
fn actionable_fixture() -> AtspiFixture {
    AtspiFixture::new(
        atspi::DOCUMENT_WEB,
        "Doc",
        vec![
            AtspiFixture::leaf(atspi::HEADING, "Just A Heading"),
            AtspiFixture::leaf(atspi::PUSH_BUTTON, "Submit Order").with_action("click"),
        ],
    )
}

/// The `NodeId -> Id` map the published tree resolves an action against.
fn published_map(el: Element<'_, ()>) -> enzui_core::collect::NodeIdMap {
    let mut renderer = iced_test::futures::futures::executor::block_on(
        <Renderer as iced::advanced::renderer::Headless>::new(
            iced::advanced::renderer::Settings::default(),
            std::env::var("ICED_TEST_BACKEND").ok().as_deref(),
        ),
    )
    .expect("headless renderer");
    let mut ui = iced_test::runtime::user_interface::UserInterface::build(
        el,
        Size::new(1400.0, 900.0),
        iced_test::runtime::user_interface::Cache::default(),
        &mut renderer,
    );
    let mut collector = SemanticsCollector::new();
    ui.operate(&renderer, &mut collector as &mut dyn Operation);
    collector.to_tree_update_with_ids().1
}
