//! Tests for `EnzWebView`.

use super::*;
use enzui_core::collect::{CollectedNode, SemanticsCollector};
use enzui_core::frame_plan::FrameSeq;
use enzui_core::media::{Generation, Rgba8Frame};
use enzui_core::semantics::Role;
use enzui_webkit::page_a11y::{AccessibleSource, PageA11y, PageNodeAddress, atspi};
use enzui_webkit::page_delivery::PageA11yDelivery;
use enzui_webkit::web::{ViewId, ViewRouter};
use iced::advanced::layout;
use iced::advanced::layout::Measure as _;
use iced::advanced::widget::{Operation, Tree};
use iced::{Element, Size};

// ---------------------------------------------------------------------------
// The test families.
//
// `ime_and_cursor` is a nested module. The `include!`s splice their
// items into this module, giving those tests bare
// `web_view::tests::<name>` paths. Order is irrelevant because every
// fragment is item-only.
// ---------------------------------------------------------------------------

mod ime_and_cursor;

include!("tests/presentation.rs");
include!("tests/surface_layout.rs");
include!("tests/page_a11y.rs");
include!("tests/page_actions.rs");
include!("tests/frame_handle.rs");

// ---------------------------------------------------------------------------
// Painted-extent probe for the loading placeholder.
//
// A fixed-height child inside a derived-height parent leaves most of
// the placeholder unpainted. Only a pixel check detects that; every
// builder field (`card_height`, the ratio, the cap) was individually
// correct, and a stored-height assertion is green either way. So this
// measures the vertical extent of skeleton ink against the
// placeholder's own laid-out box.
// ---------------------------------------------------------------------------

type Renderer = iced_test::renderer::Renderer;

fn view() -> ViewId {
    ViewId::new(1)
}

/// A router whose live view for `view`'s slot is exactly `view`, satisfying the
/// widget's consumption-time [`ViewRouter::accepts`] check. Only the current,
/// live id is accepted.
fn live_router_for(view: ViewId) -> ViewRouter {
    let mut router = ViewRouter::new();
    let live = router.create(view.slot());
    assert_eq!(live, view, "test helper: created view must equal view()");
    router
}

/// A validated RGBA8 frame, small enough to be free.
fn frame(seq: u64) -> Rgba8Frame {
    Rgba8Frame::new(Generation::FIRST, FrameSeq(seq), 2, 2, vec![0u8; 16])
        .expect("a 2x2 frame with 16 bytes is valid")
}

/// Collect every semantics node the view publishes on a headless renderer.
fn collected(view: Element<'_, (), iced::Theme, Renderer>) -> Vec<CollectedNode> {
    let mut renderer = iced_test::futures::futures::executor::block_on(
        <Renderer as iced::advanced::renderer::Headless>::new(
            iced::advanced::renderer::Settings::default(),
            std::env::var("ICED_TEST_BACKEND").ok().as_deref(),
        ),
    )
    .expect("headless renderer");
    let mut ui = iced_test::runtime::user_interface::UserInterface::build(
        view,
        Size::new(1400.0, 900.0),
        iced_test::runtime::user_interface::Cache::default(),
        &mut renderer,
    );
    let mut collector = SemanticsCollector::new();
    ui.operate(&renderer, &mut collector as &mut dyn Operation);
    collector.into_collected()
}
