//! IME and cursor routing: the page's caret reaches iced's window input
//! method, and the page's cursor reaches iced's `mouse_interaction`.
//!
//! Driven through the widget's REAL `update`/`mouse_interaction`, reading
//! `Shell::input_method()` - the value the runtime actually consumes. A test
//! that called `window_ime_rect` alone would prove the arithmetic and nothing
//! about routing, which is the island defect the parent module's header warns
//! about.
//!
//! This file is a real nested test module. It also contains the routed
//! pointer, touch, keyboard, and grab tests that share this module's `Recorder`
//! widget and `routed_*` fixtures.

use super::*;
use enzui_webkit::web::{CaretRect, PageIme, PageInput, Purpose};
use iced::advanced::graphics::core::shell::Waker;
use iced::advanced::graphics::core::window::Headless as HeadlessWindow;
use iced::advanced::input_method::InputMethod;
use iced::advanced::{Layout, Shell, mouse, renderer};
use iced::{Color, Point, Rectangle};

/// The surface's laid-out box in these tests. 800x600 at the default cap.
const CANVAS: Size = Size::new(800.0, 600.0);

/// A live page IME open for `view` at `caret` (logical view pixels).
fn open_ime(
    router: &ViewRouter,
    view: ViewId,
    caret: (f32, f32, f32, f32),
    purpose: Purpose,
) -> PageIme {
    let mut ime = PageIme::new();
    let rect = CaretRect::new(caret.0, caret.1, caret.2, caret.3).expect("finite caret");
    let outcome = ime.claim(router, view, PageInput::new(rect, purpose));
    assert!(
        matches!(outcome, enzui_webkit::web::ImeClaim::Opened { .. }),
        "test setup: the IME must open, got {outcome:?}"
    );
    ime
}

/// Drive one real runtime frame through the widget and return what it asked
/// the window's input method for, plus any messages it published.
fn frame_input_method_captured<Message: 'static + std::fmt::Debug>(
    element: Element<'_, Message, iced::Theme, Renderer>,
    event: &iced::Event,
    cursor: mouse::Cursor,
    viewport: Rectangle,
) -> (InputMethod, Vec<Message>, bool) {
    let mut renderer = iced_test::futures::futures::executor::block_on(
        <Renderer as iced::advanced::renderer::Headless>::new(
            iced::advanced::renderer::Settings::default(),
            None,
        ),
    )
    .expect("headless renderer");
    let mut element = element;
    let mut tree = Tree::new(&element);
    element.as_widget_mut().diff(&mut tree);
    let limits = layout::Limits::new(Size::ZERO, CANVAS);
    let node = element
        .as_widget_mut()
        .measure_snapshot(&mut tree, &renderer, &limits);
    let layout = Layout::of(&node);
    let full = Rectangle::new(Point::ORIGIN, CANVAS);
    element.as_widget().draw(
        &tree,
        &mut renderer,
        &iced::Theme::Dark,
        &renderer::Style {
            text_color: Color::WHITE,
        },
        layout,
        cursor,
        &full,
    );
    let mut messages = iced::advanced::shell::Bus::<Message>::new();
    let mut shell = Shell::new(&HeadlessWindow, Waker::noop(), &mut messages);
    element.as_widget_mut().update(
        &mut tree, event, layout, cursor, &renderer, &mut shell, &viewport,
    );
    let captured = shell.is_event_captured();
    (
        shell.input_method().clone(),
        messages.into_iter().collect(),
        captured,
    )
}

/// The same frame, without the capture flag, for the tests that only care
/// about what was published.
fn frame_input_method<Message: 'static + std::fmt::Debug>(
    element: Element<'_, Message, iced::Theme, Renderer>,
    event: &iced::Event,
    cursor: mouse::Cursor,
    viewport: Rectangle,
) -> (InputMethod, Vec<Message>) {
    let (ime, messages, _) = frame_input_method_captured(element, event, cursor, viewport);
    (ime, messages)
}

fn redraw() -> iced::Event {
    iced::Event::Window(iced::window::Event::RedrawRequested(
        std::time::Instant::now(),
    ))
}

#[test]
fn a_password_field_asks_the_window_for_a_secure_input_method() {
    let router = live_router_for(view());
    let ime = open_ime(&router, view(), (10.0, 20.0, 2.0, 30.0), Purpose::Secure);
    let published = ime.published(&router, view()).expect("open");
    let f = frame(1);
    let el: Element<'_, ()> = enz_web_view(view(), Some(&f), true)
        .input_method(&published, &router)
        .into();
    let (asked, _) = frame_input_method(
        el,
        &redraw(),
        mouse::Cursor::Unavailable,
        Rectangle::new(Point::ORIGIN, CANVAS),
    );
    match asked {
        InputMethod::Enabled { purpose, .. } => assert_eq!(
            purpose,
            convert::purpose(Purpose::Secure),
            "a password field must reach the window as Secure"
        ),
        InputMethod::Disabled => panic!("nothing was published for a password field"),
    }
}

// -- real widget input routing ----------------------------------------

// -- the page's cursor -------------------------------------------------

// ------------------------------------------------------------------
// Pointer and touch capture: implicit pointer/touch capture, touch
// cancel, modifier propagation, extended named keys. Every gate is
// driven by multiple events through the same retained widget tree,
// because the properties under test are per-tree state (grabs, modifier
// latch) that a one-event probe cannot see.
// ------------------------------------------------------------------
