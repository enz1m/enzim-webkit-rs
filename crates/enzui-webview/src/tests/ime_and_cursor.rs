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

fn key_press(key: iced::keyboard::Key) -> iced::Event {
    iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
        modified_key: key.clone(),
        key,
        physical_key: iced::keyboard::key::Physical::Unidentified(
            iced::keyboard::key::NativeCode::Unidentified,
        ),
        location: iced::keyboard::Location::Standard,
        modifiers: iced::keyboard::Modifiers::default(),
        text: None,
        repeat: false,
    })
}

/// Drive multiple events through one retained widget tree. This is needed
/// for the focus contract: the pointer press and following key must observe
/// the same `WebViewState`, just as they do in a running iced application.
fn routed_element(
    routed_view: ViewId,
    visible: bool,
    padded: bool,
) -> Element<'static, InputEvent> {
    let inner: Element<'static, InputEvent> = enz_web_view_owned(routed_view, frame(1), visible)
        .on_input(|event| event)
        .into();
    if padded {
        iced::widget::container(inner)
            .padding(iced::Padding::new(40.0))
            .into()
    } else {
        inner
    }
}

/// Rebuild and diff the widget before every event while retaining one
/// `Tree`, matching iced's real view/update lifecycle.
fn routed_rebuild_sequence(
    steps: &[(ViewId, bool, iced::Event, mouse::Cursor)],
    padded: bool,
) -> (Vec<InputEvent>, Vec<bool>) {
    routed_rebuild_sequence_with_viewport(steps, padded, |_| Rectangle::new(Point::ORIGIN, CANVAS))
}

fn routed_rebuild_sequence_with_viewport(
    steps: &[(ViewId, bool, iced::Event, mouse::Cursor)],
    padded: bool,
    viewport_at: impl Fn(usize) -> Rectangle,
) -> (Vec<InputEvent>, Vec<bool>) {
    let renderer = iced_test::futures::futures::executor::block_on(
        <Renderer as iced::advanced::renderer::Headless>::new(
            iced::advanced::renderer::Settings::default(),
            None,
        ),
    )
    .expect("headless renderer");
    let mut initial = routed_element(steps[0].0, steps[0].1, padded);
    let mut tree = Tree::new(&initial);
    initial.as_widget_mut().diff(&mut tree);
    let mut messages = iced::advanced::shell::Bus::new();
    let mut captured = Vec::new();
    for (index, (routed_view, visible, event, cursor)) in steps.iter().enumerate() {
        let viewport = viewport_at(index);
        let mut element = routed_element(*routed_view, *visible, padded);
        tree.diff(&mut element);
        let node = element.as_widget_mut().measure_snapshot(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, CANVAS),
        );
        let mut shell = Shell::new(&HeadlessWindow, Waker::noop(), &mut messages);
        element.as_widget_mut().update(
            &mut tree,
            event,
            Layout::of(&node),
            *cursor,
            &renderer,
            &mut shell,
            &viewport,
        );
        captured.push(shell.is_event_captured());
    }
    (messages.into_iter().collect(), captured)
}

fn routed_sequence(
    events: &[(iced::Event, mouse::Cursor)],
    padded: bool,
) -> (Vec<InputEvent>, Vec<bool>) {
    let steps = events
        .iter()
        .map(|(event, cursor)| (view(), true, event.clone(), *cursor))
        .collect::<Vec<_>>();
    routed_rebuild_sequence(&steps, padded)
}

// -- the page's cursor -------------------------------------------------

// ------------------------------------------------------------------
// Pointer and touch capture: implicit pointer/touch capture, touch
// cancel, modifier propagation, extended named keys. Every gate is
// driven by multiple events through the same retained widget tree,
// because the properties under test are per-tree state (grabs, modifier
// latch) that a one-event probe cannot see.
// ------------------------------------------------------------------

#[test]
fn key_events_carry_the_physical_key_code() {
    use iced::keyboard::{Event as Key, Location, Modifiers as IcedModifiers, key};
    let inside = mouse::Cursor::Available(Point::new(100.0, 100.0));
    let press = |logical: key::Named, code: key::Code| {
        iced::Event::Keyboard(Key::KeyPressed {
            key: iced::keyboard::Key::Named(logical),
            modified_key: iced::keyboard::Key::Named(logical),
            physical_key: key::Physical::Code(code),
            location: Location::Standard,
            modifiers: IcedModifiers::default(),
            text: None,
            repeat: false,
        })
    };
    let release = |logical: key::Named, code: key::Code| {
        iced::Event::Keyboard(Key::KeyReleased {
            key: iced::keyboard::Key::Named(logical),
            modified_key: iced::keyboard::Key::Named(logical),
            physical_key: key::Physical::Code(code),
            location: Location::Standard,
            modifiers: IcedModifiers::default(),
        })
    };
    let (events, _) = routed_sequence(
        &[
            (
                iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                inside,
            ),
            (
                iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
                inside,
            ),
            (press(key::Named::ArrowLeft, key::Code::ArrowLeft), inside),
            (release(key::Named::ArrowLeft, key::Code::ArrowLeft), inside),
            (
                key_press(iced::keyboard::Key::Named(key::Named::ArrowDown)),
                inside,
            ),
        ],
        false,
    );
    let scancodes = events
        .iter()
        .filter_map(|event| match event {
            InputEvent::KeyPressed { scancode, .. } | InputEvent::KeyReleased { scancode, .. } => {
                Some(*scancode)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(scancodes, [Some(105), Some(105), None]);
}
