//! A page-event flood preserves a live dropdown and its native selection route.
//!
//! ```text
//! cargo test --offline --locked --workspace --features enzui-webkit/wpe --test wpe_event_overflow event_flood_ -- --ignored --nocapture
//! ```

mod wpe_native_support;

use std::time::{Duration, Instant};

use enzui_webkit::ffi::runtime::{HeadlessDisplay, WebSession};
use enzui_webkit::input::{self, InputEvent, Modifiers, PointerButton, ViewportMapping};
use enzui_webkit::page::{PAGE_EVENT_CAPACITY, PageEvent, PagePrompts, ScriptWorld};
use enzui_webkit::web::ViewRouter;
