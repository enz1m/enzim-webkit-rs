#![cfg(feature = "wpe")]

use enzui_core::native_loop::Interest;
use enzui_webkit::ffi::NativeInterest;
use std::time::{Duration, Instant};

use enzui_webview::gpu::GpuStatus;

pub(crate) fn import_pending(status: &GpuStatus) -> bool {
    matches!(status, GpuStatus::Pending | GpuStatus::Writing)
}

pub(crate) fn publication_deadline(
    deferred: Option<Instant>,
    pending: bool,
    now: Instant,
) -> Option<Instant> {
    deferred.or_else(|| pending.then_some(now))
}

pub(crate) fn gpu_import_deadline(
    status: Option<GpuStatus>,
    negotiating_until: Option<Instant>,
    visible: bool,
    now: Instant,
) -> Option<Instant> {
    if !visible {
        None
    } else if status.as_ref().is_some_and(import_pending) {
        Some(negotiating_until.unwrap_or(now + Duration::from_millis(50)))
    } else if status == Some(GpuStatus::Imported) {
        None
    } else {
        negotiating_until
    }
}

pub(crate) fn compose(
    native: NativeInterest,
    input_due: Option<Instant>,
    import_due: Option<Instant>,
    now: Instant,
) -> Interest {
    let mut interest = Interest::new();
    for (fd, events) in native.descriptors {
        interest = interest.descriptor(fd, events);
    }
    if let Some(timeout) = native.timeout {
        interest = interest.deadline(now + timeout);
    }
    if let Some(due) = input_due {
        interest = interest.deadline(due);
    }
    if let Some(due) = import_due {
        // Renderer import status can change without a native descriptor event.
        let poll_due = now + Duration::from_millis(50);
        let due = if due <= now {
            poll_due
        } else {
            due.min(poll_due)
        };
        interest = interest.deadline(due);
    }
    interest
}
