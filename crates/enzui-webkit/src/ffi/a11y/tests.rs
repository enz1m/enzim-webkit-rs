//! Unit tests for the parts of the a11y bridge that need no browser. The
//! `wpe_a11y` integration gate covers a real page and a real AT-SPI bus.

use super::*;
use std::ffi::CString;

// -------------------------------------------------------------------------
// Native string boundaries and the shared walk budget
// -------------------------------------------------------------------------

/// Build a real `a(so)` variant like `Accessible.GetChildren` returns.
fn native_child_array(bus_name: &str, path: &str) -> *mut c_void {
    let bus_name = CString::new(bus_name).expect("fixture bus has no NUL");
    let path = CString::new(path).expect("fixture path has no NUL");
    // SAFETY: both CStrings are live for the constructors. The tuple consumes
    // the two floating children and the array consumes the floating tuple.
    unsafe {
        let bus = wpe::g_variant_new_string(bus_name.as_ptr());
        let path = wpe::g_variant_new_object_path(path.as_ptr());
        let tuple_children = [bus, path];
        let tuple = wpe::g_variant_new_tuple(tuple_children.as_ptr(), tuple_children.len());
        let array_children = [tuple];
        wpe::g_variant_new_array(
            core::ptr::null(),
            array_children.as_ptr(),
            array_children.len(),
        )
    }
}

#[test]
fn native_child_routing_identity_is_exact_or_refused_never_truncated() {
    let array = native_child_array(":1.42", "/org/a11y/atspi/accessible/button");
    let mut ordinary_budget = WalkStringBudget::new(MAX_A11Y_WALK_STRING_BYTES);
    let ordinary = read_children_capped(&VariantChildArray { array }, 1, &mut ordinary_budget)
        .expect("ordinary native child identity");
    // SAFETY: the reader has released all owned child references; this is the
    // original floating array.
    unsafe { wpe::g_variant_unref(array) };
    assert_eq!(
        ordinary.children,
        vec![(
            ":1.42".to_owned(),
            "/org/a11y/atspi/accessible/button".to_owned()
        )],
        "positive control: an ordinary route survives byte-for-byte"
    );

    let oversized_bus = "b".repeat(MAX_A11Y_STRING_BYTES + 1);
    let array = native_child_array(&oversized_bus, "/org/a11y/valid_path");
    let mut refused_budget = WalkStringBudget::new(MAX_A11Y_WALK_STRING_BYTES);
    let error = read_children_capped(&VariantChildArray { array }, 1, &mut refused_budget)
        .expect_err("an oversized routing identity must refuse the child list");
    // SAFETY: as above; the failed reader also released its child references.
    unsafe { wpe::g_variant_unref(array) };
    assert_eq!(
        error,
        A11yError::NativeStringTooLong {
            kind: A11yStringKind::BusName,
            bytes: MAX_A11Y_STRING_BYTES + 1,
            max_bytes: MAX_A11Y_STRING_BYTES,
        },
        "a bus identity is refused by type, never shortened into a different destination"
    );
    assert_eq!(refused_budget.retained, 0);

    let oversized_path = format!("/{}", "p".repeat(MAX_A11Y_STRING_BYTES));
    let array = native_child_array(":1.42", &oversized_path);
    let mut refused_budget = WalkStringBudget::new(MAX_A11Y_WALK_STRING_BYTES);
    let error = read_children_capped(&VariantChildArray { array }, 1, &mut refused_budget)
        .expect_err("an oversized object path must refuse the child list");
    // SAFETY: as above.
    unsafe { wpe::g_variant_unref(array) };
    assert_eq!(
        error,
        A11yError::NativeStringTooLong {
            kind: A11yStringKind::ObjectPath,
            bytes: MAX_A11Y_STRING_BYTES + 1,
            max_bytes: MAX_A11Y_STRING_BYTES,
        },
        "an object path is refused by type, never shortened into a different route"
    );
    assert_eq!(
        refused_budget.retained,
        ":1.42".len(),
        "only the already accepted bus name is retained/charged; no path prefix is copied"
    );
}

// -------------------------------------------------------------------------
// Per-node child arity ceiling
// -------------------------------------------------------------------------

/// A stubbed `a(so)` array that reports whatever arity it is told to and counts
/// the entries actually fetched.
///
/// This is the only way to drive the defect: a real bus never hands back an
/// array of a million children, and the bug was precisely that the reported
/// count was trusted for `Vec::with_capacity` and for the fetch loop.
struct StubChildArray {
    reported: usize,
    fetched: std::cell::Cell<usize>,
    highest_index: std::cell::Cell<Option<usize>>,
}

impl StubChildArray {
    fn new(reported: usize) -> Self {
        Self {
            reported,
            fetched: std::cell::Cell::new(0),
            highest_index: std::cell::Cell::new(None),
        }
    }
}

impl ChildArray for StubChildArray {
    fn reported_len(&self) -> usize {
        self.reported
    }

    fn entry(
        &self,
        i: usize,
        budget: &mut WalkStringBudget,
    ) -> Result<Option<(String, String)>, A11yError> {
        assert!(
            i < self.reported,
            "the reader fetched entry {i} past the reported arity {}",
            self.reported
        );
        self.fetched.set(self.fetched.get() + 1);
        let high = self.highest_index.get().map_or(i, |h| h.max(i));
        self.highest_index.set(Some(high));
        let bus = budget.copy_rust_string(":1.42", A11yStringKind::BusName)?;
        let path = budget.copy_rust_string(
            &format!("/org/a11y/atspi/accessible/{i}"),
            A11yStringKind::ObjectPath,
        )?;
        Ok(Some((bus, path)))
    }
}

#[test]
fn a_hostile_arity_allocates_and_fetches_only_the_cap_and_reports_truncation() {
    // A page/WebProcess-controlled `GetChildren` claiming a million children.
    // Before the clamp this reserved ~48 MB and performed a million fetches
    // inside a walk whose depth and node count were already "bounded".
    let stub = StubChildArray::new(1_000_000);
    let cap = 16;
    let mut budget = WalkStringBudget::new(MAX_A11Y_WALK_STRING_BYTES);
    let out = read_children_capped(&stub, cap, &mut budget).expect("identities fit budget");

    assert_eq!(
        out.children.len(),
        cap,
        "only the cap may be kept, not the reported arity"
    );
    assert_eq!(
        stub.fetched.get(),
        cap,
        "the fetch loop must run cap times, not reported-arity times"
    );
    assert_eq!(
        stub.highest_index.get(),
        Some(cap - 1),
        "the walk must stop at the cap's last index"
    );
    // The pre-allocation clamp, asserted on its own: `Vec::with_capacity(n)`
    // for a non-ZST reserves exactly `n`, and pushing at most `n` items never
    // grows it. Trusting the reported arity here reserves ~48 MB for one node.
    assert!(
        out.children.capacity() <= cap,
        "the reservation must be clamped BEFORE allocation, got capacity {} for cap {cap}",
        out.children.capacity()
    );
    assert!(
        out.truncated,
        "a clamped read must report truncation, not pretend the list is complete"
    );
}

// -------------------------------------------------------------------------
// -------------------------------------------------------------------------
// Session-bus connection ownership in `A11yBus::connect` (filter:
// `session_release`)
//
// `A11yBus::connect` owns the `GDBusConnection` from `g_bus_get_sync` and must
// release it once on every post-acquisition return. These tests inject the
// copied broker address result into the real ownership funnel
// (`finish_connect_address` consuming a real `SessionConn`) and count the
// release through the guard's own `Drop`, which the unit-test build routes to
// `note_session_unref` instead of a live `g_object_unref`.
// -------------------------------------------------------------------------

thread_local! {
    static SESSION_UNREF_LOG: RefCell<Vec<*mut c_void>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn note_session_unref(conn: *mut c_void) {
    SESSION_UNREF_LOG.with(|log| log.borrow_mut().push(conn));
}
