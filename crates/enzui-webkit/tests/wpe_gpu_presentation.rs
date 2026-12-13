//! Compositor DMA-BUF leases are exercised by a consumer on its process main thread.
//!
//! ```text
//! cargo test --offline --locked --workspace --features enzui-webkit/wpe --test wpe_gpu_presentation gpu_presentation_ -- --ignored --nocapture
//! ```

mod wpe_native_support;
