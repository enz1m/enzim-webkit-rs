//! Ask the desktop for a route only after destination screening and pinning.
use super::UpstreamProxy;
use std::net::ToSocketAddrs;
use std::sync::{Mutex, PoisonError};
use zbus::blocking::Connection;

// Kept open: when a connection that asked the portal something closes, the
// portal forgets every notification the app is showing.
static BUS: Mutex<Option<Connection>> = Mutex::new(None);

fn bus() -> Option<Connection> {
    let mut kept = BUS.lock().unwrap_or_else(PoisonError::into_inner);
    if kept.is_none() {
        *kept = zbus::blocking::connection::Builder::session()
            .ok()?
            .method_timeout(super::UPSTREAM_CONNECT_TIMEOUT)
            .build()
            .ok();
    }
    kept.clone()
}

pub(super) fn lookup(origin: &str) -> Option<Option<UpstreamProxy>> {
    let bus = bus()?;
    let resolver = zbus::blocking::Proxy::new(
        &bus,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.ProxyResolver",
    )
    .ok()?;
    let routes: Vec<String> = match resolver.call("Lookup", &(origin,)) {
        Ok(routes) => routes,
        Err(error) => {
            // The next lookup connects again if the bus went away.
            if matches!(&error, zbus::Error::InputOutput(error) if error.kind() != std::io::ErrorKind::TimedOut)
            {
                BUS.lock().unwrap_or_else(PoisonError::into_inner).take();
            }
            return None;
        }
    };
    route(routes.first()?)
}

// Only an explicit direct result authorizes a direct connection.
fn route(uri: &str) -> Option<Option<UpstreamProxy>> {
    if uri == "direct://" {
        return Some(None);
    }
    let (scheme, address) = uri.split_once("://")?;
    let proxy = match scheme {
        "http" => UpstreamProxy::http_connect,
        "socks5" | "socks5h" => UpstreamProxy::socks5,
        _ => return None,
    };
    let address = address.strip_suffix('/').unwrap_or(address);
    if address.contains(['/', '@', '?', '#']) {
        return None;
    }
    Some(Some(proxy(address.to_socket_addrs().ok()?.next()?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_direct_bypasses_the_upstream() {
        assert_eq!(route("direct://"), Some(None));
        assert_eq!(
            route("http://127.0.0.1:8898"),
            Some(Some(UpstreamProxy::http_connect(
                "127.0.0.1:8898".parse().unwrap()
            )))
        );
        assert!(route("https://127.0.0.1:8898").is_none());
        assert!(route("http://user@127.0.0.1:8898").is_none());
    }
}
