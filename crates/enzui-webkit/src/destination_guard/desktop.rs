//! Ask the desktop for a route only after destination screening and pinning.
use super::UpstreamProxy;
use std::net::ToSocketAddrs;

pub(super) fn lookup(origin: &str) -> Option<Option<UpstreamProxy>> {
    let bus = zbus::blocking::connection::Builder::session()
        .ok()?
        .method_timeout(super::UPSTREAM_CONNECT_TIMEOUT)
        .build()
        .ok()?;
    let resolver = zbus::blocking::Proxy::new(
        &bus,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.ProxyResolver",
    )
    .ok()?;
    let routes: Vec<String> = resolver.call("Lookup", &(origin,)).ok()?;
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
