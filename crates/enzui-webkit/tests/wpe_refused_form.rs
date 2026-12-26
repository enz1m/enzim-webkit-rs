//! A form for a local address the host allows only afterwards keeps its data.
//!
//! ```text
//! cargo test --offline --locked --workspace --features enzui-webkit/wpe --test wpe_refused_form a_refused_form -- --ignored --nocapture
//! ```

mod wpe_native_support;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use enzui_webkit::ffi::runtime::{HeadlessDisplay, WebSession};
use enzui_webkit::page::PageEvent;

/// Serves `head` and `body` for every request and reports each request's
/// line and body.
fn origin(head: String, body: String) -> (String, Receiver<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    let (sender, requests) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = BufReader::new(stream.expect("connection"));
            let mut line = String::new();
            stream.read_line(&mut line).expect("request line");
            let mut length = 0;
            loop {
                let mut header = String::new();
                stream.read_line(&mut header).expect("header");
                if header.trim().is_empty() {
                    break;
                }
                if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = value.trim().parse().expect("length");
                }
            }
            let mut sent = vec![0; length];
            stream.read_exact(&mut sent).expect("body");
            let _ = sender.send((
                line.trim().to_owned(),
                String::from_utf8(sent).expect("text body"),
            ));
            let _ = write!(
                stream.get_mut(),
                "HTTP/1.1 {head}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (url, requests)
}

#[test]
#[ignore = "requires the confined WPE source runtime and loopback origins"]
fn a_refused_form_is_sent_whole_once_its_address_is_allowed() {
    wpe_native_support::run(
        "a_refused_form_is_sent_whole_once_its_address_is_allowed",
        run_gates,
    );
}

fn run_gates() {
    let display = HeadlessDisplay::new().expect("headless display");
    let (target, received) = origin("200 OK".into(), "done".into());
    let (redirect, _) = origin(
        format!("307 Temporary Redirect\r\nLocation: {target}/moved"),
        String::new(),
    );
    for (action, path) in [
        (format!("{target}/direct"), "/direct"),
        (format!("{redirect}/"), "/moved"),
    ] {
        let (page, _) = origin(
            "200 OK".into(),
            format!(
                "<form method=post action='{action}'><input name=a value=kept></form><script>document.forms[0].submit()</script>"
            ),
        );
        let session = WebSession::new(&display).expect("session");
        session.hold_refused_local_navigations(true);
        let allowed = session.local_origins().expect("local origins");
        for origin in [&page, &redirect] {
            allowed.allow_origin(origin).expect("allowed origin");
        }
        session.begin_load_uri(&page).expect("page");
        let deadline = Instant::now() + Duration::from_secs(10);
        let refused = loop {
            assert!(Instant::now() < deadline, "the form was not refused");
            session.pump(10);
            if let Some(url) = session.take_page_events().into_iter().find_map(|event| {
                if let PageEvent::NavigationRefused { url, .. } = event {
                    Some(url)
                } else {
                    None
                }
            }) {
                break url;
            }
        };
        assert!(
            received.try_recv().is_err(),
            "nothing is sent while refused"
        );
        allowed.allow_origin(&target).expect("allowed target");
        assert!(session.continue_refused_navigation(refused.as_str()));
        assert!(!session.continue_refused_navigation(refused.as_str()));
        let request = loop {
            assert!(Instant::now() < deadline, "the form never arrived");
            session.pump(10);
            if let Ok(request) = received.try_recv() {
                break request;
            }
        };
        assert_eq!(request, (format!("POST {path} HTTP/1.1"), "a=kept".into()));
        session.pump(300);
        assert!(received.try_recv().is_err(), "the form is sent once");
    }
}
