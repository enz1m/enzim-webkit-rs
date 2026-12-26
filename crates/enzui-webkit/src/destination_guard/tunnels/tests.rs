use super::*;

fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("private listener");
    let peer = TcpStream::connect(listener.local_addr().expect("local address")).expect("peer");
    let (relay, _) = listener.accept().expect("relay endpoint");
    for stream in [&peer, &relay] {
        rustix::net::sockopt::set_socket_recv_buffer_size(stream, 1024 * 1024)
            .expect("fixture receive window");
        stream.set_nodelay(true).expect("nodelay");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read deadline");
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("write deadline");
    }
    relay.set_nonblocking(true).expect("nonblocking relay");
    (peer, relay)
}

fn queued(stream: &TcpStream, bytes: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while rustix::io::ioctl_fionread(stream).expect("queued bytes") < bytes as u64 {
        assert!(
            Instant::now() < deadline,
            "expected {bytes} queued bytes; observed {}",
            rustix::io::ioctl_fionread(stream).expect("queue accounting")
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn tunnel(guard: &DestinationGuard, client: TcpStream, upstream: TcpStream) -> Tunnel {
    let lease = guard
        .shared
        .register_connection(&client)
        .expect("client lease");
    guard.shared.register_upstream(lease.id, &upstream);
    Tunnel {
        client,
        upstream,
        _lease: lease,
        _permit: guard
            .tunnels
            .sender
            .reserve(std::net::Ipv4Addr::LOCALHOST.into())
            .expect("tunnel permit"),
        upload: Direction::new(),
        download: Direction::new(),
        last_activity: Instant::now(),
    }
}

#[test]
fn record_download_keeps_the_turn_allowance_and_the_byte_stream() {
    let guard = DestinationGuard::start(DestinationPolicy::trusted_local()).expect("guard");
    let (mut client, front) = pair();
    let (mut origin, back) = pair();
    let mut tunnel = tunnel(&guard, front, back);
    tunnel.download = Direction::new().in_records(true);
    let payload: Vec<u8> = (0..96 * 1024).map(|index| (index % 239) as u8).collect();
    origin.write_all(&payload).expect("bulk fixture");
    queued(&tunnel.upstream, payload.len());
    assert!(
        tunnel
            .step(PollFlags::empty(), PollFlags::IN)
            .expect("bounded turn")
    );
    let remaining = rustix::io::ioctl_fionread(&tunnel.upstream).expect("remaining bulk bytes");
    assert!(
        remaining >= 32 * 1024,
        "one tunnel exceeded its 64 KiB turn allowance"
    );
    // A buffer leaves as several records in the same turn, not one per poll.
    queued(&client, 64 * 1024);
    while tunnel.download.pending()
        || rustix::io::ioctl_fionread(&tunnel.upstream).expect("rest") != 0
    {
        tunnel
            .step(PollFlags::OUT, PollFlags::IN)
            .expect("remaining turns");
    }
    let mut received = vec![0; payload.len()];
    client.read_exact(&mut received).expect("forwarded bytes");
    assert!(received == payload, "records changed the byte stream");
}

#[test]
fn tunnel_capacity_reserves_room_for_other_destinations_and_guards() {
    let guard = DestinationGuard::start(DestinationPolicy::DEFAULT).expect("guard");
    let other_guard = DestinationGuard::start(DestinationPolicy::DEFAULT).expect("second guard");
    let sender = &guard.tunnels.sender;
    let first = "192.0.2.1".parse().expect("first IP");
    let first_mapped = "::ffff:192.0.2.1".parse().expect("mapped first IP");
    let second = "192.0.2.2".parse().expect("second IP");
    let third = "192.0.2.3".parse().expect("third IP");
    let mut first_permits: Vec<_> = (0..64).map(|_| sender.reserve(first).unwrap()).collect();
    assert!(sender.reserve(first_mapped).is_none());
    let _second_permits: Vec<_> = (0..64).map(|_| sender.reserve(second).unwrap()).collect();
    assert!(sender.reserve(third).is_none());
    assert!(other_guard.tunnels.sender.reserve(first).is_some());
    drop(first_permits.pop());
    assert!(sender.reserve(third).is_some());
}
