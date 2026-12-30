//! Synchronization of the clock of the system with NTP servers.
//!
//! See [`synchronize`].

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

/// Asks NTP servers for the current time, and sets the real-time clock of the kernel accordingly.
///
/// Some machines, such as the Raspberry Pis, don't have any clock that keeps running while they
/// are turned off, or have one that the kernel doesn't support. The clock of the kernel then starts
/// in 1970, in which case for example all TLS certificates are considered as not valid yet.
///
/// All the servers are asked at the same time, and the first valid answer is used. The requests are
/// sent again until one of the servers answers. This function gives up and returns after two
/// minutes, in which case the clock isn't modified.
///
/// Requires the network to be configured. Errors are printed and otherwise ignored.
// TODO: the answers aren't authenticated, meaning that anyone on the path to the servers can choose
// the time; use NTS instead
// TODO: the clock is only set once, and then drifts
pub fn synchronize() {
    // `time.cloudflare.com` and `time.google.com`. The addresses are hard-coded as there is no DNS
    // client.
    // TODO: use the servers advertised by the DHCP server, if any
    let servers = [
        // The socket supports both IPv4 and IPv6, and represents IPv4 addresses this way.
        Ipv4Addr::new(162, 159, 200, 1).to_ipv6_mapped(),
        Ipv4Addr::new(162, 159, 200, 123).to_ipv6_mapped(),
        Ipv4Addr::new(216, 239, 35, 0).to_ipv6_mapped(),
        Ipv4Addr::new(216, 239, 35, 4).to_ipv6_mapped(),
        Ipv6Addr::new(0x2606, 0x4700, 0xf1, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2606, 0x4700, 0xf1, 0, 0, 0, 0, 0x123),
        Ipv6Addr::new(0x2001, 0x4860, 0x4806, 0, 0, 0, 0, 0),
        Ipv6Addr::new(0x2001, 0x4860, 0x4806, 4, 0, 0, 0, 0),
    ]
    .map(|address| SocketAddr::from((address, 123)));

    let socket = match std::net::UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)) {
        Ok(socket) => socket,
        Err(err) => {
            println!("Failed to create the NTP socket: {err}");
            return;
        }
    };

    let deadline = std::time::Instant::now() + core::time::Duration::from_secs(120);
    // How long to wait for an answer before sending the requests again. Doubles every time, as
    // servers ignore the clients that send too many requests.
    let mut retry_delay = core::time::Duration::from_secs(1);
    let mut receive_buffer = [0u8; 1024];

    let (server, unix_time) = loop {
        let sent_at = std::time::Instant::now();
        if sent_at >= deadline {
            println!("No NTP server has answered, the clock isn't set");
            return;
        }

        // Servers copy the transmit timestamp of the request into their answer. It is a random
        // value rather than an actual timestamp, in order to make it harder to forge an answer.
        let mut cookie = [0u8; 8];
        // SAFETY: `cookie` is a valid writable buffer of the given length.
        if let Err(err) = unsafe {
            syscalls::syscall!(
                syscalls::Sysno::getrandom,
                cookie.as_mut_ptr(),
                cookie.len(),
                0
            )
        } {
            println!("Failed to generate an NTP request: {err}");
            return;
        }

        // A request is 48 bytes long. The first byte contains the version (4) and the mode (3 for
        // clients), and the last 8 bytes are the transmit timestamp. Clients can leave everything
        // else to zero.
        let mut request = [0u8; 48];
        request[0] = (4 << 3) | 3;
        request[40..48].copy_from_slice(&cookie);
        for server in &servers {
            // Errors are ignored, as the request is sent again later.
            let _ = socket.send_to(&request, server);
        }

        let retry_at = deadline.min(sent_at + retry_delay);
        retry_delay = (retry_delay * 2).min(core::time::Duration::from_secs(16));

        // Wait for a valid answer to the requests that have just been sent.
        let answer = loop {
            let timeout = retry_at.saturating_duration_since(std::time::Instant::now());
            // A timeout of zero isn't allowed.
            if timeout.is_zero() {
                break None;
            }
            if let Err(err) = socket.set_read_timeout(Some(timeout)) {
                println!("Failed to configure the NTP socket: {err}");
                return;
            }
            // Errors are either the timeout, or the consequence of a request that couldn't be
            // delivered, which doesn't prevent the other servers from answering.
            let Ok((len, sender)) = socket.recv_from(&mut receive_buffer) else {
                continue;
            };
            let round_trip = sent_at.elapsed();

            let Some(answer) = receive_buffer[..len].first_chunk::<48>() else {
                continue;
            };
            // The first byte contains the leap indicator, where 3 means that the server isn't
            // synchronized, the version, and the mode, which is 4 for servers. The second byte is
            // the stratum, where 0 means that the server refuses to answer, and 16 or more that it
            // isn't synchronized.
            if !servers.contains(&sender)
                || answer[0] >> 6 == 3
                || answer[0] & 0b111 != 4
                || !(1..16).contains(&answer[1])
                || answer[24..32] != cookie
            {
                continue;
            }

            // The transmit timestamp is the number of seconds since 1900 modulo 2^32, followed with
            // the fraction of a second in units of 2^-32 seconds.
            let [.., s0, s1, s2, s3, f0, f1, f2, f3] = *answer;
            let seconds = u32::from_be_bytes([s0, s1, s2, s3]);
            let fraction = u32::from_be_bytes([f0, f1, f2, f3]);
            // The number of seconds wraps around in 2036. It is always between 1970 and 2106 once
            // relative to 1970. There are 2208988800 seconds between 1900 and 1970.
            let seconds = u64::from(seconds.wrapping_sub(2_208_988_800));
            let nanoseconds = (u64::from(fraction) * 1_000_000_000) >> 32;

            // The answer is assumed to have taken half of the round trip to arrive.
            break Some((
                sender,
                core::time::Duration::from_secs(seconds)
                    + core::time::Duration::from_nanos(nanoseconds)
                    + round_trip / 2,
            ));
        };
        if let Some(answer) = answer {
            break answer;
        }
    };

    // Mirror of the `timespec` structure: seconds and nanoseconds.
    let timespec = [
        i64::try_from(unix_time.as_secs()).unwrap_or_else(|_| unreachable!()),
        i64::from(unix_time.subsec_nanos()),
    ];
    // SAFETY: `timespec` is a valid `timespec` structure. 0 is `CLOCK_REALTIME`.
    match unsafe { syscalls::syscall!(syscalls::Sysno::clock_settime, 0usize, timespec.as_ptr()) } {
        Ok(_) => println!(
            "Clock set to {} seconds after 1970 by the NTP server {}",
            unix_time.as_secs(),
            server.ip().to_canonical()
        ),
        Err(err) => println!("Failed to set the clock: {err}"),
    }
}
