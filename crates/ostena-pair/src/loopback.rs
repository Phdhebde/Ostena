//! Who is behind a connection to a loopback listener of the relay.
//!
//! `pg_auto_failover` names machines by an address and a port, never by a
//! Unix socket: with a witness, the relay also listens on the loopback. A
//! Unix socket tells the account of its peer; for TCP, the kernel gives it
//! in `/proc/self/net/tcp`. Only the account of PostgreSQL passes, as on
//! the Unix socket: nothing else on this machine reaches the database of
//! the other one.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

/// The connections of this network namespace, IPv4.
const TABLE: &str = "/proc/self/net/tcp";
/// The state of an open connection, in the table.
const ESTABLISHED: &str = "01";

/// Uid of the account that opened the connection from `client` to `server`.
pub(crate) async fn uid_of(client: SocketAddr, server: SocketAddr) -> Option<u32> {
    let (SocketAddr::V4(client), SocketAddr::V4(server)) = (client, server) else {
        return None;
    };
    let table = tokio::task::spawn_blocking(|| std::fs::read_to_string(TABLE))
        .await
        .ok()?
        .ok()?;
    find(&table, client, server)
}

/// The uid column of the socket whose local address is `client`: the other
/// end, ours, has its own line, the other way round.
fn find(table: &str, client: SocketAddrV4, server: SocketAddrV4) -> Option<u32> {
    table.lines().skip(1).find_map(|line| {
        let mut fields = line.split_ascii_whitespace().skip(1);
        let (local, remote, state) = (fields.next()?, fields.next()?, fields.next()?);
        if state != ESTABLISHED || address(local)? != client || address(remote)? != server {
            return None;
        }
        // Queues, timers, retransmissions.
        fields.nth(3)?.parse().ok()
    })
}

/// `0100007F:1538` is 127.0.0.1:5432: the address as the kernel holds it in
/// memory, the port as a number.
fn address(text: &str) -> Option<SocketAddrV4> {
    let (ip, port) = text.split_once(':')?;
    let ip = u32::from_str_radix(ip, 16).ok()?;
    let port = u16::from_str_radix(port, 16).ok()?;
    Some(SocketAddrV4::new(Ipv4Addr::from(ip.to_ne_bytes()), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    #[test]
    fn the_line_of_the_client_is_the_one_read() {
        let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
            0: 0154007F:1538 0154007F:C001 01 00000000:00000000 00:00000000 00000000   997        0 1 1 0\n   \
            1: 0154007F:C001 0154007F:1538 01 00000000:00000000 00:00000000 00000000   114        0 2 1 0\n   \
            2: 0154007F:C002 0154007F:1538 06 00000000:00000000 00:00000000 00000000     0        0 3 1 0\n";
        let at = |port| SocketAddrV4::new(Ipv4Addr::new(127, 0, 84, 1), port);
        if cfg!(target_endian = "little") {
            assert_eq!(find(table, at(0xC001), at(5432)), Some(114));
            // Closing: nobody owns it any more.
            assert_eq!(find(table, at(0xC002), at(5432)), None);
            assert_eq!(find(table, at(0xC003), at(5432)), None);
        }
        for damaged in ["", "x\n0: y", "x\n0: 0:0 0:0 01 0 0 0 z", "x\n0: 0"] {
            assert_eq!(find(damaged, at(0), at(0)), None);
        }
    }

    #[tokio::test]
    async fn a_connection_of_this_process_is_its_own() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = listener.local_addr().unwrap();
        let _client = tokio::net::TcpStream::connect(server).await.unwrap();
        let (_server, client) = listener.accept().await.unwrap();
        let own = std::fs::metadata("/proc/self").unwrap().uid();
        assert_eq!(uid_of(client, server).await, Some(own));
        assert_eq!(uid_of("[::1]:1".parse().unwrap(), server).await, None);
    }
}
