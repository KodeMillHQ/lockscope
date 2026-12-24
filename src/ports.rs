//! Listening ports, read from `/proc/net/{tcp,tcp6,udp,udp6}`.
//!
//! Those tables name a socket by its inode, and say nothing about who owns it. The owner comes
//! from `/proc/<pid>/fd` (`socket:[inode]`), which is readable for our own processes only. A
//! listener whose owner cannot be seen is kept, with the uid the kernel prints, so "who is on
//! port 22" can still say "a root process, which this account cannot look into".

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

/// How far a listener can be reached from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Loopback only: other computers cannot connect.
    ThisComputer,
    /// Every network interface (0.0.0.0 or ::).
    Network,
    /// One specific interface address.
    OneAddress,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    pub proto: Proto,
    pub addr: IpAddr,
    pub port: u16,
    pub inode: u64,
    /// The uid that created the socket, as the kernel prints it.
    pub uid: u32,
}

impl Listener {
    pub fn reach(&self) -> Reach {
        // ::ffff:127.0.0.1 is IPv4 loopback written the IPv6 way.
        let addr = self.addr.to_canonical();
        if addr.is_loopback() {
            Reach::ThisComputer
        } else if addr.is_unspecified() {
            Reach::Network
        } else {
            Reach::OneAddress
        }
    }
}

/// One entry per (protocol, port): a service listening on both IPv4 and IPv6 is one line, and
/// the widest reach of the two is what counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortLine {
    pub proto: Proto,
    pub port: u16,
    pub reach: Reach,
}

pub fn port_lines(listeners: &[Listener]) -> Vec<PortLine> {
    let mut lines: Vec<PortLine> = Vec::new();
    for l in listeners {
        let reach = l.reach();
        match lines.iter_mut().find(|p| p.proto == l.proto && p.port == l.port) {
            Some(line) => {
                if rank(reach) > rank(line.reach) {
                    line.reach = reach;
                }
            }
            None => lines.push(PortLine { proto: l.proto, port: l.port, reach }),
        }
    }
    lines.sort_by_key(|p| (p.port, p.proto));
    lines
}

fn rank(reach: Reach) -> u8 {
    match reach {
        Reach::ThisComputer => 0,
        Reach::OneAddress => 1,
        Reach::Network => 2,
    }
}

/// `8080`, or `53/udp`. A local-only port is marked with a trailing `*` in tooltips, not here:
/// the column stays plain text.
impl PortLine {
    /// Same wording as `Listener::describe`, for the widest reach of a port.
    pub fn describe(&self) -> String {
        let reach = match (self.reach, self.proto) {
            (Reach::ThisComputer, _) => "this computer only".to_string(),
            (Reach::Network, Proto::Tcp) => "listening on all network interfaces".to_string(),
            (Reach::Network, Proto::Udp) => "bound on all network interfaces".to_string(),
            (Reach::OneAddress, Proto::Tcp) => "listening on one network address".to_string(),
            (Reach::OneAddress, Proto::Udp) => "bound on one network address".to_string(),
        };
        format!("{} {} · {reach}", self.proto.label(), self.port)
    }
}

pub fn short_label(line: &PortLine) -> String {
    match line.proto {
        Proto::Tcp => line.port.to_string(),
        Proto::Udp => format!("{}/udp", line.port),
    }
}

pub fn short_list(listeners: &[Listener]) -> String {
    port_lines(listeners).iter().map(short_label).collect::<Vec<_>>().join(", ")
}

/// Does any listener use this port?
pub fn uses_port(listeners: &[Listener], port: u16) -> bool {
    listeners.iter().any(|l| l.port == port)
}

/// A search box entry that means a port: `8080`, `:8080` or `port 8080`.
pub fn port_query(query: &str) -> Option<u16> {
    let q = query.trim().to_lowercase();
    let q = q.strip_prefix("port").unwrap_or(&q).trim();
    let q = q.strip_prefix(':').unwrap_or(q).trim();
    q.parse::<u16>().ok().filter(|p| *p > 0)
}

/// `:8080` or `port 8080` says "I am asking about a port". A bare number might be a pid, so it
/// only gets an answer when something really is on that port.
pub fn is_explicit_port_query(query: &str) -> bool {
    let q = query.trim().to_lowercase();
    port_query(&q).is_some() && (q.starts_with(':') || q.starts_with("port"))
}

// ------------------------------------------------------------------ parsing

/// An address as `/proc/net` prints it: each 32-bit word in host byte order, so on little
/// endian the bytes of every word are reversed.
fn parse_addr(hex: &str) -> Option<IpAddr> {
    let word = |chunk: &str| u32::from_str_radix(chunk, 16).ok().map(|w| w.to_le_bytes());
    match hex.len() {
        8 => Some(IpAddr::V4(Ipv4Addr::from(word(hex)?))),
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word(&hex[i * 8..i * 8 + 8])?);
            }
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

/// The listening sockets in one `/proc/net/{tcp,udp}[6]` table. TCP: state LISTEN (0A).
/// UDP has no listen state: a bound socket that is not connected (state 07, no remote port)
/// is what a server looks like.
pub fn parse_net(text: &str, proto: Proto) -> Vec<Listener> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let state = f[3];
        let remote_port = f[2].rsplit_once(':').map(|(_, p)| p).unwrap_or("0");
        let listening = match proto {
            Proto::Tcp => state == "0A",
            Proto::Udp => state == "07" && u16::from_str_radix(remote_port, 16).unwrap_or(1) == 0,
        };
        if !listening {
            continue;
        }
        let Some((addr, port)) = f[1].rsplit_once(':') else { continue };
        let (Some(addr), Ok(port)) = (parse_addr(addr), u16::from_str_radix(port, 16)) else { continue };
        let (Ok(uid), Ok(inode)) = (f[7].parse::<u32>(), f[9].parse::<u64>()) else { continue };
        if port == 0 || inode == 0 {
            continue;
        }
        out.push(Listener { proto, addr, port, inode, uid });
    }
    out
}

/// One socket of `/proc/net/{tcp,udp}[6]`, in any state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub proto: Proto,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    /// The kernel's state number (`0A` = 10 = LISTEN for TCP).
    pub state: u8,
    pub inode: u64,
    pub uid: u32,
}

impl Socket {
    /// TCP: listening. UDP: bound and not connected, which is what a server looks like.
    pub fn is_listening(&self) -> bool {
        match self.proto {
            Proto::Tcp => self.state == 0x0A,
            Proto::Udp => self.state == 0x07 && self.remote_port == 0,
        }
    }

    /// `ESTABLISHED`, `LISTEN`, ... for TCP; `connected` or `unconnected` for UDP.
    pub fn state_label(&self) -> &'static str {
        match self.proto {
            Proto::Udp => if self.is_listening() { "unconnected" } else { "connected" },
            Proto::Tcp => match self.state {
                0x01 => "ESTABLISHED",
                0x02 => "SYN_SENT",
                0x03 => "SYN_RECV",
                0x04 => "FIN_WAIT1",
                0x05 => "FIN_WAIT2",
                0x06 => "TIME_WAIT",
                0x07 => "CLOSE",
                0x08 => "CLOSE_WAIT",
                0x09 => "LAST_ACK",
                0x0A => "LISTEN",
                0x0B => "CLOSING",
                _ => "other",
            },
        }
    }
}

/// Every socket in one table. Entries with no inode (TCP connections in TIME_WAIT, which no
/// process owns any more) are left out.
pub fn parse_sockets(text: &str, proto: Proto) -> Vec<Socket> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let split = |field: &str| -> Option<(IpAddr, u16)> {
            let (addr, port) = field.rsplit_once(':')?;
            Some((parse_addr(addr)?, u16::from_str_radix(port, 16).ok()?))
        };
        let (Some((local, local_port)), Some((remote, remote_port))) = (split(f[1]), split(f[2])) else { continue };
        let (Ok(state), Ok(uid), Ok(inode)) = (u8::from_str_radix(f[3], 16), f[7].parse::<u32>(), f[9].parse::<u64>()) else { continue };
        if inode == 0 {
            continue;
        }
        out.push(Socket { proto, local, local_port, remote, remote_port, state, inode, uid });
    }
    out
}

/// Every socket, or None when the TCP or UDP table could not be read (so the view can say so
/// instead of claiming nothing is open). The IPv6 tables are missing where IPv6 is off.
pub fn read_sockets() -> Option<Vec<Socket>> {
    let mut all = Vec::new();
    for (file, proto) in [("tcp", Proto::Tcp), ("tcp6", Proto::Tcp), ("udp", Proto::Udp), ("udp6", Proto::Udp)] {
        match fs::read_to_string(format!("/proc/net/{file}")) {
            Ok(text) => all.extend(parse_sockets(&text, proto)),
            Err(_) if file.ends_with('6') => {}
            Err(_) => return None,
        }
    }
    Some(all)
}

/// The usual service on a port, from a short fixed table inside the app (never /etc/services).
pub fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        25 => "smtp",
        53 => "dns",
        67 | 68 => "dhcp",
        80 => "http",
        110 => "pop3",
        123 => "ntp",
        143 => "imap",
        443 => "https",
        445 => "smb",
        465 | 587 => "smtp",
        631 => "ipp",
        993 => "imaps",
        995 => "pop3s",
        1883 => "mqtt",
        3306 => "mysql",
        3389 => "rdp",
        5353 => "mdns",
        5432 => "postgres",
        5900 => "vnc",
        6379 => "redis",
        8080 => "http-alt",
        8443 => "https-alt",
        27017 => "mongodb",
        _ => return None,
    })
}

pub fn read_listeners() -> Vec<Listener> {
    let mut all = Vec::new();
    for (file, proto) in
        [("tcp", Proto::Tcp), ("tcp6", Proto::Tcp), ("udp", Proto::Udp), ("udp6", Proto::Udp)]
    {
        if let Ok(text) = fs::read_to_string(format!("/proc/net/{file}")) {
            all.extend(parse_net(&text, proto));
        }
    }
    all
}

/// `socket:[12345]` as printed by readlink on a socket descriptor.
pub fn socket_inode(link_target: &str) -> Option<u64> {
    link_target.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
}

/// Group listeners by the inode a process holds.
pub fn by_inode(listeners: &[Listener]) -> HashMap<u64, Vec<usize>> {
    let mut map: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, l) in listeners.iter().enumerate() {
        map.entry(l.inode).or_default().push(i);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 41001 1 0000000000000000 100 0 0 10 0\n\
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 17 1 0000000000000000 100 0 0 10 0\n\
   2: 0100007F:E2A4 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 42002 1 0000000000000000 20 4 30 10 -1\n";

    #[test]
    fn every_socket_is_read_with_its_state_and_remote_end() {
        let all = parse_sockets(TCP, Proto::Tcp);
        assert_eq!(all.len(), 3);
        assert!(all[0].is_listening() && all[1].is_listening());
        let conn = &all[2];
        assert_eq!((conn.local_port, conn.remote_port, conn.state, conn.inode), (0xE2A4, 0x1F90, 1, 42002));
        assert_eq!(conn.remote, "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_eq!(conn.state_label(), "ESTABLISHED");
        assert!(!conn.is_listening());
        // The listener parser and the socket parser agree on what is listening.
        assert_eq!(all.iter().filter(|s| s.is_listening()).count(), parse_net(TCP, Proto::Tcp).len());
    }

    #[test]
    fn a_socket_without_an_inode_is_left_out_and_udp_states_read_in_words() {
        let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:E2A4 0100007F:1F90 06 00000000:00000000 03:00000000 00000000     0        0 0 3 0000000000000000\n\
   1: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   193        0 777 2 0000000000000000 0\n\
   2: 0100007F:0044 0100007F:0035 01 00000000:00000000 00:00000000 00000000  1000        0 778 2 0000000000000000 0\n";
        let all = parse_sockets(text, Proto::Udp);
        assert_eq!(all.len(), 2, "TIME_WAIT with inode 0 is dropped");
        assert_eq!(all[0].state_label(), "unconnected");
        assert_eq!(all[1].state_label(), "connected");
    }

    #[test]
    fn the_service_table_is_small_and_fixed() {
        assert_eq!(service_name(443), Some("https"));
        assert_eq!(service_name(22), Some("ssh"));
        assert_eq!(service_name(48122), None);
    }

    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5555 1 0000000000000000 100 0 0 10 0\n\
   1: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5556 1 0000000000000000 100 0 0 10 0\n";

    const UDP: &str = "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
  10: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   193        0 7001 2 0000000000000000 0\n\
  11: 0100007F:B3C2 0100007F:0035 01 00000000:00000000 00:00000000 00000000  1000        0 7002 2 0000000000000000 0\n";

    #[test]
    fn tcp_keeps_only_listening_sockets_and_reads_the_loopback_address() {
        let found = parse_net(TCP, Proto::Tcp);
        assert_eq!(found.len(), 2, "the established connection (state 01) is not a listener");
        assert_eq!(found[0].addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(found[0].port, 8080);
        assert_eq!((found[0].uid, found[0].inode), (1000, 41001));
        assert_eq!(found[1].addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(found[1].port, 22);
    }

    #[test]
    fn ipv6_words_are_reversed_per_word() {
        let found = parse_net(TCP6, Proto::Tcp);
        assert_eq!(found[0].addr, IpAddr::V6(Ipv6Addr::LOCALHOST), "::1");
        assert_eq!(found[0].port, 631);
        assert_eq!(found[1].addr, IpAddr::V6(Ipv6Addr::UNSPECIFIED), ":: is every interface");
    }

    #[test]
    fn udp_listener_is_a_bound_socket_that_is_not_connected() {
        let found = parse_net(UDP, Proto::Udp);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].port, found[0].uid), (53, 193));
    }

    #[test]
    fn garbage_and_short_lines_are_skipped() {
        assert!(parse_net("header\nnot a table row\n   0: zz:zz zz 0A x x x x x x\n", Proto::Tcp).is_empty());
        assert!(parse_net("", Proto::Udp).is_empty());
    }

    #[test]
    fn reach_tells_local_only_from_open_to_the_network() {
        let found = parse_net(TCP, Proto::Tcp);
        assert_eq!(found[0].reach(), Reach::ThisComputer);
        assert_eq!(found[1].reach(), Reach::Network);
        let say = |l: &Listener| port_lines(std::slice::from_ref(l))[0].describe();
        assert!(say(&found[0]).contains("this computer only"));
        assert!(say(&found[1]).contains("listening on all network interfaces"));
        assert!(!say(&found[1]).contains("reachable"), "a firewall may still block it: not claimed");
        let udp = parse_net(UDP, Proto::Udp);
        assert!(say(&udp[0]).contains("this computer only"));
        let open_udp = Listener { addr: "0.0.0.0".parse().unwrap(), ..udp[0].clone() };
        assert!(say(&open_udp).contains("bound on all network interfaces"), "UDP is bound, not 'listening'");
    }

    #[test]
    fn an_ipv4_mapped_loopback_counts_as_local_only() {
        let mapped = Listener { proto: Proto::Tcp, addr: "::ffff:127.0.0.1".parse().unwrap(), port: 80, inode: 1, uid: 0 };
        assert_eq!(mapped.reach(), Reach::ThisComputer);
        let any = Listener { addr: "::ffff:0.0.0.0".parse().unwrap(), ..mapped };
        assert_eq!(any.reach(), Reach::Network);
    }

    #[test]
    fn one_line_per_port_with_the_widest_reach() {
        let mut v4 = parse_net(TCP, Proto::Tcp);
        let mut v6 = parse_net(TCP6, Proto::Tcp);
        v4.append(&mut v6);
        // 22 is open on both 0.0.0.0 and ::; 631 only on ::1; 8080 only on 127.0.0.1.
        let lines = port_lines(&v4);
        let ports: Vec<u16> = lines.iter().map(|l| l.port).collect();
        assert_eq!(ports, vec![22, 631, 8080]);
        assert_eq!(lines[0].reach, Reach::Network);
        assert_eq!(short_list(&v4), "22, 631, 8080");
    }

    #[test]
    fn udp_ports_are_marked_in_the_short_list() {
        let udp = parse_net(UDP, Proto::Udp);
        assert_eq!(short_list(&udp), "53/udp");
    }

    #[test]
    fn a_search_that_means_a_port() {
        assert_eq!(port_query("8080"), Some(8080));
        assert_eq!(port_query(":8080"), Some(8080));
        assert_eq!(port_query("Port 443"), Some(443));
        assert_eq!(port_query("port:22"), Some(22));
        assert_eq!(port_query("0"), None);
        assert_eq!(port_query("70000"), None);
        assert_eq!(port_query("firefox"), None);
        assert_eq!(port_query(""), None);
        assert!(is_explicit_port_query(":22") && is_explicit_port_query("port 22"));
        assert!(!is_explicit_port_query("22"), "a bare number may be a pid");
        assert!(!is_explicit_port_query("portal"));
    }

    #[test]
    fn socket_links_give_their_inode() {
        assert_eq!(socket_inode("socket:[41001]"), Some(41001));
        assert_eq!(socket_inode("pipe:[41001]"), None);
        assert_eq!(socket_inode("/dev/null"), None);
        assert_eq!(socket_inode("socket:[x]"), None);
    }

    #[test]
    fn the_live_tables_parse_on_this_machine() {
        // Not asserting what listens, only that reading the real files never panics and every
        // entry is well formed.
        for l in read_listeners() {
            assert!(l.port > 0 && l.inode > 0);
        }
    }
}
