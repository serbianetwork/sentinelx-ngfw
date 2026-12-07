use crate::nfqueue::reject::{TcpResetError, build_ipv4_tcp_reset};
use crate::packet_parser::{parse_ipv4_packet, parse_tcp_packet};
use std::ffi::{CString, c_int, c_void};
use std::io;
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
const AF_INET: c_int = 2;
const SOCK_RAW: c_int = 3;
const IPPROTO_RAW: c_int = 255;
const IPPROTO_IP: c_int = 0;
const IP_HDRINCL: c_int = 3;
const SOL_SOCKET: c_int = 1;
const SO_BINDTODEVICE: c_int = 25;

#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

unsafe extern "C" {
    fn socket(domain: c_int, socket_type: c_int, protocol: c_int) -> c_int;

    fn setsockopt(
        socket: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *const c_void,
        option_length: u32,
    ) -> c_int;

    fn sendto(
        socket: c_int,
        buffer: *const c_void,
        length: usize,
        flags: c_int,
        destination: *const c_void,
        destination_length: u32,
    ) -> isize;

    fn close(fd: c_int) -> c_int;
}

/// Errors returned by the raw IPv4 TCP reset sender.
#[derive(Debug)]
pub enum RawSocketError {
    SocketCreation(io::Error),
    HeaderConfiguration(io::Error),
    InterfaceBinding(io::Error),
    InvalidInterfaceName,
    InvalidReset(TcpResetError),
    NotTcpReset,
    InvalidTcpFlags,
    InvalidPacketLength,
    Transmission(io::Error),
    IncompleteTransmission,
}

/// Owns an IPv4 raw socket configured for complete IP headers.
pub struct RawIpv4Sender {
    fd: RawFd,
}
fn validate_ipv4_tcp_reset(packet: &[u8]) -> Result<Ipv4Addr, RawSocketError> {
    let ipv4 = parse_ipv4_packet(packet)
        .map_err(|error| RawSocketError::InvalidReset(TcpResetError::Parse(error)))?;

    if packet.len() != ipv4.total_length {
        return Err(RawSocketError::InvalidPacketLength);
    }

    if ipv4.total_length != 40 || ipv4.header_length != 20 {
        return Err(RawSocketError::InvalidPacketLength);
    }

    let tcp_segment = &packet[ipv4.header_length..ipv4.total_length];

    if tcp_segment.len() >= 13 && tcp_segment[12] & 0x0E != 0 {
        return Err(RawSocketError::InvalidReset(TcpResetError::InvalidTcpFlags));
    }

    let tcp = parse_tcp_packet(tcp_segment).map_err(|error| {
        if matches!(
            error,
            crate::packet_parser::PacketParseError::InvalidTcpFlags
        ) {
            RawSocketError::InvalidTcpFlags
        } else {
            RawSocketError::InvalidReset(TcpResetError::Parse(error))
        }
    })?;

    if tcp.header_length != 20 {
        return Err(RawSocketError::InvalidPacketLength);
    }

    let tcp_flags = tcp_segment[13];

    if tcp_flags != 0x04 && tcp_flags != 0x14 {
        return Err(RawSocketError::InvalidTcpFlags);
    }
    match build_ipv4_tcp_reset(packet) {
        Ok(None) => Ok(ipv4.destination_ip),
        Ok(Some(_)) => Err(RawSocketError::NotTcpReset),
        Err(error) => Err(RawSocketError::InvalidReset(error)),
    }
}
impl RawIpv4Sender {
    /// Create a raw IPv4 socket bound to a specific network interface.
    ///
    /// Requires root privileges or CAP_NET_RAW.
    pub fn new_on_interface(interface: &str) -> Result<Self, RawSocketError> {
        if interface.is_empty() || interface.len() >= 16 {
            return Err(RawSocketError::InvalidInterfaceName);
        }

        let interface_name =
            CString::new(interface).map_err(|_| RawSocketError::InvalidInterfaceName)?;

        let fd = unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_RAW) };

        if fd < 0 {
            return Err(RawSocketError::SocketCreation(io::Error::last_os_error()));
        }

        let binding_result = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_BINDTODEVICE,
                interface_name.as_ptr().cast(),
                interface_name.as_bytes_with_nul().len() as u32,
            )
        };

        if binding_result < 0 {
            let error = io::Error::last_os_error();

            unsafe {
                close(fd);
            }

            return Err(RawSocketError::InterfaceBinding(error));
        }

        let enabled: c_int = 1;

        let header_result = unsafe {
            setsockopt(
                fd,
                IPPROTO_IP,
                IP_HDRINCL,
                (&enabled as *const c_int).cast(),
                size_of::<c_int>() as u32,
            )
        };

        if header_result < 0 {
            let error = io::Error::last_os_error();

            unsafe {
                close(fd);
            }

            return Err(RawSocketError::HeaderConfiguration(error));
        }

        Ok(Self { fd })
    }
    /// Transmit a validated IPv4 TCP RST packet.
    pub fn send_reset(&self, packet: &[u8]) -> Result<(), RawSocketError> {
        let destination_ip = validate_ipv4_tcp_reset(packet)?;
        let destination = SockAddrIn {
            sin_family: AF_INET as u16,
            sin_port: 0,
            sin_addr: u32::from_ne_bytes(destination_ip.octets()),
            sin_zero: [0; 8],
        };

        let result = unsafe {
            sendto(
                self.fd,
                packet.as_ptr().cast(),
                packet.len(),
                0,
                (&destination as *const SockAddrIn).cast(),
                size_of::<SockAddrIn>() as u32,
            )
        };

        if result < 0 {
            return Err(RawSocketError::Transmission(io::Error::last_os_error()));
        }

        if result as usize != packet.len() {
            return Err(RawSocketError::IncompleteTransmission);
        }

        Ok(())
    }
}

impl Drop for RawIpv4Sender {
    fn drop(&mut self) {
        unsafe {
            close(self.fd);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::nfqueue::reject::{calculate_tcp_checksum_ipv4, internet_checksum};
    fn valid_tcp_reset_packet() -> Vec<u8> {
        let source = Ipv4Addr::new(192, 0, 2, 10);
        let destination = Ipv4Addr::new(198, 51, 100, 20);

        let mut packet = vec![0u8; 40];

        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 6;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());

        packet[20..22].copy_from_slice(&443u16.to_be_bytes());
        packet[22..24].copy_from_slice(&12345u16.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 0x04;

        let tcp_checksum = calculate_tcp_checksum_ipv4(source, destination, &packet[20..40]);
        packet[36..38].copy_from_slice(&tcp_checksum.to_be_bytes());

        let ip_checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        packet
    }
    #[test]
    fn test_valid_tcp_reset_packet_is_accepted() {
        let packet = valid_tcp_reset_packet();
        let result = validate_ipv4_tcp_reset(&packet);

        assert!(matches!(
            result,
            Ok(ip) if ip == Ipv4Addr::new(198, 51, 100, 20)
        ));
    }
    #[test]
    fn test_invalid_ipv4_checksum_is_rejected() {
        let mut packet = valid_tcp_reset_packet();
        packet[10] ^= 0xFF;

        assert!(matches!(
            validate_ipv4_tcp_reset(&packet),
            Err(RawSocketError::InvalidReset(_))
        ));
    }

    #[test]
    fn test_invalid_tcp_checksum_is_rejected() {
        let mut packet = valid_tcp_reset_packet();
        packet[36] ^= 0xFF;

        assert!(matches!(
            validate_ipv4_tcp_reset(&packet),
            Err(RawSocketError::InvalidReset(
                TcpResetError::InvalidTcpChecksum
            ))
        ));
    }

    #[test]
    fn test_nonzero_tcp_reserved_bits_are_rejected() {
        let mut packet = valid_tcp_reset_packet();
        packet[32] |= 0x02;

        let result = validate_ipv4_tcp_reset(&packet);

        assert!(matches!(
            result,
            Err(RawSocketError::InvalidReset(TcpResetError::InvalidTcpFlags))
        ));
    }

    #[test]
    fn test_rst_syn_flags_are_rejected() {
        let mut packet = valid_tcp_reset_packet();
        packet[33] = 0x06;

        let result = validate_ipv4_tcp_reset(&packet);

        assert!(matches!(result, Err(RawSocketError::InvalidTcpFlags)));
    }

    #[test]
    fn test_rst_fin_flags_are_rejected() {
        let mut packet = valid_tcp_reset_packet();
        packet[33] = 0x05;

        let result = validate_ipv4_tcp_reset(&packet);

        assert!(matches!(result, Err(RawSocketError::InvalidTcpFlags)));
    }

    #[test]
    fn test_rst_psh_flags_are_rejected() {
        let mut packet = valid_tcp_reset_packet();
        packet[33] = 0x0C;

        let result = validate_ipv4_tcp_reset(&packet);

        assert!(matches!(result, Err(RawSocketError::InvalidTcpFlags)));
    }
    #[test]
    fn test_normal_tcp_packet_is_rejected() {
        let mut packet = valid_tcp_reset_packet();

        // Change RST to SYN.
        packet[33] = 0x02;

        // Recalculate TCP checksum after changing the flags.
        packet[36..38].fill(0);

        let source = Ipv4Addr::new(192, 0, 2, 10);
        let destination = Ipv4Addr::new(198, 51, 100, 20);

        let checksum = calculate_tcp_checksum_ipv4(source, destination, &packet[20..40]);

        packet[36..38].copy_from_slice(&checksum.to_be_bytes());

        let result = validate_ipv4_tcp_reset(&packet);
        assert!(matches!(result, Err(RawSocketError::InvalidTcpFlags)));
    }
    #[test]
    fn test_empty_packet_is_rejected() {
        let result = validate_ipv4_tcp_reset(&[]);

        assert!(matches!(result, Err(RawSocketError::InvalidReset(_))));
    }

    #[test]
    fn test_truncated_packet_is_rejected() {
        let packet = vec![0u8; 10];

        let result = validate_ipv4_tcp_reset(&packet);

        assert!(matches!(result, Err(RawSocketError::InvalidReset(_))));
    }

    #[test]
    fn test_invalid_ip_version_is_rejected() {
        let packet = vec![0u8; 40];

        let result = validate_ipv4_tcp_reset(&packet);

        assert!(matches!(result, Err(RawSocketError::InvalidReset(_))));
    }
    #[test]
    fn test_empty_interface_name_is_rejected() {
        let result = RawIpv4Sender::new_on_interface("");

        assert!(matches!(result, Err(RawSocketError::InvalidInterfaceName)));
    }

    #[test]
    fn test_oversized_interface_name_is_rejected() {
        let result = RawIpv4Sender::new_on_interface("abcdefghijklmnop");

        assert!(matches!(result, Err(RawSocketError::InvalidInterfaceName)));
    }

    #[test]
    fn test_null_byte_in_interface_name_is_rejected() {
        let result = RawIpv4Sender::new_on_interface("eth0\0invalid");

        assert!(matches!(result, Err(RawSocketError::InvalidInterfaceName)));
    }
}
