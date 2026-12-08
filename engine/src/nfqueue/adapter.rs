//! NFQUEUE packet-processing adapter.
//!
//! Loop-prevention requirement:
//! The nftables ruleset must not queue locally generated OUTPUT traffic.
//! Queue INPUT and FORWARD traffic as required by the firewall design.
//! Locally generated packets, including TCP RST responses, traverse OUTPUT
//! and must bypass NFQUEUE to prevent packet-processing loops.
use crate::connection_tracker::{ConnectionProposal, ConnectionTracker};
use crate::dpi::application::{ApplicationMetadata, ApplicationProtocol, identify_dns_application};
use crate::dpi::dns::DnsMessageKind;
use crate::dpi::flow::DEFAULT_FLOW_IDLE_TIMEOUT;
use crate::dpi::payload::extract_application_payload;
use crate::dpi::payload::extract_tcp_segment;
use crate::dpi::stream::TcpFlowKey;
use crate::fragment_reassembly::{Ipv6FragmentIdentity, ReassemblyError, ipv6_fragment_candidate};
use crate::nfqueue::pending::{PendingPacket, TcpConnectionKey};
use crate::nfqueue::reject::build_ipv4_tcp_reset;
use crate::nfqueue::sender::RawIpv4Sender;
use crate::packet::{PacketMetadata, Protocol};
use crate::packet_parser::{
    PacketParseError, parse_ipv4_packet_metadata, parse_ipv6_packet_metadata, parse_ipv6_payload,
};
use crate::policy::{FirewallDecision, PolicyEngine};
use std::ffi::{c_char, c_int, c_uchar, c_uint, c_void};
use std::marker::PhantomData;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;
// Opaque structures owned by libnetfilter_queue.
#[repr(C)]
struct NfqHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct NfqQueueHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct NfqData {
    _private: [u8; 0],
}

#[repr(C)]
struct Nfgenmsg {
    _private: [u8; 0],
}

#[repr(C, packed)]
struct NfqnlMsgPacketHdr {
    packet_id: u32,
    hardware_protocol: u16,
    hook: u8,
}
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}
// Callback invoked by libnetfilter_queue for each queued packet.
type NfqCallback = unsafe extern "C" fn(
    queue: *mut NfqQueueHandle,
    message: *mut Nfgenmsg,
    packet: *mut NfqData,
    data: *mut c_void,
) -> c_int;

const NF_DROP: c_uint = 0;
const NF_ACCEPT: c_uint = 1;
/// Whether the current packet needs an immediate or deferred NFQUEUE verdict.
enum CallbackVerdict {
    Immediate(c_uint),
    Tracked(c_uint, Option<ConnectionProposal>),
    Batch(c_uint, Vec<u32>, Option<ConnectionProposal>),
    Deferred,
}
const NFQNL_COPY_PACKET: c_uchar = 2;
const NFQ_MAX_PACKET_SIZE: c_uint = 65_575;
const NFQ_MAX_QUEUE_LENGTH: u32 = 4_096;
const SOL_SOCKET: c_int = 1;
const SO_RCVBUF: c_int = 8;
const SO_ERROR: c_int = 4;
const NFQ_SOCKET_RCVBUF: c_int = 4 * 1024 * 1024;

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;
const POLL_TIMEOUT_MS: c_int = 250;
// Packet-processing statistics shared with the NFQUEUE callback.
#[derive(Default)]
pub struct NfQueueStats {
    pub accepted: AtomicU64,
    pub dropped: AtomicU64,
    pub verdict_errors: AtomicU64,
    pub fatal_error: std::sync::atomic::AtomicBool,
    pub malformed: AtomicU64,
    pub unsupported: AtomicU64,
    pub rejected: AtomicU64,
    pub reject_decisions: AtomicU64,
    pub reject_errors: AtomicU64,
    pub callback_panics: AtomicU64,
    pub dns_detected: AtomicU64,
    pub dns_queries: AtomicU64,
    pub dns_responses: AtomicU64,
    pub ipv6_fragments_received: AtomicU64,
    pub ipv6_datagrams_completed: AtomicU64,
    pub ipv6_datagrams_rejected: AtomicU64,
    pub ipv6_rejection_reasons: [AtomicU64; 12],
}

impl NfQueueStats {
    fn record_ipv6_rejection(&self, error: &ReassemblyError) {
        let index = match error {
            ReassemblyError::InvalidPacket => 0,
            ReassemblyError::InvalidHeaderChecksum => 1,
            ReassemblyError::InvalidOptions => 2,
            ReassemblyError::InvalidFragment => 3,
            ReassemblyError::FragmentedNeighborDiscovery => 4,
            ReassemblyError::InconsistentHeader => 5,
            ReassemblyError::InconsistentEcn => 6,
            ReassemblyError::ConflictingFinalLength => 7,
            ReassemblyError::Overlap => 8,
            ReassemblyError::TooManyFragments => 9,
            ReassemblyError::ResourceLimit => 10,
        };
        self.ipv6_datagrams_rejected.fetch_add(1, Ordering::Relaxed);
        self.ipv6_rejection_reasons[index].fetch_add(1, Ordering::Relaxed);
    }
}

// Shared context passed to the NFQUEUE callback.
struct CallbackContext {
    policy: *const PolicyEngine,
    stats: NfQueueStats,
    sender: Option<crate::nfqueue::sender::RawIpv4Sender>,
    pending: std::sync::Mutex<crate::nfqueue::pending::PendingPacketStore>,
    flows: std::sync::Mutex<crate::dpi::flow::TcpFlowManager>,
    tracker: std::sync::Mutex<ConnectionTracker>,
    tracker_started_at: Instant,
    reassembler: std::sync::Mutex<crate::fragment_reassembly::FragmentReassembler>,
    fragment_pending: std::sync::Mutex<crate::nfqueue::fragment_pending::FragmentGroupPendingStore>,
}
// Owns the NFQUEUE resources and keeps callback data alive.
pub struct NfQueue<'a> {
    handle: *mut NfqHandle,
    queue: *mut NfqQueueHandle,
    context: Box<CallbackContext>,
    processing: std::sync::Mutex<()>,
    receive_buffer: std::sync::Mutex<Vec<u8>>,
    _policy: PhantomData<&'a PolicyEngine>,
}
impl<'a> NfQueue<'a> {
    pub fn new(policy: &'a PolicyEngine, queue_number: u16) -> Result<Self, String> {
        Self::new_internal(policy, queue_number, None)
    }

    pub fn new_with_sender(
        policy: &'a PolicyEngine,
        queue_number: u16,
        sender: RawIpv4Sender,
    ) -> Result<Self, String> {
        Self::new_internal(policy, queue_number, Some(sender))
    }

    fn new_internal(
        policy: &'a PolicyEngine,
        queue_number: u16,
        sender: Option<RawIpv4Sender>,
    ) -> Result<Self, String> {
        let handle = unsafe { nfq_open() };

        if handle.is_null() {
            return Err("Failed to open NFQUEUE handle".to_string());
        }

        let mut context = Box::new(CallbackContext {
            policy: policy as *const PolicyEngine,
            stats: NfQueueStats::default(),
            sender,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        });

        let context_ptr = (&mut *context as *mut CallbackContext).cast::<c_void>();

        let queue = unsafe {
            nfq_create_queue(
                handle,
                queue_number,
                Some(handle_packet_callback),
                context_ptr,
            )
        };

        if queue.is_null() {
            unsafe {
                nfq_close(handle);
            }
            return Err("Failed to create NFQUEUE queue".to_string());
        }

        let queue_result = unsafe { nfq_set_queue_maxlen(queue, NFQ_MAX_QUEUE_LENGTH) };

        if queue_result < 0 {
            let error = std::io::Error::last_os_error();
            unsafe {
                nfq_destroy_queue(queue);
                nfq_close(handle);
            }
            return Err(format!(
                "Failed to configure NFQUEUE maximum length: {error}"
            ));
        }

        let mode_result = unsafe { nfq_set_mode(queue, NFQNL_COPY_PACKET, NFQ_MAX_PACKET_SIZE) };

        if mode_result < 0 {
            unsafe {
                nfq_destroy_queue(queue);
                nfq_close(handle);
            }
            return Err("Failed to configure NFQUEUE packet copy mode".to_string());
        }

        let socket_fd = unsafe { nfq_fd(handle) };
        if socket_fd < 0 {
            unsafe {
                nfq_destroy_queue(queue);
                nfq_close(handle);
            }
            return Err("Failed to obtain NFQUEUE socket descriptor".to_string());
        }

        let effective_buffer = match configure_socket_receive_buffer(socket_fd) {
            Ok(size) => size,
            Err(error) => {
                unsafe {
                    nfq_destroy_queue(queue);
                    nfq_close(handle);
                }
                return Err(error);
            }
        };
        println!("SentinelX: NFQUEUE receive buffer: {effective_buffer} bytes");

        Ok(Self {
            handle,
            queue,
            context,
            processing: std::sync::Mutex::new(()),
            receive_buffer: std::sync::Mutex::new(std::iter::repeat_n(0u8, 131_072).collect()),
            _policy: PhantomData,
        })
    }
    /// Return the packet-processing statistics.
    pub fn stats(&self) -> &NfQueueStats {
        &self.context.stats
    }

    pub fn ipv6_pending_datagrams(&self) -> Result<usize, String> {
        self.context
            .reassembler
            .lock()
            .map(|reassembler| reassembler.ipv6_datagram_count())
            .map_err(|_| "IPv6 fragment reassembler lock is poisoned".to_string())
    }

    // Receive and process one NFQUEUE message.
    pub fn process_once(&self) -> Result<usize, String> {
        if self.context.stats.fatal_error.load(Ordering::Acquire) {
            return Err("NFQUEUE is in a fatal state; destroy and recreate the queue".to_string());
        }

        let _processing = self
            .processing
            .lock()
            .map_err(|_| "NFQUEUE processing lock is poisoned".to_string())?;

        self.process_once_locked()
    }

    // Caller must hold the processing mutex.
    fn process_once_locked(&self) -> Result<usize, String> {
        if self.context.stats.fatal_error.load(Ordering::Acquire) {
            return Err("NFQUEUE is in a fatal state; destroy and recreate the queue".to_string());
        }

        let socket_fd = unsafe { nfq_fd(self.handle) };

        if socket_fd < 0 {
            return Err("Failed to obtain NFQUEUE socket descriptor".to_string());
        }

        let mut buffer = self
            .receive_buffer
            .lock()
            .map_err(|_| "NFQUEUE receive buffer lock is poisoned".to_string())?;

        let received = loop {
            let result = unsafe {
                recv(
                    socket_fd,
                    buffer.as_mut_ptr().cast::<c_void>(),
                    buffer.len(),
                    0,
                )
            };

            if result >= 0 {
                break result;
            }

            let error = std::io::Error::last_os_error();

            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }

            return Err(format!("Failed to receive NFQUEUE message: {error}"));
        };

        if received == 0 {
            return Err("Received an empty NFQUEUE message".to_string());
        }

        let result = unsafe {
            nfq_handle_packet(
                self.handle,
                buffer.as_mut_ptr().cast::<c_char>(),
                received as c_int,
            )
        };

        if result < 0 {
            return Err("Failed to process NFQUEUE message".to_string());
        }

        Ok(received as usize)
    }
    /// Continuously process NFQUEUE messages until shutdown is requested.
    pub fn run_loop(&self, shutdown: &AtomicBool) -> Result<(), String> {
        if self.context.stats.fatal_error.load(Ordering::Acquire) {
            return Err("NFQUEUE is in a fatal state; destroy and recreate the queue".to_string());
        }

        let _processing = self
            .processing
            .lock()
            .map_err(|_| "NFQUEUE processing lock is poisoned".to_string())?;

        let socket_fd = unsafe { nfq_fd(self.handle) };

        if socket_fd < 0 {
            return Err("Failed to obtain NFQUEUE socket descriptor".to_string());
        }

        while !shutdown.load(Ordering::Relaxed) {
            let mut poll_fd = PollFd {
                fd: socket_fd,
                events: POLLIN,
                revents: 0,
            };

            let poll_result = unsafe { poll(&mut poll_fd, 1, POLL_TIMEOUT_MS) };

            if poll_result < 0 {
                let error = std::io::Error::last_os_error();

                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }

                return Err(format!("NFQUEUE socket polling failed: {error}"));
            }

            if poll_result == 0 {
                if !expire_pending_packets(self.queue, &self.context) {
                    self.context
                        .stats
                        .fatal_error
                        .store(true, Ordering::Release);
                    return Err("NFQUEUE periodic packet expiry failed; queue stopped".to_string());
                }

                continue;
            }

            let events = poll_fd.revents;

            if events & POLLIN != 0 {
                self.process_once_locked()?;
            }

            if events & POLLERR != 0 {
                let mut socket_error: c_int = 0;
                let mut length = std::mem::size_of::<c_int>() as u32;
                let result = unsafe {
                    getsockopt(
                        socket_fd,
                        SOL_SOCKET,
                        SO_ERROR,
                        (&mut socket_error as *mut c_int).cast(),
                        &mut length,
                    )
                };

                if result < 0 {
                    return Err(format!(
                        "Failed to read NFQUEUE socket error: {}",
                        std::io::Error::last_os_error()
                    ));
                }

                if socket_error != 0 {
                    return Err(format!(
                        "NFQUEUE socket error after processing readable data: {}",
                        std::io::Error::from_raw_os_error(socket_error)
                    ));
                }

                return Err(format!(
                    "NFQUEUE socket reported POLLERR without SO_ERROR (events: {events:#x})"
                ));
            }

            if events & (POLLHUP | POLLNVAL) != 0 {
                return Err(format!(
                    "NFQUEUE socket reported a fatal poll event: {events:#x}"
                ));
            }

            if events & POLLIN == 0 {
                return Err(format!(
                    "NFQUEUE socket reported an unexpected event: {events:#x}"
                ));
            }
        }

        Ok(())
    }
}
fn configure_socket_receive_buffer(socket: c_int) -> Result<c_int, String> {
    let requested = NFQ_SOCKET_RCVBUF;
    let set_result = unsafe {
        setsockopt(
            socket,
            SOL_SOCKET,
            SO_RCVBUF,
            (&requested as *const c_int).cast(),
            std::mem::size_of::<c_int>() as u32,
        )
    };
    if set_result < 0 {
        return Err(format!(
            "Failed to set NFQUEUE receive buffer: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut effective: c_int = 0;
    let mut length = std::mem::size_of::<c_int>() as u32;
    let get_result = unsafe {
        getsockopt(
            socket,
            SOL_SOCKET,
            SO_RCVBUF,
            (&mut effective as *mut c_int).cast(),
            &mut length,
        )
    };
    if get_result < 0 {
        return Err(format!(
            "Failed to read NFQUEUE receive buffer: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(effective)
}

unsafe fn get_packet_id(packet: *mut NfqData) -> Option<u32> {
    let header = unsafe { nfq_get_msg_packet_hdr(packet) };

    if header.is_null() {
        return None;
    }

    let packet_id = unsafe { std::ptr::addr_of!((*header).packet_id).read_unaligned() };

    Some(u32::from_be(packet_id))
}

unsafe fn get_fragment_ingress(
    packet: *mut NfqData,
) -> Option<crate::fragment_reassembly::FragmentIngress> {
    let header = unsafe { nfq_get_msg_packet_hdr(packet) };

    if header.is_null() {
        return None;
    }

    let hook = unsafe { std::ptr::addr_of!((*header).hook).read_unaligned() };

    Some(crate::fragment_reassembly::FragmentIngress {
        hook,
        input_ifindex: unsafe { nfq_get_indev(packet) },
        physical_input_ifindex: unsafe { nfq_get_physindev(packet) },
    })
}
#[link(name = "netfilter_queue")]
unsafe extern "C" {
    fn nfq_open() -> *mut NfqHandle;

    fn nfq_close(handle: *mut NfqHandle) -> c_int;

    fn nfq_create_queue(
        handle: *mut NfqHandle,
        queue_number: u16,
        callback: Option<NfqCallback>,
        data: *mut c_void,
    ) -> *mut NfqQueueHandle;

    fn nfq_destroy_queue(queue: *mut NfqQueueHandle) -> c_int;

    fn nfq_set_mode(queue: *mut NfqQueueHandle, mode: c_uchar, range: c_uint) -> c_int;

    fn nfq_set_queue_maxlen(queue: *mut NfqQueueHandle, queuelen: u32) -> c_int;

    fn nfq_fd(handle: *mut NfqHandle) -> c_int;

    fn nfq_handle_packet(handle: *mut NfqHandle, buffer: *mut c_char, length: c_int) -> c_int;

    fn nfq_get_msg_packet_hdr(packet: *mut NfqData) -> *mut NfqnlMsgPacketHdr;

    fn nfq_get_indev(packet: *mut NfqData) -> c_uint;

    fn nfq_get_physindev(packet: *mut NfqData) -> c_uint;

    fn nfq_get_payload(packet: *mut NfqData, payload: *mut *mut c_uchar) -> c_int;

    fn nfq_set_verdict(
        queue: *mut NfqQueueHandle,
        packet_id: c_uint,
        verdict: c_uint,
        data_length: c_uint,
        buffer: *const c_uchar,
    ) -> c_int;
}
#[link(name = "c")]
unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: usize, timeout: c_int) -> c_int;
    fn recv(socket: c_int, buffer: *mut c_void, length: usize, flags: c_int) -> isize;
    fn setsockopt(
        socket: c_int,
        level: c_int,
        option: c_int,
        value: *const c_void,
        length: u32,
    ) -> c_int;
    fn getsockopt(
        socket: c_int,
        level: c_int,
        option: c_int,
        value: *mut c_void,
        length: *mut u32,
    ) -> c_int;
}
/// Parse a queued packet using the existing IPv4 or IPv6 parser.
pub fn parse_queued_packet(packet: &[u8]) -> Result<PacketMetadata, PacketParseError> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => parse_ipv4_packet_metadata(packet),
        Some(6) => parse_ipv6_packet_metadata(packet),
        Some(_) => Err(PacketParseError::InvalidVersion),
        None => Err(PacketParseError::PacketTooShort),
    }
}
/// Evaluate packet metadata using the existing firewall policy engine.
pub fn evaluate_queued_packet(policy: &PolicyEngine, packet: &[u8]) -> c_uint {
    match parse_queued_packet(packet) {
        Ok(metadata) => match policy.evaluate(&metadata) {
            FirewallDecision::Allow => NF_ACCEPT,
            FirewallDecision::Deny | FirewallDecision::Reject => NF_DROP,
        },
        Err(_) => NF_DROP,
    }
}
// Inspect DNS traffic for statistics only. Never changes packet verdicts.
fn inspect_dns_packet(packet: &[u8], stats: &NfQueueStats) {
    let Ok(payload) = extract_application_payload(packet) else {
        return;
    };

    let metadata = identify_dns_application(&payload);

    if metadata.protocol != ApplicationProtocol::Dns {
        return;
    }

    let Some(message) = metadata.dns_message else {
        return;
    };

    stats.dns_detected.fetch_add(1, Ordering::Relaxed);

    match message.kind {
        DnsMessageKind::Query => {
            stats.dns_queries.fetch_add(1, Ordering::Relaxed);
        }
        DnsMessageKind::Response => {
            stats.dns_responses.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// Isolate DNS telemetry panics without changing the packet verdict.
fn inspect_dns_packet_safely_with<F>(stats: &NfQueueStats, inspect: F)
where
    F: FnOnce(),
{
    if catch_unwind(AssertUnwindSafe(inspect)).is_err() {
        stats.callback_panics.fetch_add(1, Ordering::Relaxed);
    }
}

// Record the outcome of a TCP reset transmission.
fn record_reject_transmission<F, E>(stats: &NfQueueStats, transmit: F)
where
    F: FnOnce() -> Result<(), E>,
{
    match transmit() {
        Ok(()) => {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            stats.reject_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// Generate and transmit a TCP reset for IPv4 TCP Reject decisions.
fn process_reject(context: &CallbackContext, payload: &[u8], metadata: &PacketMetadata) -> c_uint {
    context
        .stats
        .reject_decisions
        .fetch_add(1, Ordering::Relaxed);

    if metadata.protocol != Protocol::Tcp
        || !metadata.source_ip.is_ipv4()
        || !metadata.destination_ip.is_ipv4()
    {
        context.stats.reject_errors.fetch_add(1, Ordering::Relaxed);
        return NF_DROP;
    }

    match build_ipv4_tcp_reset(payload) {
        Ok(Some(reset_packet)) => match context.sender.as_ref() {
            Some(sender) => {
                record_reject_transmission(&context.stats, || sender.send_reset(&reset_packet));
            }
            None => {
                context.stats.reject_errors.fetch_add(1, Ordering::Relaxed);
            }
        },
        Ok(None) => {
            // An incoming TCP RST does not require another reset.
        }
        Err(_) => {
            context.stats.reject_errors.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Always drop the original packet for a Reject decision.
    NF_DROP
}
fn build_tcp_flow_key(metadata: &PacketMetadata) -> Option<TcpFlowKey> {
    if metadata.protocol != Protocol::Tcp {
        return None;
    }

    Some(TcpFlowKey {
        source_ip: metadata.source_ip,
        destination_ip: metadata.destination_ip,
        source_port: metadata.source_port?,
        destination_port: metadata.destination_port?,
    })
}
fn preview_application_tracker_packet(
    context: &CallbackContext,
    metadata: &PacketMetadata,
    packet_size: u64,
) -> bool {
    let timestamp = context.tracker_started_at.elapsed().as_secs();
    let mut tracker = match context.tracker.lock() {
        Ok(tracker) => tracker,
        Err(_) => return false,
    };

    tracker.expire_connections(timestamp);
    tracker
        .preview_packet(metadata, packet_size, timestamp)
        .is_some()
}

fn preview_application_handshake_packet(
    context: &CallbackContext,
    policy: &PolicyEngine,
    metadata: &PacketMetadata,
    packet_size: u64,
) -> Option<ConnectionProposal> {
    if metadata.protocol != Protocol::Tcp || metadata.tcp_payload_length != Some(0) {
        return None;
    }

    let flags = metadata.tcp_flags.as_ref()?;
    if flags.fin || flags.rst || (!flags.syn && !flags.ack) {
        return None;
    }

    if flags.syn && !flags.ack && !policy.has_matching_tcp_application_rule(metadata) {
        return None;
    }

    let timestamp = context.tracker_started_at.elapsed().as_secs();
    let mut tracker = context.tracker.lock().ok()?;
    tracker.expire_connections(timestamp);
    tracker.preview_packet(metadata, packet_size, timestamp)
}

fn evaluate_tracked_application_packet(
    context: &CallbackContext,
    policy: &PolicyEngine,
    payload: &[u8],
    metadata: &PacketMetadata,
    application: &ApplicationMetadata,
) -> CallbackVerdict {
    let timestamp = context.tracker_started_at.elapsed().as_secs();
    let mut tracker = match context.tracker.lock() {
        Ok(tracker) => tracker,
        Err(_) => return CallbackVerdict::Immediate(NF_DROP),
    };

    tracker.expire_connections(timestamp);

    let evaluation = policy.evaluate_with_application(metadata, Some(application));
    let existing = tracker.find_connection(metadata).is_some();
    let proposal = if (evaluation.matched_rule_id.is_none() && existing)
        || evaluation.decision == FirewallDecision::Allow
    {
        tracker.preview_packet(metadata, payload.len() as u64, timestamp)
    } else {
        None
    };

    let verdict = if evaluation.matched_rule_id.is_none() && existing {
        if proposal.is_some() {
            NF_ACCEPT
        } else {
            NF_DROP
        }
    } else {
        match evaluation.decision {
            FirewallDecision::Allow => {
                if proposal.is_some() {
                    NF_ACCEPT
                } else {
                    NF_DROP
                }
            }
            FirewallDecision::Deny => NF_DROP,
            FirewallDecision::Reject => process_reject(context, payload, metadata),
        }
    };

    if verdict == NF_ACCEPT {
        CallbackVerdict::Tracked(NF_ACCEPT, proposal)
    } else {
        CallbackVerdict::Immediate(verdict)
    }
}

fn evaluate_tracked_packet(
    context: &CallbackContext,
    policy: &PolicyEngine,
    payload: &[u8],
    metadata: &PacketMetadata,
) -> CallbackVerdict {
    let evaluation = policy.evaluate_with_details(metadata);
    let timestamp = context.tracker_started_at.elapsed().as_secs();

    let mut tracker = match context.tracker.lock() {
        Ok(tracker) => tracker,
        Err(_) => return CallbackVerdict::Immediate(NF_DROP),
    };

    tracker.expire_connections(timestamp);

    if evaluation.matched_rule_id.is_none() && tracker.find_connection(metadata).is_some() {
        return match tracker.preview_packet(metadata, payload.len() as u64, timestamp) {
            Some(proposal) => CallbackVerdict::Tracked(NF_ACCEPT, Some(proposal)),
            None => CallbackVerdict::Immediate(NF_DROP),
        };
    }

    let verdict = match evaluation.decision {
        FirewallDecision::Allow => NF_ACCEPT,
        FirewallDecision::Deny => NF_DROP,
        FirewallDecision::Reject => process_reject(context, payload, metadata),
    };

    if verdict != NF_ACCEPT {
        return CallbackVerdict::Immediate(verdict);
    }

    let proposal = tracker.preview_packet(metadata, payload.len() as u64, timestamp);
    CallbackVerdict::Tracked(NF_ACCEPT, proposal)
}

fn record_packet_verdict(stats: &NfQueueStats, verdict: c_uint, succeeded: bool) -> bool {
    if !succeeded {
        stats.verdict_errors.fetch_add(1, Ordering::Relaxed);
        stats.fatal_error.store(true, Ordering::Release);
        return false;
    }

    if verdict == NF_ACCEPT {
        stats.accepted.fetch_add(1, Ordering::Relaxed);
    } else {
        stats.dropped.fetch_add(1, Ordering::Relaxed);
    }

    true
}
fn apply_packet_verdict(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    packet_id: u32,
    verdict: c_uint,
) -> bool {
    let result = unsafe { nfq_set_verdict(queue, packet_id, verdict, 0, std::ptr::null()) };

    record_packet_verdict(&context.stats, verdict, result >= 0)
}

fn apply_packet_verdict_with_proposal(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    packet_id: u32,
    verdict: c_uint,
    proposal: Option<ConnectionProposal>,
) -> bool {
    apply_packet_verdict_with_proposal_using(context, packet_id, verdict, proposal, || unsafe {
        nfq_set_verdict(queue, packet_id, verdict, 0, std::ptr::null())
    })
}

fn apply_batch_packet_verdict_with_proposal(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    packet_ids: Vec<u32>,
    verdict: c_uint,
    proposal: Option<ConnectionProposal>,
) -> bool {
    apply_batch_packet_verdict_with_proposal_using(
        context,
        packet_ids,
        verdict,
        proposal,
        |packet_id, packet_verdict| unsafe {
            nfq_set_verdict(queue, packet_id, packet_verdict, 0, std::ptr::null())
        },
    )
}

fn apply_batch_packet_verdict_with_proposal_using<F>(
    context: &CallbackContext,
    packet_ids: Vec<u32>,
    verdict: c_uint,
    proposal: Option<ConnectionProposal>,
    mut submit_verdict: F,
) -> bool
where
    F: FnMut(u32, c_uint) -> c_int,
{
    if packet_ids.is_empty() {
        context.stats.fatal_error.store(true, Ordering::Release);
        return false;
    }

    let mut tracker = if verdict == NF_ACCEPT && proposal.is_some() {
        match context.tracker.lock() {
            Ok(tracker) => Some(tracker),
            Err(_) => {
                eprintln!(
                    "SentinelX: connection tracker lock poisoned before fragment batch verdict"
                );
                context.stats.fatal_error.store(true, Ordering::Release);
                return false;
            }
        }
    } else {
        None
    };

    for packet_id in packet_ids {
        let result = submit_verdict(packet_id, verdict);

        if std::env::var_os("SENTINELX_TRACE_IPV6_FRAGMENTS").is_some() {
            eprintln!("NFQUEUE-BATCH packet_id={packet_id} verdict={verdict} result={result}");
        }

        if !record_packet_verdict(&context.stats, verdict, result >= 0) {
            return false;
        }
    }

    if let (Some(mut tracker), Some(proposal)) = (tracker.take(), proposal)
        && !tracker.commit(proposal)
    {
        eprintln!("SentinelX: connection-tracker commit failed after accepted fragment batch");
        context.stats.fatal_error.store(true, Ordering::Release);
        return false;
    }

    true
}

fn apply_packet_verdict_with_proposal_using<F>(
    context: &CallbackContext,
    packet_id: u32,
    verdict: c_uint,
    proposal: Option<ConnectionProposal>,
    submit_verdict: F,
) -> bool
where
    F: FnOnce() -> c_int,
{
    if verdict == NF_ACCEPT
        && let Some(proposal) = proposal
    {
        let mut tracker = match context.tracker.lock() {
            Ok(tracker) => tracker,
            Err(_) => {
                eprintln!(
                    "SentinelX: connection tracker lock poisoned before packet {} verdict",
                    packet_id
                );
                context.stats.fatal_error.store(true, Ordering::Release);
                return false;
            }
        };

        let result = submit_verdict();
        if !record_packet_verdict(&context.stats, verdict, result >= 0) {
            return false;
        }

        if !tracker.commit(proposal) {
            eprintln!(
                "SentinelX: connection-tracker commit failed after accepted packet {}",
                packet_id
            );
            context.stats.fatal_error.store(true, Ordering::Release);
            return false;
        }

        return true;
    }

    let result = submit_verdict();
    record_packet_verdict(&context.stats, verdict, result >= 0)
}

fn release_pending_direction(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    policy: &PolicyEngine,
    connection_key: &TcpConnectionKey,
    flow_key: &TcpFlowKey,
    direction_metadata: &PacketMetadata,
    application: Option<&ApplicationMetadata>,
) -> bool {
    if !release_pending_direction_with(
        context,
        policy,
        connection_key,
        flow_key,
        application,
        |packet_id, verdict| apply_packet_verdict(queue, context, packet_id, verdict),
    ) {
        return false;
    }

    release_fragment_pending_direction(
        queue,
        context,
        policy,
        connection_key,
        direction_metadata,
        application,
    )
}

fn release_pending_direction_with<F>(
    context: &CallbackContext,
    policy: &PolicyEngine,
    connection_key: &TcpConnectionKey,
    flow_key: &TcpFlowKey,
    application: Option<&ApplicationMetadata>,
    mut apply_verdict: F,
) -> bool
where
    F: FnMut(u32, c_uint) -> bool,
{
    let pending_packets = {
        let mut pending = match context.pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        match pending.claim_direction_packets(connection_key, flow_key) {
            Some(packets) => packets,
            None => return false,
        }
    };

    let mut packets = pending_packets.into_iter();

    while let Some(packet) = packets.next() {
        let timestamp = context.tracker_started_at.elapsed().as_secs();

        let (verdict_applied, tracker_committed) = match context.tracker.lock() {
            Ok(mut tracker) => {
                tracker.expire_connections(timestamp);
                let evaluation = policy.evaluate_with_application(&packet.metadata, application);
                let existing = tracker.find_connection(&packet.metadata).is_some();

                let proposal = if (evaluation.matched_rule_id.is_none() && existing)
                    || evaluation.decision == FirewallDecision::Allow
                {
                    tracker.preview_packet(
                        &packet.metadata,
                        packet.original_packet.len() as u64,
                        timestamp,
                    )
                } else {
                    None
                };

                let verdict = if evaluation.matched_rule_id.is_none() && existing {
                    if proposal.is_some() {
                        NF_ACCEPT
                    } else {
                        NF_DROP
                    }
                } else {
                    match evaluation.decision {
                        FirewallDecision::Allow => NF_ACCEPT,
                        FirewallDecision::Deny => NF_DROP,
                        FirewallDecision::Reject => {
                            process_reject(context, &packet.original_packet, &packet.metadata)
                        }
                    }
                };

                if !apply_verdict(packet.packet_id, verdict) {
                    (false, false)
                } else if verdict == NF_ACCEPT {
                    let committed = match proposal {
                        Some(proposal) => {
                            let success = tracker.commit(proposal);
                            if !success {
                                eprintln!(
                                    "SentinelX: deferred connection commit failed for packet {}",
                                    packet.packet_id
                                );
                            }
                            success
                        }
                        None => true,
                    };
                    (true, committed)
                } else {
                    (true, true)
                }
            }
            Err(_) => (false, false),
        };

        let mut pending = match context.pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        let completed = if verdict_applied {
            pending
                .complete_claim(connection_key, packet.packet_id)
                .is_some()
        } else {
            pending.release_claim(packet.packet_id);
            false
        };

        if !completed || !tracker_committed {
            for remaining in packets {
                pending.release_claim(remaining.packet_id);
            }
            return false;
        }
    }

    true
}

fn release_fragment_pending_direction(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    policy: &PolicyEngine,
    connection_key: &TcpConnectionKey,
    direction_metadata: &PacketMetadata,
    application: Option<&ApplicationMetadata>,
) -> bool {
    release_fragment_pending_direction_with(
        context,
        policy,
        connection_key,
        direction_metadata,
        application,
        |packet_ids, verdict, proposal| {
            apply_batch_packet_verdict_with_proposal(queue, context, packet_ids, verdict, proposal)
        },
    )
}

fn release_fragment_pending_direction_with<F>(
    context: &CallbackContext,
    policy: &PolicyEngine,
    connection_key: &TcpConnectionKey,
    direction_metadata: &PacketMetadata,
    application: Option<&ApplicationMetadata>,
    mut apply_batch: F,
) -> bool
where
    F: FnMut(Vec<u32>, c_uint, Option<ConnectionProposal>) -> bool,
{
    let groups = {
        let mut pending = match context.fragment_pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        match pending.claim_direction(connection_key, direction_metadata) {
            Some(groups) => groups,
            None => return false,
        }
    };

    for group in groups {
        let timestamp = context.tracker_started_at.elapsed().as_secs();

        let (verdict, proposal) = {
            let mut tracker = match context.tracker.lock() {
                Ok(tracker) => tracker,
                Err(_) => {
                    if let Ok(mut pending) = context.fragment_pending.lock() {
                        pending.release_claim(group.group_id);
                    }
                    return false;
                }
            };

            tracker.expire_connections(timestamp);

            let evaluation = policy.evaluate_with_application(&group.metadata, application);
            let existing = tracker.find_connection(&group.metadata).is_some();

            let proposal = if (evaluation.matched_rule_id.is_none() && existing)
                || evaluation.decision == FirewallDecision::Allow
            {
                tracker.preview_packet(
                    &group.metadata,
                    group.original_packet.len() as u64,
                    timestamp,
                )
            } else {
                None
            };

            let verdict = if evaluation.matched_rule_id.is_none() && existing {
                if proposal.is_some() {
                    NF_ACCEPT
                } else {
                    NF_DROP
                }
            } else {
                match evaluation.decision {
                    FirewallDecision::Allow => NF_ACCEPT,
                    FirewallDecision::Deny => NF_DROP,
                    FirewallDecision::Reject => {
                        process_reject(context, &group.original_packet, &group.metadata)
                    }
                }
            };

            (verdict, proposal)
        };

        if !apply_batch(group.packet_ids.clone(), verdict, proposal) {
            if let Ok(mut pending) = context.fragment_pending.lock() {
                pending.release_claim(group.group_id);
            }
            return false;
        }

        let mut pending = match context.fragment_pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        if pending
            .complete_claim(connection_key, group.group_id)
            .is_none()
        {
            context.stats.fatal_error.store(true, Ordering::Release);
            return false;
        }
    }

    true
}

fn drop_pending_direction(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    connection_key: &TcpConnectionKey,
    flow_key: &TcpFlowKey,
    direction_metadata: &PacketMetadata,
) -> bool {
    let success =
        drop_pending_direction_with(context, connection_key, flow_key, |packet_id| {
            apply_packet_verdict(queue, context, packet_id, NF_DROP)
        }) && drop_fragment_pending_direction(queue, context, connection_key, direction_metadata);

    if !success {
        context.stats.fatal_error.store(true, Ordering::Release);
    }

    success
}

fn drop_fragment_pending_direction(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    connection_key: &TcpConnectionKey,
    direction_metadata: &PacketMetadata,
) -> bool {
    let groups = {
        let mut pending = match context.fragment_pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        match pending.claim_direction(connection_key, direction_metadata) {
            Some(groups) => groups,
            None => return false,
        }
    };

    for group in groups {
        if !apply_batch_packet_verdict_with_proposal(
            queue,
            context,
            group.packet_ids.clone(),
            NF_DROP,
            None,
        ) {
            if let Ok(mut pending) = context.fragment_pending.lock() {
                pending.release_claim(group.group_id);
            }
            return false;
        }

        let mut pending = match context.fragment_pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        if pending
            .complete_claim(connection_key, group.group_id)
            .is_none()
        {
            context.stats.fatal_error.store(true, Ordering::Release);
            return false;
        }
    }

    true
}

fn drop_pending_direction_with<F>(
    context: &CallbackContext,
    connection_key: &TcpConnectionKey,
    flow_key: &TcpFlowKey,
    mut apply_verdict: F,
) -> bool
where
    F: FnMut(u32) -> bool,
{
    let pending_packets = {
        let mut pending = match context.pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        match pending.claim_direction_packets(connection_key, flow_key) {
            Some(packets) => packets,
            None => return false,
        }
    };

    let mut success = true;

    for packet in pending_packets {
        let verdict_applied = apply_verdict(packet.packet_id);
        let mut pending = match context.pending.lock() {
            Ok(pending) => pending,
            Err(_) => {
                success = false;
                continue;
            }
        };

        if verdict_applied {
            if pending
                .complete_claim(connection_key, packet.packet_id)
                .is_none()
            {
                success = false;
            }
        } else {
            pending.release_claim(packet.packet_id);
            success = false;
        }
    }

    success
}

fn expire_pending_packets(queue: *mut NfqQueueHandle, context: &CallbackContext) -> bool {
    let now = Instant::now();

    let success = expire_pending_packets_with(context, now, |packet_id| {
        apply_packet_verdict(queue, context, packet_id, NF_DROP)
    }) && expire_fragment_pending_packets(queue, context, now)
        && expire_reassembly_packets(queue, context, now);

    if !success {
        context.stats.fatal_error.store(true, Ordering::Release);
    }

    success
}

fn expire_reassembly_packets(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    now: Instant,
) -> bool {
    expire_reassembly_packets_with(context, now, |packet_ids| {
        apply_batch_packet_verdict_with_proposal(queue, context, packet_ids, NF_DROP, None)
    })
}

fn expire_reassembly_packets_with<F>(
    context: &CallbackContext,
    now: Instant,
    mut apply_verdict: F,
) -> bool
where
    F: FnMut(Vec<u32>) -> bool,
{
    let expired_groups = {
        let mut reassembler = match context.reassembler.lock() {
            Ok(reassembler) => reassembler,
            Err(_) => {
                context.stats.fatal_error.store(true, Ordering::Release);
                return false;
            }
        };

        reassembler.expire_with_ipv6_count(now)
    };

    let (expired_groups, expired_ipv6_count) = expired_groups;
    if expired_ipv6_count > 0 {
        context
            .stats
            .ipv6_datagrams_rejected
            .fetch_add(expired_ipv6_count as u64, Ordering::Relaxed);
        context.stats.ipv6_rejection_reasons[11]
            .fetch_add(expired_ipv6_count as u64, Ordering::Relaxed);
    }

    for packet_ids in expired_groups {
        if !apply_verdict(packet_ids) {
            context.stats.fatal_error.store(true, Ordering::Release);
            return false;
        }
    }

    true
}

fn expire_fragment_pending_packets(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    now: Instant,
) -> bool {
    expire_fragment_pending_packets_with(context, now, |packet_ids| {
        apply_batch_packet_verdict_with_proposal(queue, context, packet_ids, NF_DROP, None)
    })
}

fn expire_fragment_pending_packets_with<F>(
    context: &CallbackContext,
    now: Instant,
    mut apply_verdict: F,
) -> bool
where
    F: FnMut(Vec<u32>) -> bool,
{
    let expired_groups = {
        let mut pending = match context.fragment_pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        pending.claim_expired(now)
    };

    for (connection_key, group) in expired_groups {
        if !apply_verdict(group.packet_ids.clone()) {
            if let Ok(mut pending) = context.fragment_pending.lock() {
                pending.release_claim(group.group_id);
            }
            return false;
        }

        let mut pending = match context.fragment_pending.lock() {
            Ok(pending) => pending,
            Err(_) => {
                context.stats.fatal_error.store(true, Ordering::Release);
                return false;
            }
        };

        if pending
            .complete_claim(&connection_key, group.group_id)
            .is_none()
        {
            context.stats.fatal_error.store(true, Ordering::Release);
            return false;
        }
    }

    true
}

fn expire_pending_packets_with<F>(
    context: &CallbackContext,
    now: Instant,
    mut apply_verdict: F,
) -> bool
where
    F: FnMut(u32) -> bool,
{
    let expired_packets = {
        let mut pending = match context.pending.lock() {
            Ok(pending) => pending,
            Err(_) => return false,
        };

        pending.claim_expired_packets(now)
    };

    let mut success = true;

    for (connection_key, packet) in expired_packets {
        let verdict_applied = apply_verdict(packet.packet_id);
        let mut pending = match context.pending.lock() {
            Ok(pending) => pending,
            Err(_) => {
                success = false;
                continue;
            }
        };

        if verdict_applied {
            if pending
                .complete_claim(&connection_key, packet.packet_id)
                .is_none()
            {
                success = false;
            }
        } else {
            pending.release_claim(packet.packet_id);
            success = false;
        }
    }

    success
}

fn inspect_tcp_application_packet(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    policy: &PolicyEngine,
    packet_id: u32,
    payload: &[u8],
    metadata: &PacketMetadata,
) -> CallbackVerdict {
    let flow_key = match build_tcp_flow_key(metadata) {
        Some(key) => key,
        None => return CallbackVerdict::Immediate(NF_DROP),
    };

    let segment = match extract_tcp_segment(payload) {
        Ok(segment) => segment,
        Err(_) => {
            context.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return CallbackVerdict::Immediate(NF_DROP);
        }
    };

    if let Some(proposal) =
        preview_application_handshake_packet(context, policy, metadata, payload.len() as u64)
    {
        return CallbackVerdict::Tracked(NF_ACCEPT, Some(proposal));
    }

    if !preview_application_tracker_packet(context, metadata, payload.len() as u64) {
        return CallbackVerdict::Immediate(NF_DROP);
    }

    let update = {
        let mut flows = match context.flows.lock() {
            Ok(flows) => flows,
            Err(_) => return CallbackVerdict::Immediate(NF_DROP),
        };

        flows.process_segment(flow_key.clone(), &segment)
    };

    let update = match update {
        Ok(update) => update,
        Err(_) => {
            let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
            drop_pending_direction(queue, context, &connection_key, &flow_key, metadata);
            return CallbackVerdict::Immediate(NF_DROP);
        }
    };

    let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

    if update.metadata.protocol == ApplicationProtocol::Unknown {
        if update.closed {
            drop_pending_direction(queue, context, &connection_key, &flow_key, metadata);
            return CallbackVerdict::Immediate(NF_DROP);
        }

        let pending_packet = PendingPacket {
            packet_id,
            metadata: metadata.clone(),
            original_packet: payload.to_vec(),
            queued_at: Instant::now(),
        };

        let insert_result = match context.pending.lock() {
            Ok(mut pending) => pending.insert(connection_key.clone(), pending_packet),
            Err(_) => return CallbackVerdict::Immediate(NF_DROP),
        };

        return match insert_result {
            Ok(()) => CallbackVerdict::Deferred,
            Err((_error, _packet)) => {
                drop_pending_direction(queue, context, &connection_key, &flow_key, metadata);
                CallbackVerdict::Immediate(NF_DROP)
            }
        };
    }

    if !release_pending_direction(
        queue,
        context,
        policy,
        &connection_key,
        &flow_key,
        metadata,
        Some(&update.metadata),
    ) {
        return CallbackVerdict::Immediate(NF_DROP);
    }

    evaluate_tracked_application_packet(context, policy, payload, metadata, &update.metadata)
}

fn inspect_reassembled_tcp_application_packet(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    policy: &PolicyEngine,
    packet_ids: Vec<u32>,
    payload: &[u8],
    metadata: &PacketMetadata,
) -> CallbackVerdict {
    if packet_ids.is_empty() {
        return CallbackVerdict::Immediate(NF_DROP);
    }

    let flow_key = match build_tcp_flow_key(metadata) {
        Some(key) => key,
        None => return CallbackVerdict::Batch(NF_DROP, packet_ids, None),
    };

    let segment = match extract_tcp_segment(payload) {
        Ok(segment) => segment,
        Err(_) => {
            context.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return CallbackVerdict::Batch(NF_DROP, packet_ids, None);
        }
    };

    if let Some(proposal) =
        preview_application_handshake_packet(context, policy, metadata, payload.len() as u64)
    {
        return CallbackVerdict::Batch(NF_ACCEPT, packet_ids, Some(proposal));
    }

    if !preview_application_tracker_packet(context, metadata, payload.len() as u64) {
        return CallbackVerdict::Batch(NF_DROP, packet_ids, None);
    }

    let update = {
        let mut flows = match context.flows.lock() {
            Ok(flows) => flows,
            Err(_) => return CallbackVerdict::Batch(NF_DROP, packet_ids, None),
        };

        flows.process_segment(flow_key.clone(), &segment)
    };

    let update = match update {
        Ok(update) => update,
        Err(_) => {
            let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
            drop_pending_direction(queue, context, &connection_key, &flow_key, metadata);
            return CallbackVerdict::Batch(NF_DROP, packet_ids, None);
        }
    };

    let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

    if update.metadata.protocol == ApplicationProtocol::Unknown {
        if update.closed {
            drop_pending_direction(queue, context, &connection_key, &flow_key, metadata);
            return CallbackVerdict::Batch(NF_DROP, packet_ids, None);
        }

        let group_id = packet_ids[0];
        let group = crate::nfqueue::fragment_pending::FragmentGroup {
            group_id,
            packet_ids,
            metadata: metadata.clone(),
            original_packet: payload.to_vec(),
            queued_at: Instant::now(),
        };
        let fallback_ids = group.packet_ids.clone();

        let insert_result = match context.fragment_pending.lock() {
            Ok(mut pending) => pending.insert(connection_key.clone(), group),
            Err(_) => return CallbackVerdict::Batch(NF_DROP, fallback_ids, None),
        };

        return match insert_result {
            Ok(()) => CallbackVerdict::Deferred,
            Err((_error, rejected_group)) => {
                let rejected_ids = rejected_group.packet_ids.clone();
                drop_pending_direction(queue, context, &connection_key, &flow_key, metadata);
                CallbackVerdict::Batch(NF_DROP, rejected_ids, None)
            }
        };
    }

    if !release_pending_direction(
        queue,
        context,
        policy,
        &connection_key,
        &flow_key,
        metadata,
        Some(&update.metadata),
    ) {
        return CallbackVerdict::Batch(NF_DROP, packet_ids, None);
    }

    match evaluate_tracked_application_packet(context, policy, payload, metadata, &update.metadata)
    {
        CallbackVerdict::Tracked(verdict, proposal) => {
            CallbackVerdict::Batch(verdict, packet_ids, proposal)
        }
        CallbackVerdict::Immediate(verdict) => CallbackVerdict::Batch(verdict, packet_ids, None),
        CallbackVerdict::Deferred | CallbackVerdict::Batch(_, _, _) => {
            CallbackVerdict::Batch(NF_DROP, packet_ids, None)
        }
    }
}

fn process_fragment_packet(
    queue: *mut NfqQueueHandle,
    context: &CallbackContext,
    policy: &PolicyEngine,
    packet_id: u32,
    payload: &[u8],
    ingress: crate::fragment_reassembly::FragmentIngress,
) -> Option<CallbackVerdict> {
    let is_ipv4_fragment = payload.len() >= 20
        && payload[0] >> 4 == 4
        && u16::from_be_bytes([payload[6], payload[7]]) & 0x3fff != 0;

    let is_ipv6_fragment = payload.first().is_some_and(|byte| byte >> 4 == 6)
        && (matches!(
            parse_ipv6_payload(payload),
            Err(PacketParseError::FragmentedPacket)
        ) || matches!(
            ipv6_fragment_candidate(payload, ingress),
            Ipv6FragmentIdentity::Identified(_, _)
        ));

    if !is_ipv4_fragment && !is_ipv6_fragment {
        return None;
    }

    let now = Instant::now();

    let result = {
        let mut reassembler = match context.reassembler.lock() {
            Ok(reassembler) => reassembler,
            Err(_) => {
                context.stats.fatal_error.store(true, Ordering::Release);
                return Some(CallbackVerdict::Immediate(NF_DROP));
            }
        };

        if is_ipv4_fragment {
            reassembler.insert_ipv4(payload, packet_id, ingress, now)
        } else {
            reassembler.insert_ipv6(payload, packet_id, ingress, now)
        }
    };

    if is_ipv6_fragment {
        context
            .stats
            .ipv6_fragments_received
            .fetch_add(1, Ordering::Relaxed);
        match &result {
            crate::fragment_reassembly::ReassemblyResult::Pending => {}
            crate::fragment_reassembly::ReassemblyResult::Complete { .. } => {
                context
                    .stats
                    .ipv6_datagrams_completed
                    .fetch_add(1, Ordering::Relaxed);
            }
            crate::fragment_reassembly::ReassemblyResult::Rejected { error, .. } => {
                context.stats.record_ipv6_rejection(error);
            }
        }
    }

    if is_ipv6_fragment && std::env::var_os("SENTINELX_TRACE_IPV6_FRAGMENTS").is_some() {
        match &result {
            crate::fragment_reassembly::ReassemblyResult::Pending => {
                eprintln!(
                    "IPv6-FRAG packet_id={packet_id} src={:02x?} dst={:02x?} length={} outcome=pending",
                    &payload[8..24],
                    &payload[24..40],
                    payload.len()
                );
            }
            crate::fragment_reassembly::ReassemblyResult::Complete { packet_ids, packet } => {
                eprintln!(
                    "IPv6-FRAG packet_id={packet_id} outcome=complete ids={packet_ids:?} reconstructed_length={}",
                    packet.len()
                );
            }
            crate::fragment_reassembly::ReassemblyResult::Rejected { packet_ids, error } => {
                eprintln!(
                    "IPv6-FRAG packet_id={packet_id} outcome=rejected ids={packet_ids:?} error={error:?}"
                );
            }
        }
    }

    match result {
        crate::fragment_reassembly::ReassemblyResult::Pending => Some(CallbackVerdict::Deferred),

        crate::fragment_reassembly::ReassemblyResult::Rejected {
            packet_ids,
            error: _,
        } => {
            if packet_ids.is_empty() {
                return Some(CallbackVerdict::Immediate(NF_DROP));
            }

            Some(CallbackVerdict::Batch(NF_DROP, packet_ids, None))
        }

        crate::fragment_reassembly::ReassemblyResult::Complete {
            packet_ids,
            packet: reconstructed,
        } => {
            if packet_ids.is_empty() {
                context.stats.fatal_error.store(true, Ordering::Release);
                return Some(CallbackVerdict::Immediate(NF_DROP));
            }

            let metadata = match parse_queued_packet(&reconstructed) {
                Ok(metadata) => metadata,
                Err(PacketParseError::UnsupportedProtocol(_)) => {
                    context.stats.unsupported.fetch_add(1, Ordering::Relaxed);
                    return Some(CallbackVerdict::Batch(NF_DROP, packet_ids, None));
                }
                Err(_) => {
                    context.stats.malformed.fetch_add(1, Ordering::Relaxed);
                    return Some(CallbackVerdict::Batch(NF_DROP, packet_ids, None));
                }
            };

            inspect_dns_packet_safely_with(&context.stats, || {
                inspect_dns_packet(&reconstructed, &context.stats);
            });

            if policy.has_matching_tcp_application_rule(&metadata) {
                Some(inspect_reassembled_tcp_application_packet(
                    queue,
                    context,
                    policy,
                    packet_ids,
                    &reconstructed,
                    &metadata,
                ))
            } else {
                Some(
                    match evaluate_tracked_packet(context, policy, &reconstructed, &metadata) {
                        CallbackVerdict::Tracked(verdict, proposal) => {
                            CallbackVerdict::Batch(verdict, packet_ids, proposal)
                        }
                        CallbackVerdict::Immediate(verdict) => {
                            CallbackVerdict::Batch(verdict, packet_ids, None)
                        }
                        CallbackVerdict::Deferred | CallbackVerdict::Batch(_, _, _) => {
                            CallbackVerdict::Batch(NF_DROP, packet_ids, None)
                        }
                    },
                )
            }
        }
    }
}

unsafe extern "C" fn handle_packet_callback(
    queue: *mut NfqQueueHandle,
    _message: *mut Nfgenmsg,
    packet: *mut NfqData,
    data: *mut c_void,
) -> c_int {
    if queue.is_null() || packet.is_null() {
        return -1;
    }

    let packet_id = match unsafe { get_packet_id(packet) } {
        Some(id) => id,
        None => return -1,
    };

    let result = catch_unwind(AssertUnwindSafe(|| {
        if data.is_null() {
            return CallbackVerdict::Immediate(NF_DROP);
        }

        let context = unsafe { &*(data as *const CallbackContext) };

        if context.policy.is_null() {
            return CallbackVerdict::Immediate(NF_DROP);
        }
        if !expire_pending_packets(queue, context) {
            return CallbackVerdict::Immediate(NF_DROP);
        }
        match context.flows.lock() {
            Ok(mut flows) => {
                flows.expire_idle_flows(DEFAULT_FLOW_IDLE_TIMEOUT);
            }
            Err(_) => return CallbackVerdict::Immediate(NF_DROP),
        }
        let mut payload_ptr: *mut c_uchar = std::ptr::null_mut();

        let payload_length = unsafe { nfq_get_payload(packet, &mut payload_ptr) };

        if payload_length <= 0
            || payload_length as c_uint > NFQ_MAX_PACKET_SIZE
            || payload_ptr.is_null()
        {
            context.stats.malformed.fetch_add(1, Ordering::Relaxed);
            return CallbackVerdict::Immediate(NF_DROP);
        }

        let payload = unsafe { std::slice::from_raw_parts(payload_ptr, payload_length as usize) };

        let policy = unsafe { &*context.policy };

        let is_ipv4_fragment = payload.len() >= 20
            && payload[0] >> 4 == 4
            && u16::from_be_bytes([payload[6], payload[7]]) & 0x3fff != 0;

        if is_ipv4_fragment || payload.first().is_some_and(|byte| byte >> 4 == 6) {
            let ingress = match unsafe { get_fragment_ingress(packet) } {
                Some(ingress) => ingress,
                None => {
                    context.stats.malformed.fetch_add(1, Ordering::Relaxed);
                    return CallbackVerdict::Immediate(NF_DROP);
                }
            };

            let is_ipv6_fragment = payload.first().is_some_and(|byte| byte >> 4 == 6)
                && (matches!(
                    parse_ipv6_payload(payload),
                    Err(PacketParseError::FragmentedPacket)
                ) || matches!(
                    ipv6_fragment_candidate(payload, ingress),
                    Ipv6FragmentIdentity::Identified(_, _)
                ));

            if is_ipv4_fragment || is_ipv6_fragment {
                return process_fragment_packet(
                    queue, context, policy, packet_id, payload, ingress,
                )
                .unwrap_or(CallbackVerdict::Immediate(NF_DROP));
            }
        }

        match parse_queued_packet(payload) {
            Ok(metadata) => {
                inspect_dns_packet_safely_with(&context.stats, || {
                    inspect_dns_packet(payload, &context.stats);
                });

                if policy.has_matching_tcp_application_rule(&metadata) {
                    inspect_tcp_application_packet(
                        queue, context, policy, packet_id, payload, &metadata,
                    )
                } else {
                    evaluate_tracked_packet(context, policy, payload, &metadata)
                }
            }
            Err(PacketParseError::UnsupportedProtocol(_)) => {
                context.stats.unsupported.fetch_add(1, Ordering::Relaxed);
                CallbackVerdict::Immediate(NF_DROP)
            }
            Err(_) => {
                context.stats.malformed.fetch_add(1, Ordering::Relaxed);
                CallbackVerdict::Immediate(NF_DROP)
            }
        }
    }));

    let callback_verdict = match result {
        Ok(verdict) => verdict,
        Err(_) => {
            if !data.is_null() {
                let context = unsafe { &*(data as *const CallbackContext) };
                context
                    .stats
                    .callback_panics
                    .fetch_add(1, Ordering::Relaxed);
            }

            CallbackVerdict::Immediate(NF_DROP)
        }
    };

    if !data.is_null() {
        let context = unsafe { &*(data as *const CallbackContext) };
        if context.stats.fatal_error.load(Ordering::Acquire) {
            return -1;
        }
    }

    match callback_verdict {
        CallbackVerdict::Deferred => 0,

        CallbackVerdict::Immediate(verdict) => {
            if data.is_null() {
                let result =
                    unsafe { nfq_set_verdict(queue, packet_id, verdict, 0, std::ptr::null()) };

                return if result < 0 { -1 } else { 0 };
            }

            let context = unsafe { &*(data as *const CallbackContext) };

            if apply_packet_verdict(queue, context, packet_id, verdict) {
                0
            } else {
                -1
            }
        }
        CallbackVerdict::Tracked(verdict, proposal) => {
            if data.is_null() {
                return -1;
            }

            let context = unsafe { &*(data as *const CallbackContext) };

            if apply_packet_verdict_with_proposal(queue, context, packet_id, verdict, proposal) {
                0
            } else {
                -1
            }
        }
        CallbackVerdict::Batch(verdict, packet_ids, proposal) => {
            if std::env::var_os("SENTINELX_TRACE_IPV6_FRAGMENTS").is_some() {
                eprintln!("NFQUEUE-DISPATCH batch verdict={verdict} packet_ids={packet_ids:?}");
            }

            if data.is_null() {
                return -1;
            }

            let context = unsafe { &*(data as *const CallbackContext) };

            if apply_batch_packet_verdict_with_proposal(
                queue, context, packet_ids, verdict, proposal,
            ) {
                0
            } else {
                -1
            }
        }
    }
}
// Process each packet received by...
impl Drop for NfQueue<'_> {
    fn drop(&mut self) {
        // Keep callback context alive until the queue is destroyed.
        let _keep_context_alive = &self.context;

        if !self.queue.is_null() {
            let result = unsafe { nfq_destroy_queue(self.queue) };
            if result < 0 {
                eprintln!(
                    "SentinelX: Failed to destroy NFQUEUE: {}",
                    std::io::Error::last_os_error()
                );
            }
            self.queue = std::ptr::null_mut();
        }

        if !self.handle.is_null() {
            let result = unsafe { nfq_close(self.handle) };
            if result < 0 {
                eprintln!(
                    "SentinelX: Failed to close NFQUEUE handle: {}",
                    std::io::Error::last_os_error()
                );
            }
            self.handle = std::ptr::null_mut();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::dpi::application::ApplicationProtocol;
    use crate::dpi::http::HttpMessageKind;
    use crate::packet::Protocol;
    use crate::rules::{FirewallAction, FirewallRule};
    use std::net::IpAddr;

    fn fragment_test_context() -> CallbackContext {
        CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        }
    }

    fn fragment_test_ingress() -> crate::fragment_reassembly::FragmentIngress {
        crate::fragment_reassembly::FragmentIngress {
            hook: 1,
            input_ifindex: 9,
            physical_input_ifindex: 0,
        }
    }

    fn fragment_test_policy(destination_ip: &str) -> PolicyEngine {
        let mut policy = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            1,
            "Allow fragmented HTTPS".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.destination_ip = Some(destination_ip.parse::<IpAddr>().unwrap());
        policy.add_rule(rule).unwrap();
        policy
    }

    fn update_test_ipv4_checksum(packet: &mut [u8]) {
        packet[10] = 0;
        packet[11] = 0;

        let mut sum = 0u32;
        for chunk in packet[..20].as_chunks::<2>().0 {
            sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }

        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }

        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    }

    fn valid_ipv4_tcp_fragments() -> (Vec<u8>, Vec<u8>) {
        let original = valid_ipv4_packet();

        let mut first = original[..20].to_vec();
        first.extend_from_slice(&original[20..36]);
        first[2..4].copy_from_slice(&(36u16).to_be_bytes());
        first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        update_test_ipv4_checksum(&mut first);

        let mut second = original[..20].to_vec();
        second.extend_from_slice(&original[36..40]);
        second[2..4].copy_from_slice(&(24u16).to_be_bytes());
        second[6..8].copy_from_slice(&2u16.to_be_bytes());
        update_test_ipv4_checksum(&mut second);

        (first, second)
    }

    fn valid_ipv6_tcp_fragments() -> (Vec<u8>, Vec<u8>) {
        let original = valid_ipv6_packet();

        let mut first = original[..40].to_vec();
        first[6] = 44;
        first[4..6].copy_from_slice(&(32u16).to_be_bytes());
        first.extend_from_slice(&[6, 0, 0, 1, 0x12, 0x34, 0x56, 0x78]);
        first.extend_from_slice(&original[40..64]);

        let mut second = original[..40].to_vec();
        second[6] = 44;
        second[4..6].copy_from_slice(&(12u16).to_be_bytes());
        second.extend_from_slice(&[6, 0, 0, 24, 0x12, 0x34, 0x56, 0x78]);
        second.extend_from_slice(&original[64..68]);

        (first, second)
    }

    #[test]
    fn drops_all_ipv4_packet_ids_when_reassembly_rejects_overlap() {
        let context = fragment_test_context();
        let policy = fragment_test_policy("192.168.1.20");
        let ingress = fragment_test_ingress();
        let (first, _) = valid_ipv4_tcp_fragments();

        let mut overlapping = first.clone();
        overlapping[6..8].copy_from_slice(&1u16.to_be_bytes());
        update_test_ipv4_checksum(&mut overlapping);

        assert!(matches!(
            process_fragment_packet(
                std::ptr::null_mut(),
                &context,
                &policy,
                701,
                &first,
                ingress,
            ),
            Some(CallbackVerdict::Deferred)
        ));

        match process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            702,
            &overlapping,
            ingress,
        )
        .unwrap()
        {
            CallbackVerdict::Batch(verdict, packet_ids, _) => {
                assert_eq!(verdict, NF_DROP);
                assert_eq!(packet_ids, vec![701, 702]);
            }
            _ => panic!("expected a drop batch for overlapping IPv4 fragments"),
        }

        let reassembler = context.reassembler.lock().unwrap();
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn drops_all_ipv6_packet_ids_when_reassembly_rejects_overlap() {
        let context = fragment_test_context();
        let policy = fragment_test_policy("2001:db8::2");
        let ingress = fragment_test_ingress();
        let (first, _) = valid_ipv6_tcp_fragments();

        let mut overlapping = first.clone();
        overlapping[42..44].copy_from_slice(&8u16.to_be_bytes());

        assert!(matches!(
            process_fragment_packet(
                std::ptr::null_mut(),
                &context,
                &policy,
                801,
                &first,
                ingress,
            ),
            Some(CallbackVerdict::Deferred)
        ));

        match process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            802,
            &overlapping,
            ingress,
        )
        .unwrap()
        {
            CallbackVerdict::Batch(verdict, packet_ids, _) => {
                assert_eq!(verdict, NF_DROP);
                assert_eq!(packet_ids, vec![801, 802]);
            }
            _ => panic!("expected a drop batch for overlapping IPv6 fragments"),
        }

        let reassembler = context.reassembler.lock().unwrap();
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn malformed_ipv6_extension_before_fragment_purges_cached_datagram() {
        let context = fragment_test_context();
        let policy = fragment_test_policy("2001:db8::2");
        let ingress = fragment_test_ingress();
        let (first, second) = valid_ipv6_tcp_fragments();

        assert!(matches!(
            process_fragment_packet(
                std::ptr::null_mut(),
                &context,
                &policy,
                821,
                &first,
                ingress,
            ),
            Some(CallbackVerdict::Deferred)
        ));

        let mut malformed_second = second[..40].to_vec();
        malformed_second[6] = 60;
        malformed_second[4..6].copy_from_slice(&(20u16).to_be_bytes());
        malformed_second.extend_from_slice(&[44, 0, 0x80, 0, 0, 0, 0, 0]);
        malformed_second.extend_from_slice(&second[40..]);

        match process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            822,
            &malformed_second,
            ingress,
        )
        .unwrap()
        {
            CallbackVerdict::Batch(verdict, packet_ids, _) => {
                assert_eq!(verdict, NF_DROP);
                assert_eq!(packet_ids, vec![821, 822]);
            }
            _ => panic!("expected a drop batch for malformed IPv6 extension header"),
        }

        let reassembler = context.reassembler.lock().unwrap();
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn accepts_all_ipv6_packet_ids_after_successful_reassembly() {
        let context = fragment_test_context();
        let policy = fragment_test_policy("2001:db8::2");
        let ingress = fragment_test_ingress();
        let (first, second) = valid_ipv6_tcp_fragments();

        assert!(matches!(
            process_fragment_packet(
                std::ptr::null_mut(),
                &context,
                &policy,
                811,
                &first,
                ingress,
            ),
            Some(CallbackVerdict::Deferred)
        ));

        match process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            812,
            &second,
            ingress,
        )
        .unwrap()
        {
            CallbackVerdict::Batch(verdict, packet_ids, proposal) => {
                assert_eq!(verdict, NF_ACCEPT);
                assert_eq!(packet_ids, vec![811, 812]);
                assert!(proposal.is_some());
            }
            _ => panic!("expected an accepted batch after IPv6 reassembly"),
        }

        let reassembler = context.reassembler.lock().unwrap();
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn dispatches_ipv6_atomic_fragment_without_caching() {
        let context = fragment_test_context();
        let policy = fragment_test_policy("2001:db8::2");
        let ingress = fragment_test_ingress();
        let original = valid_ipv6_packet();

        let mut atomic = original[..40].to_vec();
        atomic[6] = 44;
        atomic[4..6].copy_from_slice(&36u16.to_be_bytes());
        atomic.extend_from_slice(&[6, 0, 0, 0, 0x12, 0x34, 0x56, 0x78]);
        atomic.extend_from_slice(&original[40..]);

        match process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            901,
            &atomic,
            ingress,
        )
        .unwrap()
        {
            CallbackVerdict::Batch(verdict, packet_ids, _) => {
                assert_eq!(verdict, NF_ACCEPT);
                assert_eq!(packet_ids, vec![901]);
            }
            _ => panic!("expected an accepted batch for the IPv6 atomic fragment"),
        }

        let reassembler = context.reassembler.lock().unwrap();
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn failed_fragment_group_release_retains_group_for_retry() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
        let context = fragment_test_context();

        let mut policy = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            1,
            "Allow fragmented HTTPS".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        policy.add_rule(rule).unwrap();

        context
            .fragment_pending
            .lock()
            .unwrap()
            .insert(
                connection_key.clone(),
                crate::nfqueue::fragment_pending::FragmentGroup {
                    group_id: 1101,
                    packet_ids: vec![1101, 1102],
                    metadata: metadata.clone(),
                    original_packet: packet,
                    queued_at: Instant::now(),
                },
            )
            .unwrap();

        let first_attempt = release_fragment_pending_direction_with(
            &context,
            &policy,
            &connection_key,
            &metadata,
            None,
            |_packet_ids, _verdict, _proposal| false,
        );

        assert!(!first_attempt);

        {
            let pending = context.fragment_pending.lock().unwrap();
            assert_eq!(pending.group_count(), 1);
            assert_eq!(pending.packet_count(), 2);
        }

        let mut retried_batches = Vec::new();

        let retry = release_fragment_pending_direction_with(
            &context,
            &policy,
            &connection_key,
            &metadata,
            None,
            |packet_ids, verdict, _proposal| {
                retried_batches.push((packet_ids, verdict));
                true
            },
        );

        assert!(retry);
        assert_eq!(retried_batches, vec![(vec![1101, 1102], NF_ACCEPT)]);

        let pending = context.fragment_pending.lock().unwrap();
        assert_eq!(pending.group_count(), 0);
        assert_eq!(pending.packet_count(), 0);
        assert_eq!(pending.buffered_bytes(), 0);
    }

    #[test]
    fn releases_fragment_group_using_http_application_policy() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

        let mut policy = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            1,
            "Allow fragmented HTTP requests".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);
        policy.add_rule(rule).unwrap();

        let context = fragment_test_context();

        context
            .fragment_pending
            .lock()
            .unwrap()
            .insert(
                connection_key.clone(),
                crate::nfqueue::fragment_pending::FragmentGroup {
                    group_id: 1001,
                    packet_ids: vec![1001, 1002],
                    metadata: metadata.clone(),
                    original_packet: packet,
                    queued_at: Instant::now(),
                },
            )
            .unwrap();

        let application = ApplicationMetadata {
            protocol: ApplicationProtocol::Http,
            http_message_kind: Some(HttpMessageKind::Request),
            http_method: None,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: None,
        };

        let mut applied_batches = Vec::new();

        let success = release_fragment_pending_direction_with(
            &context,
            &policy,
            &connection_key,
            &metadata,
            Some(&application),
            |packet_ids, verdict, _proposal| {
                applied_batches.push((packet_ids, verdict));
                true
            },
        );

        assert!(success);
        assert_eq!(applied_batches, vec![(vec![1001, 1002], NF_ACCEPT)]);

        let pending = context.fragment_pending.lock().unwrap();
        assert_eq!(pending.group_count(), 0);
        assert_eq!(pending.packet_count(), 0);
        assert_eq!(pending.buffered_bytes(), 0);
    }

    #[test]
    fn dispatches_ipv4_fragments_and_returns_all_packet_ids() {
        let context = fragment_test_context();
        let policy = fragment_test_policy("192.168.1.20");
        let ingress = fragment_test_ingress();
        let (first, second) = valid_ipv4_tcp_fragments();

        let first_result = process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            501,
            &first,
            ingress,
        )
        .unwrap();

        assert!(matches!(first_result, CallbackVerdict::Deferred));

        let second_result = process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            502,
            &second,
            ingress,
        )
        .unwrap();

        match second_result {
            CallbackVerdict::Batch(verdict, packet_ids, _) => {
                assert_eq!(verdict, NF_ACCEPT);
                assert_eq!(packet_ids, vec![501, 502]);
            }
            _ => panic!("expected an accepted batch verdict for both IPv4 fragments"),
        }

        let reassembler = context.reassembler.lock().unwrap();
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn dispatches_ipv6_fragments_and_returns_all_packet_ids() {
        let context = fragment_test_context();
        let policy = fragment_test_policy("2001:db8::2");
        let ingress = fragment_test_ingress();
        let (first, second) = valid_ipv6_tcp_fragments();

        let first_result = process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            601,
            &first,
            ingress,
        )
        .unwrap();

        assert!(matches!(first_result, CallbackVerdict::Deferred));

        let second_result = process_fragment_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            602,
            &second,
            ingress,
        )
        .unwrap();

        match second_result {
            CallbackVerdict::Batch(verdict, packet_ids, _) => {
                assert_eq!(verdict, NF_ACCEPT);
                assert_eq!(packet_ids, vec![601, 602]);
            }
            _ => panic!("expected an accepted batch verdict for both IPv6 fragments"),
        }

        let reassembler = context.reassembler.lock().unwrap();
        assert_eq!(reassembler.datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn dns_inspection_panic_is_counted_and_isolated() {
        let stats = NfQueueStats::default();

        inspect_dns_packet_safely_with(&stats, || {});

        let result = catch_unwind(AssertUnwindSafe(|| {
            inspect_dns_packet_safely_with(&stats, || {
                panic!("simulated DNS inspection panic");
            });
        }));

        assert!(result.is_ok());
        assert_eq!(stats.callback_panics.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn failed_kernel_verdict_does_not_commit_connection_proposal() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        let proposal = context
            .tracker
            .lock()
            .unwrap()
            .preview_packet(&metadata, packet.len() as u64, 1)
            .unwrap();

        let success = apply_packet_verdict_with_proposal_using(
            &context,
            91,
            NF_ACCEPT,
            Some(proposal),
            || -1,
        );

        assert!(!success);
        assert_eq!(context.tracker.lock().unwrap().connection_count(), 0);
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 0);
        assert_eq!(context.stats.verdict_errors.load(Ordering::Relaxed), 1);
        assert!(context.stats.fatal_error.load(Ordering::Acquire));
    }

    #[test]
    fn successful_kernel_verdict_commits_connection_proposal() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        let proposal = context
            .tracker
            .lock()
            .unwrap()
            .preview_packet(&metadata, packet.len() as u64, 1)
            .unwrap();

        let success =
            apply_packet_verdict_with_proposal_using(&context, 92, NF_ACCEPT, Some(proposal), || 0);

        assert!(success);
        assert_eq!(context.tracker.lock().unwrap().connection_count(), 1);
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 1);
        assert_eq!(context.stats.verdict_errors.load(Ordering::Relaxed), 0);
        assert!(!context.stats.fatal_error.load(Ordering::Acquire));
    }

    #[test]
    fn poisoned_tracker_prevents_kernel_verdict_submission() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        let proposal = context
            .tracker
            .lock()
            .unwrap()
            .preview_packet(&metadata, packet.len() as u64, 1)
            .unwrap();

        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _guard = context.tracker.lock().unwrap();
            panic!("simulate tracker lock poisoning");
        }));

        let mut submitted = false;
        let success = apply_packet_verdict_with_proposal_using(
            &context,
            93,
            NF_ACCEPT,
            Some(proposal),
            || {
                submitted = true;
                0
            },
        );

        assert!(!success);
        assert!(!submitted);
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 0);
        assert_eq!(context.stats.verdict_errors.load(Ordering::Relaxed), 0);
        assert!(context.stats.fatal_error.load(Ordering::Acquire));
    }

    #[test]
    fn successful_accept_verdict_is_counted() {
        let stats = NfQueueStats::default();

        assert!(record_packet_verdict(&stats, NF_ACCEPT, true));
        assert_eq!(stats.accepted.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(stats.verdict_errors.load(Ordering::Relaxed), 0);
        assert!(!stats.fatal_error.load(Ordering::Acquire));
    }

    #[test]
    fn successful_drop_verdict_is_counted() {
        let stats = NfQueueStats::default();

        assert!(record_packet_verdict(&stats, NF_DROP, true));
        assert_eq!(stats.accepted.load(Ordering::Relaxed), 0);
        assert_eq!(stats.dropped.load(Ordering::Relaxed), 1);
        assert_eq!(stats.verdict_errors.load(Ordering::Relaxed), 0);
        assert!(!stats.fatal_error.load(Ordering::Acquire));
    }

    #[test]
    fn failed_verdict_submission_is_counted() {
        let stats = NfQueueStats::default();

        assert!(!record_packet_verdict(&stats, NF_ACCEPT, false));
        assert_eq!(stats.accepted.load(Ordering::Relaxed), 0);
        assert_eq!(stats.dropped.load(Ordering::Relaxed), 0);
        assert_eq!(stats.verdict_errors.load(Ordering::Relaxed), 1);
        assert!(stats.fatal_error.load(Ordering::Acquire));
    }
    fn set_tcp_checksum(packet: &mut [u8], ipv6: bool) {
        let ip_header_length = if ipv6 {
            40
        } else {
            usize::from(packet[0] & 0x0F) * 4
        };
        let tcp_length = packet.len() - ip_header_length;
        let checksum_offset = ip_header_length + 16;

        packet[checksum_offset] = 0;
        packet[checksum_offset + 1] = 0;

        let mut pseudo_header = Vec::new();

        if ipv6 {
            pseudo_header.extend_from_slice(&packet[8..24]);
            pseudo_header.extend_from_slice(&packet[24..40]);
            pseudo_header.extend_from_slice(&(tcp_length as u32).to_be_bytes());
            pseudo_header.extend_from_slice(&[0, 0, 0, 6]);
        } else {
            pseudo_header.extend_from_slice(&packet[12..16]);
            pseudo_header.extend_from_slice(&packet[16..20]);
            pseudo_header.extend_from_slice(&[0, 6]);
            pseudo_header.extend_from_slice(&(tcp_length as u16).to_be_bytes());
        }

        pseudo_header.extend_from_slice(&packet[ip_header_length..]);

        let mut sum = 0u32;
        for chunk in pseudo_header.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from(chunk[0]) << 8
            };
            sum += u32::from(word);
        }

        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        let mut checksum = !(sum as u16);
        if checksum == 0 {
            checksum = 0xFFFF;
        }

        packet[checksum_offset..checksum_offset + 2].copy_from_slice(&checksum.to_be_bytes());
    }

    fn valid_ipv4_packet() -> Vec<u8> {
        let mut packet = vec![
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, 6, 0x00, 0x00, 192, 168, 1, 10,
            192, 168, 1, 20, 0xC0, 0x00, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x02, 0x50, 0x02, 0xFA, 0xF0, 0x00, 0x00, 0x00, 0x00,
        ];

        packet[10] = 0;
        packet[11] = 0;

        let mut sum = 0u32;
        for chunk in packet[..20].as_chunks::<2>().0 {
            sum += u16::from_be_bytes(*chunk) as u32;
        }

        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        let checksum = !(sum as u16);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        set_tcp_checksum(&mut packet, false);

        packet
    }

    fn valid_ipv6_packet() -> Vec<u8> {
        let mut packet = vec![
            0x60, 0x00, 0x00, 0x00, 0x00, 0x1C, 0x06, 64, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 1, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x30,
            0x39, 0x01, 0xBB, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0x72, 0x10, 0, 0, 0, 0, 0x11,
            0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        ];

        set_tcp_checksum(&mut packet, true);
        packet
    }
    fn valid_dns_packet(response: bool) -> Vec<u8> {
        let flags: u16 = if response { 0x8180 } else { 0x0100 };

        let dns_message = vec![
            0x12,
            0x34,
            (flags >> 8) as u8,
            flags as u8,
            0x00,
            0x01, // Questions
            0x00,
            0x00, // Answers
            0x00,
            0x00, // Authority
            0x00,
            0x00, // Additional
            0x07,
            b'e',
            b'x',
            b'a',
            b'm',
            b'p',
            b'l',
            b'e',
            0x03,
            b'c',
            b'o',
            b'm',
            0x00,
            0x00,
            0x01, // A record
            0x00,
            0x01, // IN class
        ];

        let udp_length = 8 + dns_message.len();
        let total_length = 20 + udp_length;

        let mut packet = vec![
            0x45,
            0x00,
            (total_length >> 8) as u8,
            total_length as u8,
            0x00,
            0x01,
            0x00,
            0x00,
            64,
            17,
            0x00,
            0x00,
            192,
            168,
            1,
            10,
            192,
            168,
            1,
            20,
            0xCF,
            0x08, // Source port 53000
            0x00,
            0x35, // Destination port 53
            (udp_length >> 8) as u8,
            udp_length as u8,
            0x00,
            0x00, // UDP checksum
        ];

        packet.extend_from_slice(&dns_message);

        let mut sum = 0u32;
        for chunk in packet[..20].as_chunks::<2>().0 {
            sum += u16::from_be_bytes(*chunk) as u32;
        }

        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        let checksum = !(sum as u16);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());

        packet
    }
    #[test]
    fn accepts_all_fragment_ids_for_unclassified_tcp_handshake() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();

        let mut policy = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            1,
            "Inspect fragmented HTTP".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.application = Some(ApplicationProtocol::Http);
        policy.add_rule(rule).unwrap();

        let context = fragment_test_context();

        let verdict = inspect_reassembled_tcp_application_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            vec![1201, 1202],
            &packet,
            &metadata,
        );

        let (packet_ids, proposal) = match verdict {
            CallbackVerdict::Batch(NF_ACCEPT, packet_ids, Some(proposal)) => (packet_ids, proposal),
            _ => panic!("expected accepted fragment batch with tracker proposal"),
        };

        assert_eq!(packet_ids, vec![1201, 1202]);

        let mut submitted_ids = Vec::new();
        assert!(apply_batch_packet_verdict_with_proposal_using(
            &context,
            packet_ids,
            NF_ACCEPT,
            Some(proposal),
            |packet_id, verdict| {
                assert_eq!(verdict, NF_ACCEPT);
                submitted_ids.push(packet_id);
                0
            },
        ));

        assert_eq!(submitted_ids, vec![1201, 1202]);
        assert_eq!(context.tracker.lock().unwrap().connection_count(), 1);
        assert_eq!(context.flows.lock().unwrap().flow_count(), 0);

        let pending = context.fragment_pending.lock().unwrap();
        assert_eq!(pending.group_count(), 0);
        assert_eq!(pending.packet_count(), 0);
    }

    #[test]
    fn accepts_valid_http_tcp_handshake_without_dpi_deferral() {
        let make_metadata = |source_ip: &str,
                             destination_ip: &str,
                             source_port: u16,
                             destination_port: u16,
                             flags: crate::packet::TcpFlags,
                             sequence: u32,
                             acknowledgment: u32| {
            crate::packet::PacketMetadata::new(
                source_ip.parse().unwrap(),
                destination_ip.parse().unwrap(),
                Protocol::Tcp,
                Some(source_port),
                Some(destination_port),
            )
            .with_tcp_flags(flags)
            .with_tcp_sequence_numbers(sequence, acknowledgment)
            .with_tcp_payload_length(0)
            .with_tcp_window_size(4096)
        };

        let syn = make_metadata(
            "192.168.1.10",
            "192.168.1.20",
            49152,
            443,
            crate::packet::TcpFlags {
                syn: true,
                ..Default::default()
            },
            1,
            0,
        );
        let syn_ack = make_metadata(
            "192.168.1.20",
            "192.168.1.10",
            443,
            49152,
            crate::packet::TcpFlags {
                syn: true,
                ack: true,
                ..Default::default()
            },
            5000,
            2,
        );
        let ack = make_metadata(
            "192.168.1.10",
            "192.168.1.20",
            49152,
            443,
            crate::packet::TcpFlags {
                ack: true,
                ..Default::default()
            },
            2,
            5001,
        );

        let mut policy = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            1,
            "Inspect HTTP handshake".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.application = Some(ApplicationProtocol::Http);
        policy.add_rule(rule).unwrap();

        let context = fragment_test_context();

        for (packet_id, metadata) in [(201, &syn), (202, &syn_ack), (203, &ack)] {
            let proposal = preview_application_handshake_packet(&context, &policy, metadata, 40)
                .expect("valid TCP handshake packet should produce a tracker proposal");

            assert!(apply_packet_verdict_with_proposal_using(
                &context,
                packet_id,
                NF_ACCEPT,
                Some(proposal),
                || 0,
            ));
        }

        assert_eq!(context.tracker.lock().unwrap().connection_count(), 1);
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 3);
        assert_eq!(context.flows.lock().unwrap().flow_count(), 0);
        assert_eq!(
            context
                .pending
                .lock()
                .unwrap()
                .take_connection(&TcpConnectionKey::from_flow_key(
                    &build_tcp_flow_key(&syn).unwrap()
                ))
                .len(),
            0
        );
    }

    #[test]
    fn classified_http_packet_commits_tracker_proposal_after_verdict() {
        let mut packet = valid_ipv4_packet();
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        packet.extend_from_slice(request);
        let packet_length = packet.len() as u16;
        packet[2..4].copy_from_slice(&packet_length.to_be_bytes());
        packet[24..28].copy_from_slice(&2u32.to_be_bytes());
        packet[28..32].copy_from_slice(&5001u32.to_be_bytes());
        packet[33] = 0x10;
        packet[34..36].copy_from_slice(&4096u16.to_be_bytes());
        update_test_ipv4_checksum(&mut packet);
        set_tcp_checksum(&mut packet, false);

        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();

        let make_metadata = |source_ip: &str,
                             destination_ip: &str,
                             source_port: u16,
                             destination_port: u16,
                             flags: crate::packet::TcpFlags,
                             sequence: u32,
                             acknowledgment: u32| {
            crate::packet::PacketMetadata::new(
                source_ip.parse().unwrap(),
                destination_ip.parse().unwrap(),
                Protocol::Tcp,
                Some(source_port),
                Some(destination_port),
            )
            .with_tcp_flags(flags)
            .with_tcp_sequence_numbers(sequence, acknowledgment)
            .with_tcp_payload_length(0)
            .with_tcp_window_size(4096)
        };

        let mut tracker = ConnectionTracker::new();
        let syn = make_metadata(
            "192.168.1.10",
            "192.168.1.20",
            49152,
            443,
            crate::packet::TcpFlags {
                syn: true,
                ..Default::default()
            },
            1,
            0,
        );
        let syn_ack = make_metadata(
            "192.168.1.20",
            "192.168.1.10",
            443,
            49152,
            crate::packet::TcpFlags {
                syn: true,
                ack: true,
                ..Default::default()
            },
            5000,
            2,
        );
        let ack = make_metadata(
            "192.168.1.10",
            "192.168.1.20",
            49152,
            443,
            crate::packet::TcpFlags {
                ack: true,
                ..Default::default()
            },
            2,
            5001,
        );

        assert!(tracker.track_packet(&syn, 40, 1));
        assert!(tracker.track_packet(&syn_ack, 40, 2));
        assert!(tracker.track_packet(&ack, 40, 3));

        let mut policy = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            1,
            "Allow inspected HTTP requests".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);
        policy.add_rule(rule).unwrap();

        let context = fragment_test_context();
        *context.tracker.lock().unwrap() = tracker;

        let verdict = inspect_tcp_application_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            150,
            &packet,
            &metadata,
        );

        let proposal = match verdict {
            CallbackVerdict::Tracked(NF_ACCEPT, Some(proposal)) => proposal,
            _ => panic!("expected accepted tracked HTTP packet with a proposal"),
        };

        assert_eq!(
            context
                .flows
                .lock()
                .unwrap()
                .metadata(&flow_key)
                .unwrap()
                .protocol,
            ApplicationProtocol::Http
        );
        assert_eq!(
            context
                .flows
                .lock()
                .unwrap()
                .metadata(&flow_key)
                .unwrap()
                .http_message_kind,
            Some(HttpMessageKind::Request)
        );

        assert!(apply_packet_verdict_with_proposal_using(
            &context,
            150,
            NF_ACCEPT,
            Some(proposal),
            || 0,
        ));
        assert_eq!(context.tracker.lock().unwrap().connection_count(), 1);
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 1);
    }


    #[test]
    fn denies_http_post_when_method_specific_rule_precedes_generic_allow() {
        let mut packet = valid_ipv4_packet();
        let request = b"POST /login HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n";
        packet.extend_from_slice(request);
        let packet_length = packet.len() as u16;
        packet[2..4].copy_from_slice(&packet_length.to_be_bytes());
        packet[24..28].copy_from_slice(&2u32.to_be_bytes());
        packet[28..32].copy_from_slice(&5001u32.to_be_bytes());
        packet[33] = 0x10;
        packet[34..36].copy_from_slice(&4096u16.to_be_bytes());
        update_test_ipv4_checksum(&mut packet);
        set_tcp_checksum(&mut packet, false);

        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();

        let make_metadata = |source_ip: &str,
                             destination_ip: &str,
                             source_port: u16,
                             destination_port: u16,
                             flags: crate::packet::TcpFlags,
                             sequence: u32,
                             acknowledgment: u32| {
            crate::packet::PacketMetadata::new(
                source_ip.parse().unwrap(),
                destination_ip.parse().unwrap(),
                Protocol::Tcp,
                Some(source_port),
                Some(destination_port),
            )
            .with_tcp_flags(flags)
            .with_tcp_sequence_numbers(sequence, acknowledgment)
            .with_tcp_payload_length(0)
            .with_tcp_window_size(4096)
        };

        let mut tracker = ConnectionTracker::new();
        let syn = make_metadata(
            "192.168.1.10",
            "192.168.1.20",
            49152,
            443,
            crate::packet::TcpFlags {
                syn: true,
                ..Default::default()
            },
            1,
            0,
        );
        let syn_ack = make_metadata(
            "192.168.1.20",
            "192.168.1.10",
            443,
            49152,
            crate::packet::TcpFlags {
                syn: true,
                ack: true,
                ..Default::default()
            },
            5000,
            2,
        );
        let ack = make_metadata(
            "192.168.1.10",
            "192.168.1.20",
            49152,
            443,
            crate::packet::TcpFlags {
                ack: true,
                ..Default::default()
            },
            2,
            5001,
        );

        assert!(tracker.track_packet(&syn, 40, 1));
        assert!(tracker.track_packet(&syn_ack, 40, 2));
        assert!(tracker.track_packet(&ack, 40, 3));

        let mut policy = PolicyEngine::new(FirewallAction::Deny);

        let mut post_rule = FirewallRule::new(
            8,
            "Deny HTTP POST requests".to_string(),
            5,
            FirewallAction::Deny,
        );
        post_rule.protocol = Some(Protocol::Tcp);
        post_rule.destination_port = Some(443);
        post_rule.application = Some(ApplicationProtocol::Http);
        post_rule.http_message_kind = Some(HttpMessageKind::Request);
        post_rule.http_method = Some("POST".to_string());
        policy.add_rule(post_rule).unwrap();

        let mut generic_rule = FirewallRule::new(
            1,
            "Allow TCP 443".to_string(),
            10,
            FirewallAction::Allow,
        );
        generic_rule.protocol = Some(Protocol::Tcp);
        generic_rule.destination_port = Some(443);
        policy.add_rule(generic_rule).unwrap();

        let context = fragment_test_context();
        *context.tracker.lock().unwrap() = tracker;

        let verdict = inspect_tcp_application_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            150,
            &packet,
            &metadata,
        );

        assert!(matches!(verdict, CallbackVerdict::Immediate(NF_DROP)));

        assert_eq!(
            context
                .flows
                .lock()
                .unwrap()
                .metadata(&flow_key)
                .unwrap()
                .protocol,
            ApplicationProtocol::Http
        );
        let flows = context.flows.lock().unwrap();
        let classified = flows.metadata(&flow_key).unwrap();
        assert_eq!(
            classified.http_message_kind,
            Some(HttpMessageKind::Request)
        );
        assert_eq!(classified.http_method.as_deref(), Some("POST"));
        drop(flows);

        assert_eq!(context.tracker.lock().unwrap().connection_count(), 1);
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 0);
    }


    #[test]
    fn allows_http_get_when_only_post_is_denied() {
        let mut packet = valid_ipv4_packet();
        let request = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        packet.extend_from_slice(request);
        let packet_length = packet.len() as u16;
        packet[2..4].copy_from_slice(&packet_length.to_be_bytes());
        packet[24..28].copy_from_slice(&2u32.to_be_bytes());
        packet[28..32].copy_from_slice(&5001u32.to_be_bytes());
        packet[33] = 0x10;
        packet[34..36].copy_from_slice(&4096u16.to_be_bytes());
        update_test_ipv4_checksum(&mut packet);
        set_tcp_checksum(&mut packet, false);

        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();

        let make_metadata = |source_ip: &str,
                             destination_ip: &str,
                             source_port: u16,
                             destination_port: u16,
                             flags: crate::packet::TcpFlags,
                             sequence: u32,
                             acknowledgment: u32| {
            crate::packet::PacketMetadata::new(
                source_ip.parse().unwrap(),
                destination_ip.parse().unwrap(),
                Protocol::Tcp,
                Some(source_port),
                Some(destination_port),
            )
            .with_tcp_flags(flags)
            .with_tcp_sequence_numbers(sequence, acknowledgment)
            .with_tcp_payload_length(0)
            .with_tcp_window_size(4096)
        };

        let mut tracker = ConnectionTracker::new();
        let syn = make_metadata(
            "192.168.1.10",
            "192.168.1.20",
            49152,
            443,
            crate::packet::TcpFlags {
                syn: true,
                ..Default::default()
            },
            1,
            0,
        );
        let syn_ack = make_metadata(
            "192.168.1.20",
            "192.168.1.10",
            443,
            49152,
            crate::packet::TcpFlags {
                syn: true,
                ack: true,
                ..Default::default()
            },
            5000,
            2,
        );
        let ack = make_metadata(
            "192.168.1.10",
            "192.168.1.20",
            49152,
            443,
            crate::packet::TcpFlags {
                ack: true,
                ..Default::default()
            },
            2,
            5001,
        );

        assert!(tracker.track_packet(&syn, 40, 1));
        assert!(tracker.track_packet(&syn_ack, 40, 2));
        assert!(tracker.track_packet(&ack, 40, 3));

        let mut policy = PolicyEngine::new(FirewallAction::Deny);

        let mut post_rule = FirewallRule::new(
            8,
            "Deny HTTP POST requests".to_string(),
            5,
            FirewallAction::Deny,
        );
        post_rule.protocol = Some(Protocol::Tcp);
        post_rule.destination_port = Some(443);
        post_rule.application = Some(ApplicationProtocol::Http);
        post_rule.http_message_kind = Some(HttpMessageKind::Request);
        post_rule.http_method = Some("POST".to_string());
        policy.add_rule(post_rule).unwrap();

        let mut generic_rule = FirewallRule::new(
            1,
            "Allow TCP 443".to_string(),
            10,
            FirewallAction::Allow,
        );
        generic_rule.protocol = Some(Protocol::Tcp);
        generic_rule.destination_port = Some(443);
        policy.add_rule(generic_rule).unwrap();

        let context = fragment_test_context();
        *context.tracker.lock().unwrap() = tracker;

        let verdict = inspect_tcp_application_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            150,
            &packet,
            &metadata,
        );

        let proposal = match verdict {
            CallbackVerdict::Tracked(NF_ACCEPT, Some(proposal)) => proposal,
            _ => panic!("expected GET to be accepted by the generic TCP 443 rule"),
        };

        assert_eq!(
            context
                .flows
                .lock()
                .unwrap()
                .metadata(&flow_key)
                .unwrap()
                .protocol,
            ApplicationProtocol::Http
        );
        let flows = context.flows.lock().unwrap();
        let classified = flows.metadata(&flow_key).unwrap();
        assert_eq!(
            classified.http_message_kind,
            Some(HttpMessageKind::Request)
        );
        assert_eq!(classified.http_method.as_deref(), Some("GET"));
        drop(flows);

        assert!(apply_packet_verdict_with_proposal_using(
            &context,
            150,
            NF_ACCEPT,
            Some(proposal),
            || 0,
        ));
        assert_eq!(context.tracker.lock().unwrap().connection_count(), 1);
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn rejects_untracked_tcp_ack_before_dpi_flow_mutation() {
        let mut packet = valid_ipv4_packet();

        // Change the initial SYN into an ACK without a tracked connection.
        packet[33] = 0x10;
        set_tcp_checksum(&mut packet, false);

        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
        let mut policy = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(1, "Inspect HTTP".to_string(), 10, FirewallAction::Allow);
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.application = Some(ApplicationProtocol::Http);
        policy.add_rule(rule).unwrap();

        let context = fragment_test_context();

        let verdict = inspect_tcp_application_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            99,
            &packet,
            &metadata,
        );

        assert!(matches!(verdict, CallbackVerdict::Immediate(NF_DROP)));
        assert_eq!(context.flows.lock().unwrap().flow_count(), 0);
        assert!(
            context
                .pending
                .lock()
                .unwrap()
                .direction_packets(&connection_key, &flow_key)
                .is_empty()
        );
    }

    #[test]
    fn accepts_initial_syn_for_http_inspection_without_dpi_deferral() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();

        let mut policy = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(1, "Inspect HTTP".to_string(), 10, FirewallAction::Allow);
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.application = Some(ApplicationProtocol::Http);
        policy.add_rule(rule).unwrap();

        assert!(policy.has_matching_tcp_application_rule(&metadata));

        let context = CallbackContext {
            policy: &policy as *const PolicyEngine,
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        let verdict = inspect_tcp_application_packet(
            std::ptr::null_mut(),
            &context,
            &policy,
            42,
            &packet,
            &metadata,
        );

        let proposal = match verdict {
            CallbackVerdict::Tracked(NF_ACCEPT, Some(proposal)) => proposal,
            _ => panic!("expected provisional acceptance of the initial HTTP-inspection SYN"),
        };

        assert!(apply_packet_verdict_with_proposal_using(
            &context,
            42,
            NF_ACCEPT,
            Some(proposal),
            || 0,
        ));

        assert_eq!(context.tracker.lock().unwrap().connection_count(), 1);
        assert_eq!(context.flows.lock().unwrap().flow_count(), 0);
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
        assert!(
            context
                .pending
                .lock()
                .unwrap()
                .take_connection(&connection_key)
                .is_empty()
        );
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 1);
    }
    #[test]
    fn releases_pending_packet_using_http_application_policy() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

        let mut policy = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(
            1,
            "Allow HTTP requests".to_string(),
            10,
            FirewallAction::Allow,
        );

        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);

        policy.add_rule(rule).unwrap();

        let context = CallbackContext {
            policy: &policy as *const PolicyEngine,
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        context
            .pending
            .lock()
            .unwrap()
            .insert(
                connection_key.clone(),
                PendingPacket {
                    packet_id: 42,
                    metadata: metadata.clone(),
                    original_packet: packet.clone(),
                    queued_at: Instant::now(),
                },
            )
            .unwrap();

        let application = ApplicationMetadata {
            protocol: ApplicationProtocol::Http,
            http_message_kind: Some(HttpMessageKind::Request),
            http_method: None,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: None,
        };

        let mut applied_verdicts = Vec::new();

        let success = release_pending_direction_with(
            &context,
            &policy,
            &connection_key,
            &flow_key,
            Some(&application),
            |packet_id, verdict| {
                applied_verdicts.push((packet_id, verdict));
                true
            },
        );

        assert!(success);
        assert_eq!(applied_verdicts, vec![(42, NF_ACCEPT)]);
        assert_eq!(context.stats.accepted.load(Ordering::Relaxed), 0);
        assert!(
            context
                .pending
                .lock()
                .unwrap()
                .take_connection(&connection_key)
                .is_empty()
        );
    }
    #[test]
    fn failed_deferred_verdict_does_not_commit_connection() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

        let mut policy = PolicyEngine::new(FirewallAction::Deny);
        let mut rule = FirewallRule::new(
            1,
            "Allow inspected HTTP".to_string(),
            10,
            FirewallAction::Allow,
        );
        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.application = Some(ApplicationProtocol::Http);
        rule.http_message_kind = Some(HttpMessageKind::Request);
        policy.add_rule(rule).unwrap();

        let context = CallbackContext {
            policy: &policy as *const PolicyEngine,
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        context
            .pending
            .lock()
            .unwrap()
            .insert(
                connection_key.clone(),
                PendingPacket {
                    packet_id: 44,
                    metadata,
                    original_packet: packet,
                    queued_at: Instant::now(),
                },
            )
            .unwrap();

        let application = ApplicationMetadata {
            protocol: ApplicationProtocol::Http,
            http_message_kind: Some(HttpMessageKind::Request),
            http_method: None,
            tls_server_name: None,
            tls_legacy_version: None,
            tls_supported_versions: Vec::new(),
            dns_message: None,
        };

        let success = release_pending_direction_with(
            &context,
            &policy,
            &connection_key,
            &flow_key,
            Some(&application),
            |_packet_id, verdict| {
                assert_eq!(verdict, NF_ACCEPT);
                false
            },
        );

        assert!(!success);
        assert_eq!(context.tracker.lock().unwrap().connection_count(), 0);

        let remaining = context
            .pending
            .lock()
            .unwrap()
            .take_connection(&connection_key);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].packet_id, 44);
    }

    #[test]
    fn pending_expiry_keeps_claim_until_verdict_completes() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
        let now = Instant::now();

        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        context
            .pending
            .lock()
            .unwrap()
            .insert(
                connection_key.clone(),
                PendingPacket {
                    packet_id: 74,
                    metadata,
                    original_packet: packet,
                    queued_at: now - crate::nfqueue::pending::PENDING_TIMEOUT,
                },
            )
            .unwrap();

        let success = expire_pending_packets_with(&context, now, |packet_id| {
            let removed = context
                .pending
                .lock()
                .unwrap()
                .remove_packet(&connection_key, packet_id);
            assert!(removed.is_none());
            true
        });

        assert!(success);
        assert!(
            context
                .pending
                .lock()
                .unwrap()
                .take_connection(&connection_key)
                .is_empty()
        );
    }

    #[test]
    fn pending_expiry_retains_failed_verdict_and_continues() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
        let now = Instant::now();

        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        {
            let mut pending = context.pending.lock().unwrap();

            for packet_id in [71, 72] {
                pending
                    .insert(
                        connection_key.clone(),
                        PendingPacket {
                            packet_id,
                            metadata: metadata.clone(),
                            original_packet: packet.clone(),
                            queued_at: now - crate::nfqueue::pending::PENDING_TIMEOUT,
                        },
                    )
                    .unwrap();
            }

            pending
                .insert(
                    connection_key.clone(),
                    PendingPacket {
                        packet_id: 73,
                        metadata: metadata.clone(),
                        original_packet: packet.clone(),
                        queued_at: now,
                    },
                )
                .unwrap();
        }

        let mut attempted = Vec::new();

        let success = expire_pending_packets_with(&context, now, |packet_id| {
            attempted.push(packet_id);
            packet_id != 71
        });

        assert!(!success);
        assert_eq!(attempted, vec![71, 72]);

        let remaining = context
            .pending
            .lock()
            .unwrap()
            .take_connection(&connection_key);

        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().any(|packet| packet.packet_id == 71));
        assert!(remaining.iter().any(|packet| packet.packet_id == 73));
        assert!(!remaining.iter().any(|packet| packet.packet_id == 72));
    }

    #[test]
    fn pending_drop_keeps_claim_until_verdict_completes() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        context
            .pending
            .lock()
            .unwrap()
            .insert(
                connection_key.clone(),
                PendingPacket {
                    packet_id: 63,
                    metadata,
                    original_packet: packet,
                    queued_at: Instant::now(),
                },
            )
            .unwrap();

        let success =
            drop_pending_direction_with(&context, &connection_key, &flow_key, |packet_id| {
                let removed = context
                    .pending
                    .lock()
                    .unwrap()
                    .remove_packet(&connection_key, packet_id);
                assert!(removed.is_none());
                true
            });

        assert!(success);
        assert!(
            context
                .pending
                .lock()
                .unwrap()
                .take_connection(&connection_key)
                .is_empty()
        );
    }

    #[test]
    fn pending_drop_retains_failed_verdict_and_continues() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        {
            let mut pending = context.pending.lock().unwrap();

            for packet_id in [61, 62] {
                pending
                    .insert(
                        connection_key.clone(),
                        PendingPacket {
                            packet_id,
                            metadata: metadata.clone(),
                            original_packet: packet.clone(),
                            queued_at: Instant::now(),
                        },
                    )
                    .unwrap();
            }
        }

        let mut attempted = Vec::new();

        let success =
            drop_pending_direction_with(&context, &connection_key, &flow_key, |packet_id| {
                attempted.push(packet_id);
                packet_id != 61
            });

        assert!(!success);
        assert_eq!(attempted, vec![61, 62]);

        let remaining = context
            .pending
            .lock()
            .unwrap()
            .direction_packets(&connection_key, &flow_key);

        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].packet_id, 61);
    }

    #[test]
    fn pending_release_stops_after_verdict_failure() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        {
            let mut pending = context.pending.lock().unwrap();

            for packet_id in [51, 52] {
                pending
                    .insert(
                        connection_key.clone(),
                        PendingPacket {
                            packet_id,
                            metadata: metadata.clone(),
                            original_packet: packet.clone(),
                            queued_at: Instant::now(),
                        },
                    )
                    .unwrap();
            }
        }

        let policy = PolicyEngine::new(FirewallAction::Deny);
        let mut attempted_verdicts = Vec::new();

        let success = release_pending_direction_with(
            &context,
            &policy,
            &connection_key,
            &flow_key,
            None,
            |packet_id, verdict| {
                attempted_verdicts.push((packet_id, verdict));
                packet_id != 51
            },
        );

        assert!(!success);
        assert_eq!(attempted_verdicts, vec![(51, NF_DROP)]);

        let remaining = context
            .pending
            .lock()
            .unwrap()
            .take_connection(&connection_key);

        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().any(|packet| packet.packet_id == 51));
        assert!(remaining.iter().any(|packet| packet.packet_id == 52));
    }
    #[test]
    fn pending_release_keeps_claim_until_verdict_completes() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        context
            .pending
            .lock()
            .unwrap()
            .insert(
                connection_key.clone(),
                PendingPacket {
                    packet_id: 53,
                    metadata,
                    original_packet: packet,
                    queued_at: Instant::now(),
                },
            )
            .unwrap();

        let policy = PolicyEngine::new(FirewallAction::Deny);

        let success = release_pending_direction_with(
            &context,
            &policy,
            &connection_key,
            &flow_key,
            None,
            |packet_id, _verdict| {
                let removed = context
                    .pending
                    .lock()
                    .unwrap()
                    .remove_packet(&connection_key, packet_id);
                assert!(removed.is_none());
                true
            },
        );

        assert!(success);
        assert!(
            context
                .pending
                .lock()
                .unwrap()
                .take_connection(&connection_key)
                .is_empty()
        );
    }

    #[test]
    fn releasing_pending_packets_preserves_reverse_direction() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);

        let reverse_flow_key = TcpFlowKey {
            source_ip: flow_key.destination_ip,
            destination_ip: flow_key.source_ip,
            source_port: flow_key.destination_port,
            destination_port: flow_key.source_port,
        };

        let reverse_metadata = PacketMetadata {
            source_ip: metadata.destination_ip,
            destination_ip: metadata.source_ip,
            source_port: metadata.destination_port,
            destination_port: metadata.source_port,
            ..metadata.clone()
        };

        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        {
            let mut pending = context.pending.lock().unwrap();

            pending
                .insert(
                    connection_key.clone(),
                    PendingPacket {
                        packet_id: 42,
                        metadata: metadata.clone(),
                        original_packet: packet.clone(),
                        queued_at: Instant::now(),
                    },
                )
                .unwrap();

            pending
                .insert(
                    connection_key.clone(),
                    PendingPacket {
                        packet_id: 43,
                        metadata: reverse_metadata,
                        original_packet: packet,
                        queued_at: Instant::now(),
                    },
                )
                .unwrap();
        }

        let mut applied_verdicts = Vec::new();

        let success = release_pending_direction_with(
            &context,
            &PolicyEngine::new(FirewallAction::Deny),
            &connection_key,
            &flow_key,
            None,
            |packet_id, verdict| {
                applied_verdicts.push((packet_id, verdict));
                true
            },
        );

        assert!(success);
        assert_eq!(applied_verdicts.len(), 1);
        assert_eq!(applied_verdicts[0].0, 42);

        let remaining = context
            .pending
            .lock()
            .unwrap()
            .take_connection(&connection_key);

        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].packet_id, 43);
        assert_eq!(remaining[0].metadata.source_ip, flow_key.destination_ip);
        assert_eq!(remaining[0].metadata.destination_ip, flow_key.source_ip);

        assert_eq!(reverse_flow_key.source_port, flow_key.destination_port);
    }
    #[test]
    fn test_parse_queued_ipv4_packet() {
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();

        assert_eq!(metadata.protocol, Protocol::Tcp);
        assert_eq!(metadata.source_port, Some(49152));
        assert_eq!(metadata.destination_port, Some(443));
    }

    #[test]
    fn test_parse_queued_ipv6_packet() {
        let packet = valid_ipv6_packet();
        let metadata = parse_queued_packet(&packet).unwrap();

        assert_eq!(metadata.protocol, Protocol::Tcp);
        assert_eq!(metadata.source_port, Some(12345));
        assert_eq!(metadata.destination_port, Some(443));
    }

    #[test]
    fn test_reject_malformed_queued_packet() {
        let packet = vec![0x45, 0x00, 0x00];

        assert!(parse_queued_packet(&packet).is_err());
        assert_eq!(
            evaluate_queued_packet(&PolicyEngine::new(FirewallAction::Allow), &packet),
            NF_DROP
        );
    }

    #[test]
    fn test_default_deny_queued_packet() {
        let packet = valid_ipv4_packet();
        let policy = PolicyEngine::new(FirewallAction::Deny);

        assert_eq!(evaluate_queued_packet(&policy, &packet), NF_DROP);
    }

    #[test]
    fn test_matching_allow_rule_accepts_queued_packet() {
        let packet = valid_ipv4_packet();
        let mut policy = PolicyEngine::new(FirewallAction::Deny);

        let mut rule = FirewallRule::new(1, "Allow HTTPS".to_string(), 10, FirewallAction::Allow);

        rule.protocol = Some(Protocol::Tcp);
        rule.destination_port = Some(443);
        rule.destination_ip = Some("192.168.1.20".parse::<IpAddr>().unwrap());

        policy.add_rule(rule).unwrap();

        assert_eq!(evaluate_queued_packet(&policy, &packet), NF_ACCEPT);
    }
    #[test]
    fn detects_dns_query_and_updates_statistics() {
        let packet = valid_dns_packet(false);
        let stats = NfQueueStats::default();

        inspect_dns_packet(&packet, &stats);

        assert_eq!(stats.dns_detected.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dns_queries.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dns_responses.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn detects_dns_response_and_updates_statistics() {
        let packet = valid_dns_packet(true);
        let stats = NfQueueStats::default();

        inspect_dns_packet(&packet, &stats);

        assert_eq!(stats.dns_detected.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dns_queries.load(Ordering::Relaxed), 0);
        assert_eq!(stats.dns_responses.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn incoming_tcp_reset_counts_reject_decision_without_sending_reset() {
        let mut packet = valid_ipv4_packet();
        packet[33] = 0x04; // TCP RST flag
        packet[36..38].fill(0); // Clear the old TCP checksum

        let source: std::net::Ipv4Addr = "192.168.1.10".parse().unwrap();
        let destination: std::net::Ipv4Addr = "192.168.1.20".parse().unwrap();
        let checksum =
            crate::nfqueue::reject::calculate_tcp_checksum_ipv4(source, destination, &packet[20..]);
        packet[36..38].copy_from_slice(&checksum.to_be_bytes());

        let metadata = parse_queued_packet(&packet).unwrap();
        let policy = PolicyEngine::new(FirewallAction::Deny);
        let context = CallbackContext {
            policy: &policy as *const PolicyEngine,
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        let verdict = process_reject(&context, &packet, &metadata);

        assert_eq!(verdict, NF_DROP);
        assert_eq!(context.stats.reject_decisions.load(Ordering::Relaxed), 1);
        assert_eq!(context.stats.rejected.load(Ordering::Relaxed), 0);
        assert_eq!(context.stats.reject_errors.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn successful_reject_transmission_updates_rejected_counter() {
        let stats = NfQueueStats::default();

        record_reject_transmission(&stats, || Ok::<(), ()>(()));

        assert_eq!(stats.rejected.load(Ordering::Relaxed), 1);
        assert_eq!(stats.reject_errors.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn failed_reject_transmission_updates_error_counter() {
        let stats = NfQueueStats::default();

        record_reject_transmission(&stats, || Err::<(), _>("simulated transmission failure"));

        assert_eq!(stats.rejected.load(Ordering::Relaxed), 0);
        assert_eq!(stats.reject_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn fragment_group_expiry_drops_all_ids_and_releases_resources() {
        let context = fragment_test_context();
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
        let now = Instant::now();
        let old = now
            - crate::nfqueue::fragment_pending::FRAGMENT_GROUP_TIMEOUT
            - std::time::Duration::from_secs(1);

        context
            .fragment_pending
            .lock()
            .unwrap()
            .insert(
                connection_key,
                crate::nfqueue::fragment_pending::FragmentGroup {
                    group_id: 1301,
                    packet_ids: vec![1301, 1302, 1303],
                    metadata,
                    original_packet: packet,
                    queued_at: old,
                },
            )
            .unwrap();

        let mut submitted = Vec::new();
        let success = expire_fragment_pending_packets_with(&context, now, |packet_ids| {
            submitted.push(packet_ids);
            true
        });

        assert!(success);
        assert_eq!(submitted, vec![vec![1301, 1302, 1303]]);

        let pending = context.fragment_pending.lock().unwrap();
        assert_eq!(pending.group_count(), 0);
        assert_eq!(pending.packet_count(), 0);
        assert_eq!(pending.buffered_bytes(), 0);
    }

    #[test]
    fn failed_fragment_group_expiry_retains_group_for_retry() {
        let context = fragment_test_context();
        let packet = valid_ipv4_packet();
        let metadata = parse_queued_packet(&packet).unwrap();
        let flow_key = build_tcp_flow_key(&metadata).unwrap();
        let connection_key = TcpConnectionKey::from_flow_key(&flow_key);
        let now = Instant::now();
        let old = now
            - crate::nfqueue::fragment_pending::FRAGMENT_GROUP_TIMEOUT
            - std::time::Duration::from_secs(1);

        context
            .fragment_pending
            .lock()
            .unwrap()
            .insert(
                connection_key,
                crate::nfqueue::fragment_pending::FragmentGroup {
                    group_id: 1311,
                    packet_ids: vec![1311, 1312],
                    metadata,
                    original_packet: packet.clone(),
                    queued_at: old,
                },
            )
            .unwrap();

        let mut attempted = Vec::new();
        let first = expire_fragment_pending_packets_with(&context, now, |packet_ids| {
            attempted.push(packet_ids);
            false
        });

        assert!(!first);
        assert_eq!(attempted, vec![vec![1311, 1312]]);

        {
            let pending = context.fragment_pending.lock().unwrap();
            assert_eq!(pending.group_count(), 1);
            assert_eq!(pending.packet_count(), 2);
            assert_eq!(pending.buffered_bytes(), packet.len());
        }

        let mut retried = Vec::new();
        let second = expire_fragment_pending_packets_with(&context, now, |packet_ids| {
            retried.push(packet_ids);
            true
        });

        assert!(second);
        assert_eq!(retried, vec![vec![1311, 1312]]);

        let pending = context.fragment_pending.lock().unwrap();
        assert_eq!(pending.group_count(), 0);
        assert_eq!(pending.packet_count(), 0);
        assert_eq!(pending.buffered_bytes(), 0);
    }
    #[test]
    fn reassembly_expiry_drops_all_packet_ids() {
        let context = fragment_test_context();
        let (first, _) = valid_ipv4_tcp_fragments();
        let now = Instant::now();

        {
            let mut r = context.reassembler.lock().unwrap();
            assert_eq!(
                r.insert_ipv4(&first, 1401, fragment_test_ingress(), now),
                crate::fragment_reassembly::ReassemblyResult::Pending
            );
            assert_eq!(
                r.insert_ipv4(&first, 1402, fragment_test_ingress(), now),
                crate::fragment_reassembly::ReassemblyResult::Pending
            );
        }

        let mut submitted = Vec::new();
        assert!(expire_reassembly_packets_with(
            &context,
            now + crate::fragment_reassembly::REASSEMBLY_TIMEOUT,
            |ids| {
                submitted.push(ids);
                true
            },
        ));

        assert_eq!(submitted, vec![vec![1401, 1402]]);
        let r = context.reassembler.lock().unwrap();
        assert_eq!(r.datagram_count(), 0);
        assert_eq!(r.fragment_count(), 0);
        assert_eq!(r.buffered_bytes(), 0);
    }

    #[test]
    fn ipv6_reassembly_expiry_records_timeout_rejection() {
        let context = fragment_test_context();
        let (first, _) = valid_ipv6_tcp_fragments();
        let now = Instant::now();

        assert_eq!(
            context.reassembler.lock().unwrap().insert_ipv6(
                &first,
                1451,
                fragment_test_ingress(),
                now
            ),
            crate::fragment_reassembly::ReassemblyResult::Pending
        );

        let mut submitted = Vec::new();
        assert!(expire_reassembly_packets_with(
            &context,
            now + crate::fragment_reassembly::REASSEMBLY_TIMEOUT,
            |ids| {
                submitted.push(ids);
                true
            },
        ));

        assert_eq!(submitted, vec![vec![1451]]);
        assert_eq!(
            context
                .stats
                .ipv6_datagrams_rejected
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(
            context.stats.ipv6_rejection_reasons[11].load(Ordering::Relaxed),
            1
        );

        let reassembler = context.reassembler.lock().unwrap();
        assert_eq!(reassembler.ipv6_datagram_count(), 0);
        assert_eq!(reassembler.fragment_count(), 0);
        assert_eq!(reassembler.buffered_bytes(), 0);
    }

    #[test]
    fn failed_reassembly_expiry_verdict_sets_fatal_state() {
        let context = fragment_test_context();
        let (first, _) = valid_ipv4_tcp_fragments();
        let now = Instant::now();

        assert_eq!(
            context.reassembler.lock().unwrap().insert_ipv4(
                &first,
                1411,
                fragment_test_ingress(),
                now
            ),
            crate::fragment_reassembly::ReassemblyResult::Pending
        );

        let mut submitted = Vec::new();
        assert!(!expire_reassembly_packets_with(
            &context,
            now + crate::fragment_reassembly::REASSEMBLY_TIMEOUT,
            |ids| {
                submitted.push(ids);
                false
            },
        ));

        assert_eq!(submitted, vec![vec![1411]]);
        assert!(context.stats.fatal_error.load(Ordering::Acquire));
        let r = context.reassembler.lock().unwrap();
        assert_eq!(r.datagram_count(), 0);
        assert_eq!(r.fragment_count(), 0);
        assert_eq!(r.buffered_bytes(), 0);
    }

    #[test]
    fn poisoned_pending_store_sets_fatal_state_during_expiry() {
        let context = CallbackContext {
            policy: std::ptr::null(),
            stats: NfQueueStats::default(),
            sender: None,
            pending: std::sync::Mutex::new(crate::nfqueue::pending::PendingPacketStore::default()),
            flows: std::sync::Mutex::new(crate::dpi::flow::TcpFlowManager::new()),
            tracker: std::sync::Mutex::new(ConnectionTracker::new()),
            tracker_started_at: Instant::now(),
            reassembler: std::sync::Mutex::new(
                crate::fragment_reassembly::FragmentReassembler::default(),
            ),
            fragment_pending: std::sync::Mutex::new(
                crate::nfqueue::fragment_pending::FragmentGroupPendingStore::default(),
            ),
        };

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = context.pending.lock().unwrap();
            panic!("poison pending mutex");
        }));

        assert!(!expire_pending_packets(std::ptr::null_mut(), &context));
        assert!(context.stats.fatal_error.load(Ordering::Acquire));
    }
}
