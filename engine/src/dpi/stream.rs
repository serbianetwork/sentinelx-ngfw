use std::collections::BTreeMap;
use std::net::IpAddr;

/// Maximum bytes retained in one TCP stream.
pub const MAX_STREAM_BYTES: usize = 1_048_576;

/// Maximum out-of-order data buffered per stream.
pub const MAX_BUFFERED_BYTES: usize = 262_144;

/// Maximum out-of-order segments buffered per stream.
pub const MAX_BUFFERED_SEGMENTS: usize = 1024;

/// Identifies one direction of a TCP connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TcpFlowKey {
    pub source_ip: IpAddr,
    pub destination_ip: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
}

/// Metadata and payload from one TCP segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    pub sequence_number: u32,
    pub syn: bool,
    pub fin: bool,
    pub rst: bool,
    pub payload: Vec<u8>,
}

/// Errors encountered during TCP stream reassembly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    ConflictingOverlap,
    AmbiguousSequence,
    StreamLimitExceeded,
    BufferLimitExceeded,
    SegmentLimitExceeded,
}

/// Reassembly state for one direction of a TCP connection.
#[derive(Debug)]
pub struct TcpStream {
    initial_sequence: Option<u32>,
    next_sequence: Option<u32>,
    buffered_segments: BTreeMap<u32, Vec<u8>>,
    buffered_bytes: usize,
    assembled_data: Vec<u8>,
    fin_sequence: Option<u32>,
    fin_received: bool,
}

impl TcpStream {
    /// Create an empty TCP stream.
    pub fn new() -> Self {
        Self {
            initial_sequence: None,
            next_sequence: None,
            buffered_segments: BTreeMap::new(),
            buffered_bytes: 0,
            assembled_data: Vec::new(),
            fin_sequence: None,
            fin_received: false,
        }
    }

    /// Return the next expected TCP sequence number.
    pub fn next_sequence(&self) -> Option<u32> {
        self.next_sequence
    }

    /// Return the number of buffered out-of-order bytes.
    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }
    /// Return whether a contiguous FIN has been received.
    pub fn fin_received(&self) -> bool {
        self.fin_received
    }
    /// Return the currently assembled application data.
    pub fn assembled_data(&self) -> &[u8] {
        &self.assembled_data
    }

    /// Check whether a segment agrees with bytes already assembled.
    fn assembled_overlap_matches(&self, sequence: u32, payload: &[u8]) -> bool {
        let Some(initial) = self.initial_sequence else {
            return true;
        };

        let start = sequence.wrapping_sub(initial) as i32 as i64;
        let end = start + payload.len() as i64;
        let overlap_start = start.max(0);
        let overlap_end = end.min(self.assembled_data.len() as i64);

        if overlap_start >= overlap_end {
            return true;
        }

        let input_offset = (overlap_start - start) as usize;
        let stream_offset = overlap_start as usize;
        let len = (overlap_end - overlap_start) as usize;

        payload[input_offset..input_offset + len]
            == self.assembled_data[stream_offset..stream_offset + len]
    }

    /// Check whether a segment agrees with overlapping buffered segments.
    fn buffered_overlaps_match(&self, expected: u32, sequence: u32, payload: &[u8]) -> bool {
        let incoming_start = sequence.wrapping_sub(expected) as i32 as i64;
        let incoming_end = incoming_start + payload.len() as i64;

        self.buffered_segments.iter().all(|(&start, existing)| {
            let existing_start = start.wrapping_sub(expected) as i32 as i64;
            let existing_end = existing_start + existing.len() as i64;

            let overlap_start = incoming_start.max(existing_start);
            let overlap_end = incoming_end.min(existing_end);

            if overlap_start >= overlap_end {
                return true;
            }

            let incoming_offset = (overlap_start - incoming_start) as usize;
            let existing_offset = (overlap_start - existing_start) as usize;
            let overlap_len = (overlap_end - overlap_start) as usize;

            payload[incoming_offset..incoming_offset + overlap_len]
                == existing[existing_offset..existing_offset + overlap_len]
        })
    }

    /// Check whether existing buffered data already covers this segment.
    fn buffered_segment_is_covered(
        &self,
        expected: u32,
        sequence: u32,
        payload_len: usize,
    ) -> bool {
        let start = sequence.wrapping_sub(expected) as i32 as i64;
        let end = start + payload_len as i64;

        self.buffered_segments.iter().any(|(&seq, data)| {
            let existing_start = seq.wrapping_sub(expected) as i32 as i64;
            let existing_end = existing_start + data.len() as i64;
            existing_start <= start && existing_end >= end
        })
    }

    /// Insert a TCP segment and return newly contiguous application data.
    pub fn push_segment(&mut self, segment: &TcpSegment) -> Result<Vec<u8>, StreamError> {
        if segment.rst {
            self.reset();
            return Ok(Vec::new());
        }

        if self.fin_received {
            return Ok(Vec::new());
        }

        let sequence = segment.sequence_number.wrapping_add(u32::from(segment.syn));
        let fin_sequence = sequence.wrapping_add(segment.payload.len() as u32);
        let previous_initial_sequence = self.initial_sequence;
        let previous_next_sequence = self.next_sequence;

        if self.next_sequence.is_none() {
            self.initial_sequence = Some(sequence);
            self.next_sequence = Some(sequence);
        }

        let expected = self.next_sequence.unwrap();
        let raw_distance = sequence.wrapping_sub(expected);

        if raw_distance == 0x8000_0000 {
            return Err(StreamError::AmbiguousSequence);
        }

        if segment.fin
            && self
                .fin_sequence
                .is_some_and(|existing| existing != fin_sequence)
        {
            return Ok(Vec::new());
        }

        let result = (|| {
            let distance = raw_distance as i32;

            if !self.assembled_overlap_matches(sequence, &segment.payload)
                || !self.buffered_overlaps_match(expected, sequence, &segment.payload)
            {
                return Err(StreamError::ConflictingOverlap);
            }

            if distance < 0 {
                let overlap = expected.wrapping_sub(sequence) as usize;

                if overlap >= segment.payload.len() {
                    return Ok(Vec::new());
                }

                return self.append_contiguous(expected, &segment.payload[overlap..]);
            }

            if distance > 0 {
                if segment.payload.is_empty()
                    || self.buffered_segment_is_covered(expected, sequence, segment.payload.len())
                {
                    return Ok(Vec::new());
                }

                if let Some(existing_len) = self.buffered_segments.get(&sequence).map(Vec::len) {
                    if segment.payload.len() <= existing_len {
                        return Ok(Vec::new());
                    }

                    let additional = segment.payload.len() - existing_len;

                    if self.buffered_bytes + additional > MAX_BUFFERED_BYTES {
                        return Err(StreamError::BufferLimitExceeded);
                    }

                    self.buffered_bytes += additional;
                    self.buffered_segments
                        .insert(sequence, segment.payload.clone());

                    return Ok(Vec::new());
                }

                if self.buffered_bytes + segment.payload.len() > MAX_BUFFERED_BYTES {
                    return Err(StreamError::BufferLimitExceeded);
                }

                if self.buffered_segments.len() >= MAX_BUFFERED_SEGMENTS {
                    return Err(StreamError::SegmentLimitExceeded);
                }

                self.buffered_bytes += segment.payload.len();
                self.buffered_segments
                    .insert(sequence, segment.payload.clone());

                return Ok(Vec::new());
            }

            self.append_contiguous(sequence, &segment.payload)
        })();

        if result.is_ok() && segment.fin {
            self.fin_sequence = Some(fin_sequence);
            self.consume_fin_if_ready();
        } else if result.is_err() {
            self.initial_sequence = previous_initial_sequence;
            self.next_sequence = previous_next_sequence;
        }

        result
    }

    /// Consume FIN when all preceding sequence-space data is contiguous.
    fn consume_fin_if_ready(&mut self) {
        if !self.fin_received
            && self.fin_sequence == self.next_sequence
            && let Some(sequence) = self.next_sequence
        {
            self.next_sequence = Some(sequence.wrapping_add(1));
            self.fin_received = true;
        }
    }
    /// Append contiguous data and consume newly contiguous buffered segments.
    fn append_contiguous(&mut self, sequence: u32, payload: &[u8]) -> Result<Vec<u8>, StreamError> {
        if Some(sequence) != self.next_sequence {
            return Ok(Vec::new());
        }

        if self.assembled_data.len().saturating_add(payload.len()) > MAX_STREAM_BYTES {
            return Err(StreamError::StreamLimitExceeded);
        }

        let mut newly_assembled = payload.to_vec();
        let mut expected = sequence.wrapping_add(payload.len() as u32);

        let mut ordered: Vec<(i32, u32)> = self
            .buffered_segments
            .keys()
            .map(|&start| (start.wrapping_sub(expected) as i32, start))
            .collect();
        ordered.sort_unstable_by_key(|&(distance, _)| distance);

        let mut consumed = Vec::new();

        for (_, start) in ordered {
            let buffered = self.buffered_segments.get(&start).unwrap();
            let distance = start.wrapping_sub(expected) as i32;

            if distance > 0 {
                break;
            }

            let overlap = expected.wrapping_sub(start) as usize;

            if overlap >= buffered.len() {
                consumed.push(start);
                continue;
            }

            let remaining = &buffered[overlap..];

            if self.assembled_data.len() + newly_assembled.len() + remaining.len()
                > MAX_STREAM_BYTES
            {
                return Err(StreamError::StreamLimitExceeded);
            }

            newly_assembled.extend_from_slice(remaining);
            expected = expected.wrapping_add(remaining.len() as u32);
            consumed.push(start);
        }

        self.assembled_data.extend_from_slice(&newly_assembled);
        self.next_sequence = Some(expected);

        for start in consumed {
            if let Some(data) = self.buffered_segments.remove(&start) {
                self.buffered_bytes -= data.len();
            }
        }

        self.consume_fin_if_ready();
        Ok(newly_assembled)
    }

    /// Clear all stream state.
    fn reset(&mut self) {
        self.initial_sequence = None;
        self.next_sequence = None;
        self.buffered_segments.clear();
        self.buffered_bytes = 0;
        self.assembled_data.clear();
        self.fin_sequence = None;
        self.fin_received = false;
    }
}
impl Default for TcpStream {
    fn default() -> Self {
        Self::new()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn segment(sequence_number: u32, payload: &[u8]) -> TcpSegment {
        TcpSegment {
            sequence_number,
            syn: false,
            fin: false,
            rst: false,
            payload: payload.to_vec(),
        }
    }
    #[test]
    fn consumes_sequence_number_for_in_order_fin() {
        let mut stream = TcpStream::new();

        let fin_segment = TcpSegment {
            sequence_number: 100,
            syn: false,
            fin: true,
            rst: false,
            payload: b"HELLO".to_vec(),
        };

        assert_eq!(stream.push_segment(&fin_segment).unwrap(), b"HELLO");

        assert_eq!(stream.assembled_data(), b"HELLO");
        assert_eq!(stream.next_sequence(), Some(106));
        assert!(stream.fin_received());
    }
    #[test]
    fn ignores_duplicate_fin_at_same_sequence_position() {
        let mut stream = TcpStream::new();

        let fin_segment = TcpSegment {
            sequence_number: 100,
            syn: false,
            fin: true,
            rst: false,
            payload: b"HELLO".to_vec(),
        };

        assert_eq!(stream.push_segment(&fin_segment).unwrap(), b"HELLO");

        let expected_sequence = stream.next_sequence();
        let assembled = stream.assembled_data().to_vec();

        assert!(stream.push_segment(&fin_segment).unwrap().is_empty());

        assert_eq!(stream.next_sequence(), expected_sequence);
        assert_eq!(stream.assembled_data(), assembled);
        assert!(stream.fin_received());
    }
    #[test]
    fn ignores_conflicting_fin_sequence_position() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"A")).unwrap();

        let first_fin = TcpSegment {
            sequence_number: 104,
            syn: false,
            fin: true,
            rst: false,
            payload: Vec::new(),
        };

        let conflicting_fin = TcpSegment {
            sequence_number: 105,
            syn: false,
            fin: true,
            rst: false,
            payload: Vec::new(),
        };

        stream.push_segment(&first_fin).unwrap();
        stream.push_segment(&conflicting_fin).unwrap();

        assert!(!stream.fin_received());

        assert_eq!(stream.push_segment(&segment(101, b"BCD")).unwrap(), b"BCD");

        assert!(stream.fin_received());
        assert_eq!(stream.next_sequence(), Some(105));
        assert_eq!(stream.assembled_data(), b"ABCD");
    }
    #[test]
    fn ignores_payload_after_fin_is_consumed() {
        let mut stream = TcpStream::new();

        let fin_segment = TcpSegment {
            sequence_number: 100,
            syn: false,
            fin: true,
            rst: false,
            payload: b"HELLO".to_vec(),
        };

        stream.push_segment(&fin_segment).unwrap();

        let expected_sequence = stream.next_sequence();
        let original_data = stream.assembled_data().to_vec();

        assert!(
            stream
                .push_segment(&segment(106, b"UNEXPECTED"))
                .unwrap()
                .is_empty()
        );

        assert_eq!(stream.assembled_data(), original_data);
        assert_eq!(stream.next_sequence(), expected_sequence);
        assert!(stream.fin_received());
    }
    #[test]
    fn reassembles_in_order_segments() {
        let mut stream = TcpStream::new();

        assert_eq!(
            stream.push_segment(&segment(100, b"Hello ")).unwrap(),
            b"Hello "
        );

        assert_eq!(
            stream.push_segment(&segment(106, b"World")).unwrap(),
            b"World"
        );

        assert_eq!(stream.assembled_data(), b"Hello World");
        assert_eq!(stream.next_sequence(), Some(111));
    }

    #[test]
    fn reassembles_out_of_order_segments() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"Hello ")).unwrap();

        assert!(stream.push_segment(&segment(111, b"!")).unwrap().is_empty());

        assert_eq!(stream.buffered_bytes(), 1);

        assert_eq!(
            stream.push_segment(&segment(106, b"World")).unwrap(),
            b"World!"
        );

        assert_eq!(stream.assembled_data(), b"Hello World!");
        assert_eq!(stream.buffered_bytes(), 0);
    }

    #[test]
    fn ignores_duplicate_buffered_segments() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"A")).unwrap();

        stream.push_segment(&segment(105, b"XYZ")).unwrap();
        stream.push_segment(&segment(105, b"XYZ")).unwrap();

        assert_eq!(stream.buffered_bytes(), 3);
    }

    #[test]
    fn resets_stream_on_rst() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"Hello")).unwrap();

        let reset = TcpSegment {
            sequence_number: 105,
            syn: false,
            fin: false,
            rst: true,
            payload: Vec::new(),
        };

        assert!(stream.push_segment(&reset).unwrap().is_empty());
        assert!(stream.assembled_data().is_empty());
        assert_eq!(stream.next_sequence(), None);
        assert_eq!(stream.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_ambiguous_half_space_sequence_without_mutating_state() {
        let mut stream = TcpStream::new();
        stream.push_segment(&segment(100, b"A")).unwrap();

        let ambiguous = TcpSegment {
            sequence_number: 101u32.wrapping_add(0x8000_0000),
            syn: false,
            fin: true,
            rst: false,
            payload: b"B".to_vec(),
        };

        assert_eq!(
            stream.push_segment(&ambiguous),
            Err(StreamError::AmbiguousSequence)
        );
        assert_eq!(stream.next_sequence(), Some(101));
        assert_eq!(stream.assembled_data(), b"A");
        assert_eq!(stream.buffered_bytes(), 0);
        assert!(stream.buffered_segments.is_empty());
        assert_eq!(stream.fin_sequence, None);
        assert!(!stream.fin_received());
    }

    #[test]
    fn stream_limit_error_preserves_all_reassembly_state() {
        let mut stream = TcpStream::new();
        let initial = vec![b"A"[0]; MAX_STREAM_BYTES - 2];
        stream.push_segment(&segment(100, &initial)).unwrap();

        let buffered_sequence = stream.next_sequence().unwrap().wrapping_add(1);
        stream
            .push_segment(&segment(buffered_sequence, b"BC"))
            .unwrap();

        let previous_sequence = stream.next_sequence();
        let previous_data = stream.assembled_data().to_vec();
        let previous_buffered_bytes = stream.buffered_bytes();
        let previous_segments = stream.buffered_segments.clone();

        let incoming = TcpSegment {
            sequence_number: previous_sequence.unwrap(),
            syn: false,
            fin: true,
            rst: false,
            payload: b"X".to_vec(),
        };

        assert_eq!(
            stream.push_segment(&incoming),
            Err(StreamError::StreamLimitExceeded)
        );
        assert_eq!(stream.next_sequence(), previous_sequence);
        assert_eq!(stream.assembled_data(), previous_data);
        assert_eq!(stream.buffered_bytes(), previous_buffered_bytes);
        assert_eq!(stream.buffered_segments, previous_segments);
        assert_eq!(stream.fin_sequence, None);
        assert!(!stream.fin_received());
    }

    #[test]
    fn failed_first_segment_does_not_initialize_sequence_state() {
        let mut stream = TcpStream::new();
        let oversized_payload = vec![b'A'; MAX_STREAM_BYTES + 1];

        assert_eq!(
            stream.push_segment(&segment(100, &oversized_payload)),
            Err(StreamError::StreamLimitExceeded)
        );

        assert_eq!(stream.initial_sequence, None);
        assert_eq!(stream.next_sequence(), None);
        assert!(stream.assembled_data().is_empty());
        assert_eq!(stream.buffered_bytes(), 0);
        assert!(stream.buffered_segments.is_empty());
    }

    #[test]
    fn handles_sequence_number_wraparound() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(u32::MAX - 2, b"ABC")).unwrap();

        assert_eq!(stream.push_segment(&segment(0, b"DE")).unwrap(), b"DE");

        assert_eq!(stream.assembled_data(), b"ABCDE");
        assert_eq!(stream.next_sequence(), Some(2));
    }
    #[test]
    fn reassembles_partially_overlapping_segments() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"ABCDE")).unwrap();

        stream.push_segment(&segment(110, b"KLMNO")).unwrap();

        assert_eq!(
            stream.push_segment(&segment(105, b"FGHIJK")).unwrap(),
            b"FGHIJKLMNO"
        );

        assert_eq!(stream.assembled_data(), b"ABCDEFGHIJKLMNO");
        assert_eq!(stream.next_sequence(), Some(115));
        assert_eq!(stream.buffered_bytes(), 0);
    }
    #[test]
    fn rejects_conflicting_assembled_retransmission() {
        let mut stream = TcpStream::new();
        stream.push_segment(&segment(100, b"ABCDE")).unwrap();

        assert_eq!(
            stream.push_segment(&segment(102, b"XDE")),
            Err(StreamError::ConflictingOverlap)
        );
    }

    #[test]
    fn rejects_conflicting_buffered_overlap() {
        let mut stream = TcpStream::new();
        stream.push_segment(&segment(100, b"A")).unwrap();
        stream.push_segment(&segment(105, b"XYZ")).unwrap();

        assert_eq!(
            stream.push_segment(&segment(107, b"Q")),
            Err(StreamError::ConflictingOverlap)
        );
    }

    #[test]
    fn removes_fully_consumed_overlapping_buffered_segments() {
        let mut stream = TcpStream::new();
        stream.push_segment(&segment(100, b"A")).unwrap();
        stream.push_segment(&segment(107, b"HI")).unwrap();
        stream.push_segment(&segment(105, b"FGHIJ")).unwrap();

        assert_eq!(stream.buffered_bytes(), 7);
        assert_eq!(
            stream.push_segment(&segment(101, b"BCDEF")).unwrap(),
            b"BCDEFGHIJ"
        );

        assert_eq!(stream.assembled_data(), b"ABCDEFGHIJ");
        assert_eq!(stream.buffered_bytes(), 0);
        assert!(stream.buffered_segments.is_empty());
    }

    #[test]
    fn reassembles_overlapping_segments_across_sequence_wraparound() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(u32::MAX - 2, b"ABC")).unwrap();
        stream.push_segment(&segment(2, b"FGHIJ")).unwrap();
        stream.push_segment(&segment(4, b"HIJKL")).unwrap();

        assert_eq!(stream.buffered_bytes(), 10);

        assert_eq!(
            stream.push_segment(&segment(0, b"DE")).unwrap(),
            b"DEFGHIJKL"
        );

        assert_eq!(stream.assembled_data(), b"ABCDEFGHIJKL");
        assert_eq!(stream.next_sequence(), Some(9));
        assert_eq!(stream.buffered_bytes(), 0);
        assert!(stream.buffered_segments.is_empty());
    }

    #[test]
    fn reassembles_multiple_overlaps_arriving_in_reverse_order() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"A")).unwrap();
        stream.push_segment(&segment(110, b"KLMNO")).unwrap();
        stream.push_segment(&segment(108, b"IJKLM")).unwrap();
        stream.push_segment(&segment(106, b"GHIJK")).unwrap();
        stream.push_segment(&segment(104, b"EFGHI")).unwrap();

        assert_eq!(stream.buffered_bytes(), 20);

        assert_eq!(
            stream.push_segment(&segment(101, b"BCD")).unwrap(),
            b"BCDEFGHIJKLMNO"
        );

        assert_eq!(stream.assembled_data(), b"ABCDEFGHIJKLMNO");
        assert_eq!(stream.next_sequence(), Some(115));
        assert_eq!(stream.buffered_bytes(), 0);
        assert!(stream.buffered_segments.is_empty());
    }

    #[test]
    fn accepts_buffered_retransmission_that_extends_existing_data() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"A")).unwrap();
        stream.push_segment(&segment(105, b"FG")).unwrap();
        stream.push_segment(&segment(105, b"FGHI")).unwrap();

        assert_eq!(stream.buffered_bytes(), 4);

        assert_eq!(
            stream.push_segment(&segment(101, b"BCDE")).unwrap(),
            b"BCDEFGHI"
        );

        assert_eq!(stream.assembled_data(), b"ABCDEFGHI");
        assert_eq!(stream.next_sequence(), Some(109));
        assert_eq!(stream.buffered_bytes(), 0);
    }

    #[test]
    fn rejects_conflicting_buffered_extension_without_mutation() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"A")).unwrap();
        stream.push_segment(&segment(105, b"FG")).unwrap();

        assert_eq!(
            stream.push_segment(&segment(105, b"FXHI")),
            Err(StreamError::ConflictingOverlap)
        );

        assert_eq!(stream.buffered_bytes(), 2);
        assert_eq!(stream.buffered_segments.get(&105).unwrap(), b"FG");
    }

    #[test]
    fn rejects_buffered_extension_exceeding_limit_without_mutation() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"A")).unwrap();
        let payload = vec![b'B'; MAX_BUFFERED_BYTES];
        stream.push_segment(&segment(200, &payload)).unwrap();

        let mut extended = payload;
        extended.push(b'C');

        assert_eq!(
            stream.push_segment(&segment(200, &extended)),
            Err(StreamError::BufferLimitExceeded)
        );

        assert_eq!(stream.buffered_bytes(), MAX_BUFFERED_BYTES);
        assert_eq!(
            stream.buffered_segments.get(&200).unwrap().len(),
            MAX_BUFFERED_BYTES
        );
    }

    #[test]
    fn rejects_buffered_segment_count_overflow_without_mutation() {
        let mut stream = TcpStream::new();
        stream.push_segment(&segment(100, b"A")).unwrap();

        for index in 0..MAX_BUFFERED_SEGMENTS {
            let sequence = 102 + (index as u32 * 2);
            stream.push_segment(&segment(sequence, b"B")).unwrap();
        }

        assert_eq!(stream.buffered_segments.len(), MAX_BUFFERED_SEGMENTS);

        let previous_segments = stream.buffered_segments.clone();
        let previous_bytes = stream.buffered_bytes();
        let previous_next_sequence = stream.next_sequence();

        assert_eq!(
            stream.push_segment(&segment(10_000, b"C")),
            Err(StreamError::SegmentLimitExceeded)
        );

        assert_eq!(stream.buffered_segments, previous_segments);
        assert_eq!(stream.buffered_bytes(), previous_bytes);
        assert_eq!(stream.next_sequence(), previous_next_sequence);
    }

    #[test]
    fn accepts_duplicate_buffered_segment_at_segment_limit() {
        let mut stream = TcpStream::new();
        stream.push_segment(&segment(100, b"A")).unwrap();

        for index in 0..MAX_BUFFERED_SEGMENTS {
            let sequence = 102 + (index as u32 * 2);
            stream.push_segment(&segment(sequence, b"B")).unwrap();
        }

        let sequence = 102 + ((MAX_BUFFERED_SEGMENTS - 1) as u32 * 2);

        assert!(
            stream
                .push_segment(&segment(sequence, b"B"))
                .unwrap()
                .is_empty()
        );
        assert_eq!(stream.buffered_segments.len(), MAX_BUFFERED_SEGMENTS);
    }

    #[test]
    fn consumes_out_of_order_fin_after_missing_data_arrives() {
        let mut stream = TcpStream::new();

        stream.push_segment(&segment(100, b"A")).unwrap();

        let fin_segment = TcpSegment {
            sequence_number: 104,
            syn: false,
            fin: true,
            rst: false,
            payload: Vec::new(),
        };

        stream.push_segment(&fin_segment).unwrap();

        assert!(!stream.fin_received());

        assert_eq!(stream.push_segment(&segment(101, b"BCD")).unwrap(), b"BCD");

        assert!(stream.fin_received());
        assert_eq!(stream.next_sequence(), Some(105));
        assert_eq!(stream.assembled_data(), b"ABCD");
    }
}
