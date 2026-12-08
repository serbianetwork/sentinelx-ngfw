/// DNS message operation type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsMessageKind {
    Query,
    Response,
}

/// Metadata extracted from a DNS message header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    /// Transaction identifier.
    pub transaction_id: u16,
    /// Query or response.
    pub kind: DnsMessageKind,
    /// Operation code.
    pub opcode: u8,
    /// Response code.
    pub response_code: u8,
    /// Number of questions.
    pub question_count: u16,
    /// Number of answer records.
    pub answer_count: u16,
    /// Number of authority records.
    pub authority_count: u16,
    /// Number of additional records.
    pub additional_count: u16,
}
/// Parse the fixed 12-byte DNS message header.
pub fn parse_dns_header(data: &[u8]) -> Option<DnsMessage> {
    const DNS_HEADER_LENGTH: usize = 12;

    if data.len() < DNS_HEADER_LENGTH {
        return None;
    }

    let flags = u16::from_be_bytes([data[2], data[3]]);

    Some(DnsMessage {
        transaction_id: u16::from_be_bytes([data[0], data[1]]),
        kind: if flags & 0x8000 != 0 {
            DnsMessageKind::Response
        } else {
            DnsMessageKind::Query
        },
        opcode: ((flags >> 11) & 0x0f) as u8,
        response_code: (flags & 0x000f) as u8,
        question_count: u16::from_be_bytes([data[4], data[5]]),
        answer_count: u16::from_be_bytes([data[6], data[7]]),
        authority_count: u16::from_be_bytes([data[8], data[9]]),
        additional_count: u16::from_be_bytes([data[10], data[11]]),
    })
}
/// Metadata extracted from a DNS question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Requested domain name.
    pub name: String,
    /// DNS record type, such as A (1) or AAAA (28).
    pub record_type: u16,
    /// DNS record class, commonly IN (1).
    pub record_class: u16,
}
/// DNS message header and its parsed question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsMessage {
    pub header: DnsMessage,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsResourceRecord>,
    pub authorities: Vec<DnsResourceRecord>,
    pub additional: Vec<DnsResourceRecord>,
}
/// Metadata extracted from a DNS resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResourceRecord {
    /// Owner domain name.
    pub name: String,
    /// DNS record type.
    pub record_type: u16,
    /// DNS record class.
    pub record_class: u16,
    /// Record time to live.
    pub ttl: u32,
    /// Length of the record data.
    pub data_length: u16,
}
/// Decode a DNS domain name, including compression pointers.
///
/// Returns the decoded name and the offset immediately after the
/// encoded name at its original location.
pub fn decode_dns_name(data: &[u8], start: usize) -> Option<(String, usize)> {
    const MAX_POINTER_JUMPS: usize = 128;
    const MAX_LABEL_LENGTH: usize = 63;
    const MAX_NAME_LENGTH: usize = 255;

    if start >= data.len() {
        return None;
    }

    let mut labels = Vec::new();
    let mut offset = start;
    let mut next_offset = None;
    let mut pointer_jumps = 0;
    let mut expanded_length = 1_usize;

    loop {
        let length = *data.get(offset)?;

        if length & 0xc0 == 0xc0 {
            let second_offset = offset.checked_add(1)?;
            let second_byte = *data.get(second_offset)?;

            let pointer = (usize::from(length & 0x3f) << 8) | usize::from(second_byte);

            if pointer >= data.len() {
                return None;
            }
            if pointer >= offset {
                return None;
            }

            pointer_jumps += 1;

            if pointer_jumps > MAX_POINTER_JUMPS {
                return None;
            }

            if next_offset.is_none() {
                next_offset = Some(offset.checked_add(2)?);
            }

            offset = pointer;
            continue;
        }

        // Reserved label encodings are not valid DNS labels.
        if length & 0xc0 != 0 {
            return None;
        }

        offset = offset.checked_add(1)?;

        if length == 0 {
            let consumed_offset = next_offset.unwrap_or(offset);
            return Some((labels.join("."), consumed_offset));
        }

        let label_length = usize::from(length);

        if label_length > MAX_LABEL_LENGTH {
            return None;
        }

        let label_end = offset.checked_add(label_length)?;
        let label_data = data.get(offset..label_end)?;

        let label = std::str::from_utf8(label_data).ok()?;

        if label.is_empty() {
            return None;
        }

        expanded_length = expanded_length.checked_add(label_length + 1)?;

        if expanded_length > MAX_NAME_LENGTH {
            return None;
        }

        labels.push(label.to_owned());
        offset = label_end;
    }
}
/// Parse one DNS question starting at the supplied message offset.
///
/// Returns the parsed question and the offset immediately after it.
pub fn parse_dns_question(data: &[u8], start: usize) -> Option<(DnsQuestion, usize)> {
    let (name, offset) = decode_dns_name(data, start)?;

    let question_end = offset.checked_add(4)?;
    let question_data = data.get(offset..question_end)?;

    let record_type = u16::from_be_bytes([question_data[0], question_data[1]]);
    let record_class = u16::from_be_bytes([question_data[2], question_data[3]]);

    Some((
        DnsQuestion {
            name,
            record_type,
            record_class,
        },
        question_end,
    ))
}
/// Parse one DNS resource record starting at the supplied message offset.
///
/// Returns the parsed record and the offset immediately after it.
pub fn parse_dns_resource_record(data: &[u8], start: usize) -> Option<(DnsResourceRecord, usize)> {
    let (name, offset) = decode_dns_name(data, start)?;

    let fixed_fields_end = offset.checked_add(10)?;
    let fixed_fields = data.get(offset..fixed_fields_end)?;

    let record_type = u16::from_be_bytes([fixed_fields[0], fixed_fields[1]]);
    let record_class = u16::from_be_bytes([fixed_fields[2], fixed_fields[3]]);
    let ttl = u32::from_be_bytes([
        fixed_fields[4],
        fixed_fields[5],
        fixed_fields[6],
        fixed_fields[7],
    ]);
    let data_length = u16::from_be_bytes([fixed_fields[8], fixed_fields[9]]);

    let record_end = fixed_fields_end.checked_add(usize::from(data_length))?;

    data.get(fixed_fields_end..record_end)?;

    Some((
        DnsResourceRecord {
            name,
            record_type,
            record_class,
            ttl,
            data_length,
        },
        record_end,
    ))
}
/// Parse a DNS message header, questions, and all resource records.
pub fn parse_dns_message(data: &[u8]) -> Option<ParsedDnsMessage> {
    let header = parse_dns_header(data)?;

    let mut offset = 12;
    let mut questions = Vec::new();
    let mut answers = Vec::new();
    let mut authorities = Vec::new();
    let mut additional = Vec::new();

    for _ in 0..header.question_count {
        let (question, next_offset) = parse_dns_question(data, offset)?;
        questions.push(question);
        offset = next_offset;
    }

    for _ in 0..header.answer_count {
        let (record, next_offset) = parse_dns_resource_record(data, offset)?;
        answers.push(record);
        offset = next_offset;
    }

    for _ in 0..header.authority_count {
        let (record, next_offset) = parse_dns_resource_record(data, offset)?;
        authorities.push(record);
        offset = next_offset;
    }

    for _ in 0..header.additional_count {
        let (record, next_offset) = parse_dns_resource_record(data, offset)?;
        additional.push(record);
        offset = next_offset;
    }

    if offset != data.len() {
        return None;
    }

    Some(ParsedDnsMessage {
        header,
        questions,
        answers,
        authorities,
        additional,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_uncompressed_domain_name() {
        let data = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ];

        assert_eq!(
            decode_dns_name(&data, 0),
            Some(("example.com".to_string(), 13))
        );
    }

    #[test]
    fn decodes_compressed_domain_name() {
        let data = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 3, b'w', b'w',
            b'w', 0xc0, 0,
        ];

        assert_eq!(
            decode_dns_name(&data, 13),
            Some(("www.example.com".to_string(), 19))
        );
    }

    #[test]
    fn rejects_compression_pointer_out_of_bounds() {
        let data = [0xc0, 0xff];

        assert_eq!(decode_dns_name(&data, 0), None);
    }

    #[test]
    fn rejects_truncated_label() {
        let data = [5, b'h', b'e', b'l'];

        assert_eq!(decode_dns_name(&data, 0), None);
    }

    #[test]
    fn rejects_compression_pointer_loop() {
        let data = [0xc0, 0x00];

        assert_eq!(decode_dns_name(&data, 0), None);
    }

    #[test]
    fn rejects_reserved_label_encoding() {
        let data = [0x40, 0];

        assert_eq!(decode_dns_name(&data, 0), None);
    }
    #[test]
    fn parses_a_record_question() {
        let data = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];

        let (question, offset) = parse_dns_question(&data, 0).unwrap();

        assert_eq!(question.name, "example.com");
        assert_eq!(question.record_type, 1);
        assert_eq!(question.record_class, 1);
        assert_eq!(offset, 17);
    }

    #[test]
    fn parses_aaaa_record_question() {
        let data = [
            3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm',
            0, 0, 28, 0, 1,
        ];

        let (question, offset) = parse_dns_question(&data, 0).unwrap();

        assert_eq!(question.name, "www.example.com");
        assert_eq!(question.record_type, 28);
        assert_eq!(question.record_class, 1);
        assert_eq!(offset, 21);
    }

    #[test]
    fn parses_compressed_question_name() {
        let data = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 3, b'w', b'w',
            b'w', 0xc0, 0, 0, 1, 0, 1,
        ];

        let (question, offset) = parse_dns_question(&data, 13).unwrap();

        assert_eq!(question.name, "www.example.com");
        assert_eq!(question.record_type, 1);
        assert_eq!(question.record_class, 1);
        assert_eq!(offset, 23);
    }

    #[test]
    fn rejects_truncated_question_fields() {
        let data = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0,
        ];

        assert_eq!(parse_dns_question(&data, 0), None);
    }
    #[test]
    fn parses_dns_query_header() {
        let data = [
            0x12, 0x34, // Transaction ID
            0x01, 0x00, // Standard query
            0x00, 0x01, // Questions
            0x00, 0x00, // Answers
            0x00, 0x00, // Authority
            0x00, 0x00, // Additional
        ];

        let message = parse_dns_header(&data).unwrap();

        assert_eq!(message.transaction_id, 0x1234);
        assert_eq!(message.kind, DnsMessageKind::Query);
        assert_eq!(message.opcode, 0);
        assert_eq!(message.response_code, 0);
        assert_eq!(message.question_count, 1);
        assert_eq!(message.answer_count, 0);
    }

    #[test]
    fn parses_dns_response_header() {
        let data = [
            0xab, 0xcd, // Transaction ID
            0x81, 0x80, // Standard successful response
            0x00, 0x01, // Questions
            0x00, 0x02, // Answers
            0x00, 0x01, // Authority
            0x00, 0x01, // Additional
        ];

        let message = parse_dns_header(&data).unwrap();

        assert_eq!(message.transaction_id, 0xabcd);
        assert_eq!(message.kind, DnsMessageKind::Response);
        assert_eq!(message.opcode, 0);
        assert_eq!(message.response_code, 0);
        assert_eq!(message.question_count, 1);
        assert_eq!(message.answer_count, 2);
        assert_eq!(message.authority_count, 1);
        assert_eq!(message.additional_count, 1);
    }

    #[test]
    fn rejects_truncated_dns_header() {
        let data = [0x12, 0x34, 0x01, 0x00, 0x00];

        assert_eq!(parse_dns_header(&data), None);
    }
    #[test]
    fn parses_complete_dns_query() {
        let data = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
        ];

        let message = parse_dns_message(&data).unwrap();

        assert_eq!(message.header.transaction_id, 0x1234);
        assert_eq!(message.header.kind, DnsMessageKind::Query);
        assert_eq!(message.questions.len(), 1);
        assert_eq!(message.questions[0].name, "example.com");
        assert_eq!(message.questions[0].record_type, 1);
        assert_eq!(message.questions[0].record_class, 1);
    }

    #[test]
    fn parses_multiple_dns_questions() {
        let data = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'w', b'w',
            b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
            3, b'a', b'p', b'i', 0xc0, 0x10, 0, 28, 0, 1,
        ];

        let message = parse_dns_message(&data).unwrap();

        assert_eq!(message.questions.len(), 2);
        assert_eq!(message.questions[0].name, "www.example.com");
        assert_eq!(message.questions[0].record_type, 1);
        assert_eq!(message.questions[1].name, "api.example.com");
        assert_eq!(message.questions[1].record_type, 28);
    }

    #[test]
    fn rejects_incomplete_dns_question_section() {
        let data = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        assert_eq!(parse_dns_message(&data), None);
    }

    #[test]
    fn parses_dns_message_with_zero_questions() {
        let data = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        let message = parse_dns_message(&data).unwrap();

        assert_eq!(message.questions.len(), 0);
        assert_eq!(message.header.question_count, 0);
    }
    #[test]
    fn parses_a_resource_record() {
        let data = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1, 0, 0,
            1, 44, 0, 4, 192, 0, 2, 1,
        ];

        let (record, offset) = parse_dns_resource_record(&data, 0).unwrap();

        assert_eq!(record.name, "example.com");
        assert_eq!(record.record_type, 1);
        assert_eq!(record.record_class, 1);
        assert_eq!(record.ttl, 300);
        assert_eq!(record.data_length, 4);
        assert_eq!(offset, data.len());
    }

    #[test]
    fn parses_compressed_resource_record_name() {
        let data = [
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0xc0, 0x00, 0, 1,
            0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1,
        ];

        let (record, offset) = parse_dns_resource_record(&data, 13).unwrap();

        assert_eq!(record.name, "example.com");
        assert_eq!(record.record_type, 1);
        assert_eq!(record.ttl, 60);
        assert_eq!(record.data_length, 4);
        assert_eq!(offset, data.len());
    }

    #[test]
    fn rejects_truncated_resource_record_data() {
        let data = [0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2];

        assert_eq!(parse_dns_resource_record(&data, 0), None);
    }

    #[test]
    fn parses_dns_message_with_answer_record() {
        let data = [
            0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192,
            0, 2, 1,
        ];

        let message = parse_dns_message(&data).unwrap();

        assert_eq!(message.questions.len(), 0);
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].record_type, 1);
        assert_eq!(message.answers[0].ttl, 60);
        assert_eq!(message.answers[0].data_length, 4);
        assert_eq!(message.authorities.len(), 0);
        assert_eq!(message.additional.len(), 0);
    }

    #[test]
    fn rejects_trailing_dns_message_bytes() {
        let mut data = vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];

        data.push(0xff);

        assert_eq!(parse_dns_message(&data), None);
    }
    #[test]
    fn parses_authority_and_additional_records() {
        let data = [
            0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, // Questions, answers
            0, 1, // Authority records
            0, 1, // Additional records
            // Authority: example.com NS record
            0, 0, 2, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c,
            // Additional: example.com A record
            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 1,
        ];

        let message = parse_dns_message(&data).unwrap();

        assert_eq!(message.authorities.len(), 1);
        assert_eq!(message.authorities[0].name, "");
        assert_eq!(message.authorities[0].record_type, 2);
        assert_eq!(message.authorities[0].ttl, 60);
        assert_eq!(message.authorities[0].data_length, 2);

        assert_eq!(message.additional.len(), 1);
        assert_eq!(message.additional[0].name, "");
        assert_eq!(message.additional[0].record_type, 1);
        assert_eq!(message.additional[0].ttl, 30);
        assert_eq!(message.additional[0].data_length, 4);
    }

    #[test]
    fn rejects_incomplete_authority_record_section() {
        let data = [
            0x12, 0x34, 0x81, 0x80, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 60, 0, 4, 192,
            0,
        ];

        assert_eq!(parse_dns_message(&data), None);
    }
}
