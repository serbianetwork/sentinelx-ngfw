/// Identified HTTP/1.x message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum HttpMessageKind {
    Request,
    Response,
}

/// Parsed HTTP/1.x start-line metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpDetection {
    pub kind: HttpMessageKind,
    pub method: Option<String>,
}

/// Detect an HTTP/1.0 or HTTP/1.1 message and extract its request method.
///
/// Returns `None` for incomplete, malformed, or unrecognized data.
pub fn detect_http_details(data: &[u8]) -> Option<HttpDetection> {
    let line_end = data.windows(2).position(|window| window == b"\r\n")?;
    let line = &data[..line_end];

    if line.starts_with(b"HTTP/1.0 ") || line.starts_with(b"HTTP/1.1 ") {
        let status_start = 9;
        let status_end = status_start + 3;

        if line.len() < status_end {
            return None;
        }

        let status = &line[status_start..status_end];

        if status.iter().all(u8::is_ascii_digit) {
            let status_code = u16::from(status[0] - b'0') * 100
                + u16::from(status[1] - b'0') * 10
                + u16::from(status[2] - b'0');

            if (100..=599).contains(&status_code)
                && (line.len() == status_end || line[status_end] == b' ')
            {
                return Some(HttpDetection {
                    kind: HttpMessageKind::Response,
                    method: None,
                });
            }
        }

        return None;
    }

    let mut parts = line.split(|byte| *byte == b' ');

    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;

    if parts.next().is_some()
        || method.is_empty()
        || target.is_empty()
        || !target.iter().all(u8::is_ascii_graphic)
        || !method
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
    {
        return None;
    }

    if version == b"HTTP/1.0" || version == b"HTTP/1.1" {
        Some(HttpDetection {
            kind: HttpMessageKind::Request,
            method: Some(String::from_utf8(method.to_vec()).ok()?),
        })
    } else {
        None
    }
}

/// Detect the HTTP message kind while preserving the existing API.
pub fn detect_http(data: &[u8]) -> Option<HttpMessageKind> {
    detect_http_details(data).map(|details| details.kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_get_request() {
        assert_eq!(
            detect_http(b"GET / HTTP/1.1\r\nHost: example.com\r\n"),
            Some(HttpMessageKind::Request)
        );
    }

    #[test]
    fn extracts_http_request_methods() {
        for (request, expected) in [
            (b"GET / HTTP/1.1\r\n".as_slice(), "GET"),
            (b"POST /login HTTP/1.1\r\n".as_slice(), "POST"),
            (b"DELETE /item HTTP/1.1\r\n".as_slice(), "DELETE"),
            (b"HEAD / HTTP/1.0\r\n".as_slice(), "HEAD"),
        ] {
            let details = detect_http_details(request).unwrap();
            assert_eq!(details.kind, HttpMessageKind::Request);
            assert_eq!(details.method.as_deref(), Some(expected));
        }
    }

    #[test]
    fn response_has_no_request_method() {
        let details = detect_http_details(b"HTTP/1.1 200 OK\r\n").unwrap();
        assert_eq!(details.kind, HttpMessageKind::Response);
        assert_eq!(details.method, None);
    }

    #[test]
    fn detects_post_request() {
        assert_eq!(
            detect_http(b"POST /login HTTP/1.0\r\n"),
            Some(HttpMessageKind::Request)
        );
    }

    #[test]
    fn detects_http_response() {
        assert_eq!(
            detect_http(b"HTTP/1.1 200 OK\r\n"),
            Some(HttpMessageKind::Response)
        );
    }

    #[test]
    fn rejects_invalid_status_code() {
        assert_eq!(detect_http(b"HTTP/1.1 999 Unknown\r\n"), None);
        assert_eq!(detect_http(b"HTTP/1.1 000 Invalid\r\n"), None);
    }

    #[test]
    fn rejects_incomplete_start_line() {
        assert_eq!(detect_http(b"GET / HTTP/1.1"), None);
    }

    #[test]
    fn rejects_invalid_request_method() {
        assert_eq!(detect_http(b"GET@ / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn rejects_http_two_start_line() {
        assert_eq!(detect_http(b"GET / HTTP/2.0\r\n"), None);
    }

    #[test]
    fn rejects_control_character_in_request_target() {
        assert_eq!(detect_http(b"GET /bad\x01path HTTP/1.1\r\n"), None);
    }

    #[test]
    fn rejects_delete_character_in_request_target() {
        assert_eq!(detect_http(b"GET /bad\x7fpath HTTP/1.1\r\n"), None);
    }

    #[test]
    fn rejects_tab_in_request_target() {
        assert_eq!(detect_http(b"GET /bad\tpath HTTP/1.1\r\n"), None);
    }
}
