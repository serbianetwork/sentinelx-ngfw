/// Identified HTTP/1.x message type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub enum HttpMessageKind {
    Request,
    Response,
}

/// Detect an HTTP/1.0 or HTTP/1.1 request or response from its start line.
///
/// Returns `None` for incomplete, malformed, or unrecognized data.
pub fn detect_http(data: &[u8]) -> Option<HttpMessageKind> {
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
                return Some(HttpMessageKind::Response);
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
        || !method
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
    {
        return None;
    }

    if version == b"HTTP/1.0" || version == b"HTTP/1.1" {
        Some(HttpMessageKind::Request)
    } else {
        None
    }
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
}
