//! Минимальный HTTP/1.1 разбор и потоковая передача поверх TLS (без сторонних HTTP-фреймворков).

use std::collections::HashMap;
use std::io::{self, Read, Write};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HEADERS: usize = 64;

/// Поток с буферизованным префиксом: позволяет прочитать HTTP-шапку, а при
/// `Upgrade: websocket` отдать её целиком обратно в `tungstenite`.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    pub inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            prefix: Vec::new(),
            offset: 0,
            inner,
        }
    }

    pub fn push_front(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut combined = Vec::with_capacity(bytes.len() + self.remaining().len());
        combined.extend_from_slice(bytes);
        combined.extend_from_slice(self.remaining());
        self.prefix = combined;
        self.offset = 0;
    }

    fn remaining(&self) -> &[u8] {
        &self.prefix[self.offset..]
    }
}

impl<S: Read> Read for PrefixedStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset < self.prefix.len() {
            let avail = &self.prefix[self.offset..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.offset += n;
            if self.offset == self.prefix.len() {
                self.prefix.clear();
                self.offset = 0;
            }
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl<S: Write> Write for PrefixedStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Debug)]
pub struct HttpHead {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub raw_head: Vec<u8>,
}

impl HttpHead {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    pub fn is_websocket_upgrade(&self) -> bool {
        self.header("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
    }

    pub fn wants_close(&self) -> bool {
        self.header("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"))
    }

    pub fn is_chunked(&self) -> bool {
        self.header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    }

    pub fn content_length(&self) -> Option<u64> {
        self.header("content-length")?.parse::<u64>().ok()
    }
}

pub enum ReadHeadError {
    Eof,
    TooLarge,
    BadRequest,
    Io(io::Error),
}

pub fn read_http_head<S: Read>(stream: &mut PrefixedStream<S>) -> Result<HttpHead, ReadHeadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let head_end;
    loop {
        if let Some(pos) = find_header_end(&buf) {
            head_end = pos;
            break;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(ReadHeadError::TooLarge);
        }
        let n = stream.read(&mut tmp).map_err(|e| {
            if buf.is_empty() && matches!(e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset) {
                ReadHeadError::Eof
            } else {
                ReadHeadError::Io(e)
            }
        })?;
        if n == 0 {
            if buf.is_empty() {
                return Err(ReadHeadError::Eof);
            }
            return Err(ReadHeadError::BadRequest);
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let raw_head = buf[..head_end].to_vec();
    let tail = &buf[head_end..];
    stream.push_front(tail);

    let text = std::str::from_utf8(&raw_head).map_err(|_| ReadHeadError::BadRequest)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(ReadHeadError::BadRequest)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(ReadHeadError::BadRequest)?.to_owned();
    let target = parts.next().ok_or(ReadHeadError::BadRequest)?;
    let path = target.split('?').next().unwrap_or(target).to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ReadHeadError::BadRequest);
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ReadHeadError::BadRequest);
        };
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
    }

    Ok(HttpHead {
        method,
        path,
        headers,
        raw_head,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// Потоковый читатель тела HTTP-запроса (фиксированный `Content-Length` или `chunked`).
pub enum BodyReader<'a, S> {
    Fixed {
        stream: &'a mut PrefixedStream<S>,
        remaining: u64,
    },
    Chunked {
        stream: &'a mut PrefixedStream<S>,
        chunk_remaining: usize,
        done: bool,
    },
}

impl<'a, S: Read> BodyReader<'a, S> {
    pub fn from_head(stream: &'a mut PrefixedStream<S>, head: &HttpHead) -> Result<Self, &'static str> {
        if head.is_chunked() {
            Ok(Self::Chunked {
                stream,
                chunk_remaining: 0,
                done: false,
            })
        } else {
            let len = head.content_length().unwrap_or(0);
            Ok(Self::Fixed {
                stream,
                remaining: len,
            })
        }
    }

    pub fn read_all_bounded(&mut self, max_bytes: usize) -> Result<Vec<u8>, ReadBodyError> {
        let mut out = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = self.read(&mut buf).map_err(ReadBodyError::Io)?;
            if n == 0 {
                break;
            }
            if out.len() + n > max_bytes {
                return Err(ReadBodyError::TooLarge);
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    pub fn drain(&mut self) {
        let mut buf = [0u8; 8192];
        while let Ok(n) = self.read(&mut buf) {
            if n == 0 {
                break;
            }
        }
    }
}

pub enum ReadBodyError {
    TooLarge,
    Io(io::Error),
}

impl<S: Read> Read for BodyReader<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Fixed { stream, remaining } => {
                if *remaining == 0 || buf.is_empty() {
                    return Ok(0);
                }
                let cap = (*remaining).min(buf.len() as u64) as usize;
                let n = stream.read(&mut buf[..cap])?;
                *remaining -= n as u64;
                Ok(n)
            }
            Self::Chunked { stream, chunk_remaining, done } => {
                if *done || buf.is_empty() {
                    return Ok(0);
                }
                if *chunk_remaining == 0 {
                    let line = read_crlf_line(stream)?;
                    let hex = line.split(';').next().unwrap_or("").trim();
                    let size = usize::from_str_radix(hex, 16)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
                    if size == 0 {
                        // Пропускаем трейлеры до пустой строки.
                        while !read_crlf_line(stream)?.is_empty() {}
                        *done = true;
                        return Ok(0);
                    }
                    *chunk_remaining = size;
                }
                let cap = (*chunk_remaining).min(buf.len());
                let n = stream.read(&mut buf[..cap])?;
                if n == 0 {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated chunk"));
                }
                *chunk_remaining -= n;
                if *chunk_remaining == 0 {
                    let mut crlf = [0u8; 2];
                    stream.read_exact(&mut crlf)?;
                }
                Ok(n)
            }
        }
    }
}

fn read_crlf_line<R: Read>(r: &mut R) -> io::Result<String> {
    let mut bytes = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    loop {
        if bytes.len() > 4096 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        r.read_exact(&mut b)?;
        if b[0] == b'\n' {
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
            return String::from_utf8(bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-utf8 line"));
        }
        bytes.push(b[0]);
    }
}

pub fn parse_byte_range(header: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') || total_len == 0 {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.is_empty() {
        total_len - 1
    } else {
        let e: u64 = end_s.parse().ok()?;
        if e < start {
            return None;
        }
        e.min(total_len - 1)
    };
    Some((start, end))
}

pub fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        206 => "Partial Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

pub fn write_response<W: Write>(
    w: &mut W,
    status: u16,
    headers: &[(&str, &str)],
    body: &[u8],
    close: bool,
) -> io::Result<()> {
    let reason = status_reason(status);
    let conn = if close { "close" } else { "keep-alive" };
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: {conn}\r\n",
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    w.write_all(head.as_bytes())?;
    if !body.is_empty() {
        w.write_all(body)?;
    }
    w.flush()
}

pub fn write_json<W: Write>(
    w: &mut W,
    status: u16,
    headers: &[(&str, &str)],
    value: &serde_json::Value,
    close: bool,
) -> io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_default();
    let mut all = Vec::with_capacity(headers.len() + 1);
    all.push(("Content-Type", "application/json"));
    all.extend_from_slice(headers);
    write_response(w, status, &all, &body, close)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges() {
        assert_eq!(parse_byte_range("bytes=0-9", 100), Some((0, 9)));
        assert_eq!(parse_byte_range("bytes=50-", 100), Some((50, 99)));
        assert_eq!(parse_byte_range("bytes=-10", 100), Some((90, 99)));
        assert_eq!(parse_byte_range("bytes=50-500", 100), Some((50, 99)));
        assert_eq!(parse_byte_range("bytes=100-110", 100), None);
        assert_eq!(parse_byte_range("bytes=20-10", 100), None);
        assert_eq!(parse_byte_range("bytes=-0", 100), None);
    }
}
