"""Role A (1212 Upstream Pooling Edition): HTTP relay proxy with Keep-Alive framing.

Adds `keep_alive` support to `build_upstream_request()` and `recv_response()` so
upstream TCP/TLS connections can be pooled and reused safely across requests.
"""
import select
import socket

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8888
TIMEOUT = 10  # seconds, for both client and upstream sockets
BUF_SIZE = 4096
MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 10 * 1024 * 1024


class RequestTooLargeError(ValueError):
    """Raised when an incoming HTTP request exceeds header or body size bounds."""

    def __init__(self, message, status_code=431, reason="Request Header Fields Too Large"):
        super().__init__(message)
        self.status_code = status_code
        self.reason = reason


def recv_request(conn, max_header_bytes=MAX_HEADER_BYTES, max_body_bytes=MAX_BODY_BYTES):
    """Read one HTTP request: bounded headers until a blank line, then bounded Content-Length bytes of body."""
    data = bytearray()
    while True:
        sep = data.find(b"\r\n\r\n")
        if sep == -1:
            if len(data) > max_header_bytes:
                raise RequestTooLargeError(
                    f"HTTP header exceeds {max_header_bytes} bytes",
                    431,
                    "Request Header Fields Too Large",
                )
            chunk = conn.recv(BUF_SIZE)
            if not chunk:
                return b"", b""
            data.extend(chunk)
        else:
            if sep > max_header_bytes:
                raise RequestTooLargeError(
                    f"HTTP header exceeds {max_header_bytes} bytes",
                    431,
                    "Request Header Fields Too Large",
                )
            break

    head = bytes(data[:sep])
    body = bytearray(data[sep + 4:])
    length = 0
    is_chunked = False
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        lname = name.strip().lower()
        lval = value.strip().lower()
        if lname == b"transfer-encoding" and b"chunked" in lval:
            is_chunked = True
        elif lname == b"content-length":
            length = int(lval)
            if length < 0:
                raise ValueError("negative Content-Length")
            if length > max_body_bytes:
                raise RequestTooLargeError(
                    f"HTTP body exceeds {max_body_bytes} bytes",
                    413,
                    "Payload Too Large",
                )
    if is_chunked:
        try:
            chunked_body, complete = _recv_chunked_body(conn, body, max_body_bytes=max_body_bytes)
        except RequestTooLargeError as exc:
            raise RequestTooLargeError(str(exc), 413, "Payload Too Large") from exc
        if not complete:
            raise ValueError("incomplete chunked HTTP request body")
        return head, chunked_body
    if len(body) > max_body_bytes:
        raise RequestTooLargeError(
            f"HTTP body exceeds {max_body_bytes} bytes",
            413,
            "Payload Too Large",
        )
    while len(body) < length:
        chunk = conn.recv(min(BUF_SIZE, length - len(body)))
        if not chunk:
            break
        body.extend(chunk)
    return head, bytes(body)


def _read_exact_from_buf(conn, buf, n):
    """Read until `buf` contains at least `n` bytes or EOF; returns (bytes_read, eof)."""
    while len(buf) < n:
        chunk = conn.recv(max(BUF_SIZE, min(65536, n - len(buf))))
        if not chunk:
            out = bytes(buf)
            buf.clear()
            return out, True
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out, False


def _read_line_from_buf(conn, buf, max_bytes=8192):
    """Read one CRLF-terminated line from `buf` / `conn`; returns (line_with_crlf, eof)."""
    while True:
        idx = buf.find(b"\r\n")
        if idx != -1:
            end = idx + 2
            line = bytes(buf[:end])
            del buf[:end]
            return line, False
        if len(buf) > max_bytes:
            raise ValueError("HTTP chunk line exceeds maximum length")
        chunk = conn.recv(BUF_SIZE)
        if not chunk:
            line = bytes(buf)
            buf.clear()
            return line, True
        buf.extend(chunk)


def _recv_chunked_body(conn, buf, max_body_bytes=MAX_BODY_BYTES):
    """Read a complete HTTP/1.1 chunked body into raw chunked wire bytes; returns (body_bytes, complete)."""
    raw = bytearray()
    total_decoded = 0
    while True:
        size_line, eof = _read_line_from_buf(conn, buf)
        if eof and not size_line:
            return bytes(raw), False
        raw.extend(size_line)
        if not size_line.endswith(b"\r\n"):
            return bytes(raw), False
        size_token = size_line[:-2].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            return bytes(raw), False
        if chunk_size < 0:
            return bytes(raw), False
        if chunk_size == 0:
            # Consume optional trailer headers until empty line "\r\n"
            while True:
                trailer, t_eof = _read_line_from_buf(conn, buf)
                if t_eof and not trailer:
                    return bytes(raw), False
                raw.extend(trailer)
                if trailer == b"\r\n":
                    return bytes(raw), True
                if not trailer.endswith(b"\r\n"):
                    return bytes(raw), False
        total_decoded += chunk_size
        if total_decoded > max_body_bytes:
            raise RequestTooLargeError(
                f"HTTP chunked body exceeds {max_body_bytes} bytes",
                502,
                "Bad Gateway",
            )
        chunk_data, d_eof = _read_exact_from_buf(conn, buf, chunk_size + 2)
        raw.extend(chunk_data)
        if d_eof or len(chunk_data) < chunk_size + 2 or not chunk_data.endswith(b"\r\n"):
            return bytes(raw), False


def recv_response(conn, method="GET", max_header_bytes=MAX_HEADER_BYTES, max_body_bytes=MAX_BODY_BYTES):
    """
    Read exactly one HTTP response from a (possibly pooled) upstream socket.

    Returns (raw_response_bytes, can_keep_alive):
      - Uses Content-Length, Transfer-Encoding: chunked, or bodyless status rules
        (HEAD, 1xx, 204, 304) to determine message boundary without closing.
      - Falls back to EOF read (can_keep_alive=False) when neither framing header exists.
    """
    buf = bytearray()
    while True:
        sep = buf.find(b"\r\n\r\n")
        if sep != -1:
            if sep > max_header_bytes:
                raise RequestTooLargeError(
                    f"HTTP response header exceeds {max_header_bytes} bytes",
                    502,
                    "Bad Gateway",
                )
            break
        if len(buf) > max_header_bytes:
            raise RequestTooLargeError(
                f"HTTP response header exceeds {max_header_bytes} bytes",
                502,
                "Bad Gateway",
            )
        chunk = conn.recv(BUF_SIZE)
        if not chunk:
            return bytes(buf), False
        buf.extend(chunk)

    head = bytes(buf[:sep])
    del buf[:sep + 4]
    lines = head.split(b"\r\n")
    status_parts = lines[0].split(b" ", 2)
    proto = status_parts[0].upper() if status_parts else b"HTTP/1.1"
    code = status_parts[1] if len(status_parts) > 1 else b""

    conn_hdr = b""
    content_length = None
    is_chunked = False
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        lname = name.strip().lower()
        lval = value.strip().lower()
        if lname == b"connection":
            conn_hdr = lval
        elif lname == b"content-length":
            try:
                parsed_len = int(lval)
                if parsed_len >= 0:
                    content_length = parsed_len
            except ValueError:
                pass
        elif lname == b"transfer-encoding" and b"chunked" in lval:
            is_chunked = True

    if b"close" in conn_hdr:
        can_keep_alive = False
    elif b"keep-alive" in conn_hdr:
        can_keep_alive = True
    else:
        can_keep_alive = proto.startswith(b"HTTP/1.1")

    no_body = (
        method.upper() == "HEAD"
        or code in (b"204", b"304")
        or code.startswith(b"1")
    )
    if no_body:
        return head + b"\r\n\r\n", can_keep_alive

    if is_chunked:
        body, complete = _recv_chunked_body(conn, buf, max_body_bytes=max_body_bytes)
        return head + b"\r\n\r\n" + body, (can_keep_alive and complete)

    if content_length is not None:
        if content_length > max_body_bytes:
            raise RequestTooLargeError(
                f"HTTP response body exceeds {max_body_bytes} bytes",
                502,
                "Bad Gateway",
            )
        body, eof = _read_exact_from_buf(conn, buf, content_length)
        complete = (not eof) and (len(body) == content_length)
        return head + b"\r\n\r\n" + body, (can_keep_alive and complete)

    # No Content-Length and not chunked: must read until origin closes (EOF)
    while True:
        chunk = conn.recv(BUF_SIZE)
        if not chunk:
            break
        buf.extend(chunk)
    return head + b"\r\n\r\n" + bytes(buf), False


def parse_target(head):
    """Split 'GET http://host:port/path HTTP/1.1' into its parts."""
    request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    method, url, version = request_line.split(" ", 2)
    if url.startswith("http://"):
        url = url[len("http://"):]
    host_port, _, path = url.partition("/")
    host, _, port = host_port.partition(":")
    return method, host, int(port or 80), "/" + path, version


def build_upstream_request(head, body, method, path, version, keep_alive=False):
    """Rewrite the request for the origin server: origin-form path and Connection header."""
    req_version = "HTTP/1.1" if keep_alive else version
    lines = [f"{method} {path} {req_version}".encode("latin-1")]
    for line in head.split(b"\r\n")[1:]:
        name = line.partition(b":")[0].strip().lower()
        if name not in (b"connection", b"proxy-connection", b"keep-alive"):
            lines.append(line)
    lines.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def send_error(conn, code, reason):
    body = f"{code} {reason}\n".encode()
    response = (
        f"HTTP/1.1 {code} {reason}\r\n"
        f"Content-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode() + body
    try:
        conn.sendall(response)
    except OSError:
        pass


def tunnel(client, upstream):
    """Relay raw bytes both ways until either side closes. HTTPS stays encrypted, so no parsing or caching."""
    sockets = [client, upstream]
    while True:
        readable, _, _ = select.select(sockets, [], [], TIMEOUT)
        if not readable:
            return
        for src in readable:
            dst = upstream if src is client else client
            data = src.recv(BUF_SIZE)
            if not data:
                return
            dst.sendall(data)
