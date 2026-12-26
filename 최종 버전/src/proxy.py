"""Role A (1212 Upstream Pooling Edition): HTTP relay proxy with Keep-Alive framing.

Adds `keep_alive` support to `build_upstream_request()` and `recv_response()` so
upstream TCP/TLS connections can be pooled and reused safely across requests.
"""
import re
import select
import socket

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8888
TIMEOUT = 10  # seconds, for both client and upstream sockets
BUF_SIZE = 65536
MAX_HEADER_BYTES = 64 * 1024
MAX_BODY_BYTES = 10 * 1024 * 1024

_HEADER_NAME_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CHUNK_SIZE_RE = re.compile(rb"^[0-9A-Fa-f]{1,16}$")

_PROTECTED_END_TO_END_HEADERS = frozenset({
    b"host",
    b"content-length",
    b"transfer-encoding",
    b"cookie",
    b"authorization",
    b"set-cookie",
    b"cache-control",
    b"pragma",
    b"expires",
    b"vary",
    b"etag",
    b"last-modified",
    b"age",
    b"date",
    b"content-type",
    b"content-encoding",
    b"content-disposition",
    b"content-range",
    b"range",
    b"if-none-match",
    b"if-modified-since",
    b"if-match",
    b"if-unmodified-since",
    b"if-range",
    b"location",
    b"www-authenticate",
    b"content-security-policy",
    b"strict-transport-security",
    b"access-control-allow-origin",
    b"access-control-allow-credentials",
    b"origin",
})

_FORBIDDEN_CONNECTION_TOKENS = frozenset({
    b"host",
    b"content-length",
    b"transfer-encoding",
})


def _validate_header_block(head: bytes, is_request: bool = True) -> list:
    """Validate RFC 9112 CRLF-only lines, no NUL/bare CR/LF, and strict token header names (no space before ':')."""
    if b"\x00" in head:
        raise ValueError("NUL byte in HTTP header")
    lines = head.split(b"\r\n")
    if not lines or not lines[0]:
        raise ValueError("empty HTTP start-line")
    for line in lines:
        if b"\n" in line or b"\r" in line:
            raise ValueError("bare CR or LF in HTTP header")
    for line in lines[1:]:
        if b":" not in line:
            raise ValueError("malformed HTTP header line without colon")
        raw_name, _, _ = line.partition(b":")
        if not raw_name or not _HEADER_NAME_RE.match(raw_name):
            raise ValueError("invalid HTTP header field name or whitespace before colon")
    return lines


def _parse_transfer_encoding_tokens(te_values: list) -> list:
    tokens = []
    for val in te_values:
        for tok in val.split(b","):
            t = tok.strip(b" \t").lower()
            if t:
                tokens.append(t)
    return tokens


def _parse_chunk_size(size_line_no_crlf: bytes):
    """Parse strict RFC 9112 chunk-size = 1*HEXDIG (rejects 0x, +, -, _, bare CR/LF/NUL)."""
    if b"\r" in size_line_no_crlf or b"\n" in size_line_no_crlf or b"\x00" in size_line_no_crlf:
        return None
    size_part = size_line_no_crlf.split(b";", 1)[0].strip(b" \t")
    if not _CHUNK_SIZE_RE.match(size_part):
        return None
    return int(size_part, 16)


class RequestTooLargeError(ValueError):
    """Raised when an incoming HTTP request exceeds header or body size bounds."""

    def __init__(self, message, status_code=431, reason="Request Header Fields Too Large"):
        super().__init__(message)
        self.status_code = status_code
        self.reason = reason


class StreamRelayError(OSError):
    """Raised when an error occurs AFTER streaming response bytes have already been sent to client."""
    pass


def recv_request(conn, max_header_bytes=MAX_HEADER_BYTES, max_body_bytes=MAX_BODY_BYTES, buf=None):
    """Read one HTTP request: bounded headers until a blank line, then exact body bytes.

    When a shared `buf` (bytearray) is supplied across Keep-Alive calls on the same socket,
    any pipelined bytes belonging to subsequent requests remain preserved in `buf`.
    """
    data = buf if buf is not None else bytearray()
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
    del data[:sep + 4]

    lines = _validate_header_block(head, is_request=True)
    first_line = lines[0]
    method = first_line.split(b" ", 1)[0].strip().upper()
    length = 0
    has_content_length = False
    has_transfer_encoding = False
    te_values = []
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        lname = name.lower()
        lval = value.strip(b" \t").lower()
        if lname == b"connection":
            for tok in lval.split(b","):
                t = tok.strip(b" \t")
                if t in _FORBIDDEN_CONNECTION_TOKENS:
                    raise ValueError(f"forbidden framing header in Connection: {t!r}")
        elif lname == b"transfer-encoding":
            has_transfer_encoding = True
            te_values.append(lval)
        elif lname == b"content-length":
            if not (lval.isascii() and lval.isdigit()):
                raise ValueError("invalid Content-Length")
            parsed_length = int(lval)
            if has_content_length and parsed_length != length:
                raise ValueError("conflicting Content-Length headers")
            length = parsed_length
            has_content_length = True
            if length > max_body_bytes:
                raise RequestTooLargeError(
                    f"HTTP body exceeds {max_body_bytes} bytes",
                    413,
                    "Payload Too Large",
                )
    if has_transfer_encoding and has_content_length:
        raise ValueError("conflicting Content-Length and Transfer-Encoding headers")
    is_chunked = False
    if has_transfer_encoding:
        te_tokens = _parse_transfer_encoding_tokens(te_values)
        if te_tokens != [b"chunked"]:
            raise ValueError("unsupported or invalid request Transfer-Encoding")
        is_chunked = True
    if is_chunked:
        try:
            chunked_body, complete = _recv_chunked_body(conn, data, max_body_bytes=max_body_bytes)
        except RequestTooLargeError as exc:
            raise RequestTooLargeError(str(exc), 413, "Payload Too Large") from exc
        if not complete:
            raise ValueError("incomplete chunked HTTP request body")
        return head, chunked_body
    if has_content_length:
        while len(data) < length:
            chunk = conn.recv(min(BUF_SIZE, length - len(data)))
            if not chunk:
                raise ValueError("incomplete HTTP request body")
            data.extend(chunk)
        req_body = bytes(data[:length])
        del data[:length]
        return head, req_body
    if method == b"CONNECT":
        if len(data) > max_body_bytes:
            raise RequestTooLargeError(
                f"HTTP body exceeds {max_body_bytes} bytes",
                413,
                "Payload Too Large",
            )
        early = bytes(data)
        data.clear()
        return head, early
    # RFC 9112 §6.3: requests without Transfer-Encoding or Content-Length have 0-byte body;
    # keep any buffered pipelined bytes intact in `data` for the next recv_request() call.
    return head, b""


def _read_exact_from_buf(conn, buf, n):
    """Read until `buf` contains at least `n` bytes or EOF; returns (bytes_read, eof)."""
    while len(buf) < n:
        chunk = conn.recv(min(BUF_SIZE, n - len(buf)))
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


def _recv_chunked_body(conn, buf, max_body_bytes=MAX_BODY_BYTES, max_trailer_bytes=MAX_HEADER_BYTES):
    """Read a complete HTTP/1.1 chunked body into raw chunked wire bytes; returns (body_bytes, complete)."""
    raw = bytearray()
    total_decoded = 0
    max_wire_bytes = max_body_bytes + max_trailer_bytes + 65536
    while True:
        size_line, eof = _read_line_from_buf(conn, buf)
        if eof and not size_line:
            return bytes(raw), False
        raw.extend(size_line)
        if len(raw) > max_wire_bytes:
            raise RequestTooLargeError(
                f"HTTP chunked wire payload exceeds {max_wire_bytes} bytes",
                502,
                "Bad Gateway",
            )
        if not size_line.endswith(b"\r\n"):
            return bytes(raw), False
        chunk_size = _parse_chunk_size(size_line[:-2])
        if chunk_size is None:
            return bytes(raw), False
        if chunk_size == 0:
            # Consume optional trailer headers until empty line "\r\n", bounded by max_trailer_bytes
            trailer_bytes = 0
            while True:
                trailer, t_eof = _read_line_from_buf(conn, buf)
                if t_eof and not trailer:
                    return bytes(raw), False
                trailer_bytes += len(trailer)
                if trailer_bytes > max_trailer_bytes:
                    raise RequestTooLargeError(
                        f"HTTP chunked trailers exceed {max_trailer_bytes} bytes",
                        502,
                        "Bad Gateway",
                    )
                raw.extend(trailer)
                if trailer == b"\r\n":
                    return bytes(raw), True
                if not trailer.endswith(b"\r\n"):
                    return bytes(raw), False
                t_inner = trailer[:-2]
                if b"\r" in t_inner or b"\n" in t_inner or b"\x00" in t_inner:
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
        if len(raw) > max_wire_bytes:
            raise RequestTooLargeError(
                f"HTTP chunked wire payload exceeds {max_wire_bytes} bytes",
                502,
                "Bad Gateway",
            )
        if d_eof or len(chunk_data) < chunk_size + 2 or not chunk_data.endswith(b"\r\n"):
            return bytes(raw), False


def is_complete_chunked_body(body: bytes) -> bool:
    """Validate that `body` contains a complete HTTP/1.1 chunked payload (including optional trailers)."""
    pos = 0
    end = len(body)
    while True:
        crlf = body.find(b"\r\n", pos)
        if crlf == -1:
            return False
        chunk_size = _parse_chunk_size(body[pos:crlf])
        if chunk_size is None:
            return False
        pos = crlf + 2
        if chunk_size == 0:
            while True:
                t_crlf = body.find(b"\r\n", pos)
                if t_crlf == -1:
                    return False
                if t_crlf == pos:
                    return (t_crlf + 2) == end
                t_inner = body[pos:t_crlf]
                if b"\r" in t_inner or b"\n" in t_inner or b"\x00" in t_inner:
                    return False
                pos = t_crlf + 2
        if pos + chunk_size + 2 > end:
            return False
        if body[pos + chunk_size : pos + chunk_size + 2] != b"\r\n":
            return False
        pos += chunk_size + 2


def recv_response(conn, method="GET", max_header_bytes=MAX_HEADER_BYTES, max_body_bytes=MAX_BODY_BYTES):
    """
    Read exactly one HTTP response from a (possibly pooled) upstream socket.

    Returns (raw_response_bytes, can_keep_alive):
      - Skips interim 1xx responses (other than 101 Switching Protocols) per RFC 9112
        so pooled upstream sockets never desynchronize.
      - Uses Content-Length, Transfer-Encoding: chunked, or bodyless status rules
        (HEAD, 204, 304) to determine message boundary without closing.
      - Falls back to bounded EOF read (can_keep_alive=False) when neither framing header exists.
    """
    buf = bytearray()
    interim_count = 0
    while True:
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
        lines = _validate_header_block(head, is_request=False)
        status_parts = lines[0].split(b" ", 2)
        proto = status_parts[0].upper() if status_parts else b"HTTP/1.1"
        code = status_parts[1] if len(status_parts) > 1 else b""

        if code == b"101":
            return head + b"\r\n\r\n", False
        if code.startswith(b"1"):
            interim_count += 1
            if interim_count > 8:
                raise ValueError("too many interim 1xx HTTP responses")
            continue
        break

    conn_tokens = set()
    content_length = None
    has_transfer_encoding = False
    te_values = []
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        lname = name.lower()
        lval = value.strip(b" \t").lower()
        if lname == b"connection":
            for tok in lval.split(b","):
                tok = tok.strip(b" \t")
                if tok:
                    conn_tokens.add(tok)
        elif lname == b"content-length":
            if not (lval.isascii() and lval.isdigit()):
                raise ValueError("invalid upstream Content-Length")
            parsed_cl = int(lval)
            if content_length is not None and parsed_cl != content_length:
                raise ValueError("conflicting upstream Content-Length headers")
            content_length = parsed_cl
        elif lname == b"transfer-encoding":
            has_transfer_encoding = True
            te_values.append(lval)

    if has_transfer_encoding and content_length is not None:
        raise ValueError("conflicting upstream Transfer-Encoding and Content-Length")
    is_chunked = False
    if has_transfer_encoding:
        te_tokens = _parse_transfer_encoding_tokens(te_values)
        if not te_tokens or te_tokens[-1] != b"chunked" or te_tokens.count(b"chunked") != 1:
            raise ValueError("invalid upstream Transfer-Encoding")
        is_chunked = True

    if b"close" in conn_tokens:
        can_keep_alive = False
    elif b"keep-alive" in conn_tokens:
        can_keep_alive = True
    else:
        can_keep_alive = proto.startswith(b"HTTP/1.1")

    no_body = method.upper() == "HEAD" or code in (b"204", b"304")
    if no_body:
        return head + b"\r\n\r\n", (can_keep_alive and len(buf) == 0)

    if is_chunked:
        body, complete = _recv_chunked_body(conn, buf, max_body_bytes=max_body_bytes)
        return head + b"\r\n\r\n" + body, (can_keep_alive and complete and len(buf) == 0)

    if content_length is not None:
        if content_length > max_body_bytes:
            raise RequestTooLargeError(
                f"HTTP response body exceeds {max_body_bytes} bytes",
                502,
                "Bad Gateway",
            )
        body, eof = _read_exact_from_buf(conn, buf, content_length)
        complete = (not eof) and (len(body) == content_length)
        return head + b"\r\n\r\n" + body, (can_keep_alive and complete and len(buf) == 0)

    # No Content-Length and not chunked: must read until origin closes (EOF), bounded by max_body_bytes
    if len(buf) > max_body_bytes:
        raise RequestTooLargeError(
            f"HTTP response body exceeds {max_body_bytes} bytes",
            502,
            "Bad Gateway",
        )
    while True:
        chunk = conn.recv(BUF_SIZE)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > max_body_bytes:
            raise RequestTooLargeError(
                f"HTTP response body exceeds {max_body_bytes} bytes",
                502,
                "Bad Gateway",
            )
    return head + b"\r\n\r\n" + bytes(buf), False


def _stream_exact_bytes(conn, buf, client_sock, total_bytes):
    """Stream exact `total_bytes` from `buf`/`conn` directly to `client_sock` without buffering full body."""
    rem = total_bytes
    sent = 0
    if buf and rem > 0:
        take = min(len(buf), rem)
        try:
            client_sock.sendall(memoryview(buf)[:take])
        except OSError as exc:
            raise StreamRelayError(str(exc)) from exc
        del buf[:take]
        rem -= take
        sent += take
    while rem > 0:
        try:
            chunk = conn.recv(min(BUF_SIZE, rem))
        except OSError as exc:
            raise StreamRelayError(str(exc)) from exc
        if not chunk:
            return sent, False
        try:
            client_sock.sendall(chunk)
        except OSError as exc:
            raise StreamRelayError(str(exc)) from exc
        rem -= len(chunk)
        sent += len(chunk)
    return sent, True


def _stream_chunked_remaining(conn, buf, client_sock, pending_chunk_rem=0, max_trailer_bytes=MAX_HEADER_BYTES):
    """Stream remaining HTTP/1.1 chunked payload directly to `client_sock` with no total body size cap."""
    sent = 0
    if pending_chunk_rem > 0:
        n, ok = _stream_exact_bytes(conn, buf, client_sock, pending_chunk_rem)
        sent += n
        if not ok:
            return sent, False
    while True:
        try:
            size_line, eof = _read_line_from_buf(conn, buf)
        except (OSError, ValueError) as exc:
            raise StreamRelayError(str(exc)) from exc
        if eof and not size_line:
            return sent, False
        if not size_line.endswith(b"\r\n"):
            return sent, False
        chunk_size = _parse_chunk_size(size_line[:-2])
        if chunk_size is None:
            return sent, False
        try:
            client_sock.sendall(size_line)
        except OSError as exc:
            raise StreamRelayError(str(exc)) from exc
        sent += len(size_line)
        if chunk_size == 0:
            trailer_bytes = 0
            while True:
                try:
                    trailer, t_eof = _read_line_from_buf(conn, buf)
                except (OSError, ValueError) as exc:
                    raise StreamRelayError(str(exc)) from exc
                if t_eof and not trailer:
                    return sent, False
                trailer_bytes += len(trailer)
                if trailer_bytes > max_trailer_bytes:
                    raise StreamRelayError("HTTP chunked trailers exceed maximum length")
                try:
                    client_sock.sendall(trailer)
                except OSError as exc:
                    raise StreamRelayError(str(exc)) from exc
                sent += len(trailer)
                if trailer == b"\r\n":
                    return sent, True
                if not trailer.endswith(b"\r\n"):
                    return sent, False
                t_inner = trailer[:-2]
                if b"\r" in t_inner or b"\n" in t_inner or b"\x00" in t_inner:
                    return sent, False
        n, ok = _stream_exact_bytes(conn, buf, client_sock, chunk_size + 2)
        sent += n
        if not ok:
            return sent, False


def relay_response_or_buffer(
    conn,
    client_sock,
    method="GET",
    max_header_bytes=MAX_HEADER_BYTES,
    max_buffer_bytes=MAX_BODY_BYTES,
    decide_buffer_fn=None,
    format_head_fn=None,
    meta_out=None,
):
    """
    Hybrid HTTP response receiver:
      - Reads & validates upstream headers first (skipping interim 1xx).
      - If headers indicate the response is uncacheable or exceeds `max_buffer_bytes`,
        immediately streams headers + body directly to `client_sock` (near-0ms TTFB, no 10MB cap).
      - If headers look cacheable, buffers up to `max_buffer_bytes`; if chunked/EOF body
        exceeds `max_buffer_bytes` mid-transfer, seamlessly spills over to streaming.

    Returns (raw_response_or_None, can_keep_alive_upstream, streamed_info_or_None).
    """
    buf = bytearray()
    interim_count = 0
    while True:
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
                return bytes(buf), False, None
            buf.extend(chunk)

        head = bytes(buf[:sep])
        del buf[:sep + 4]
        lines = _validate_header_block(head, is_request=False)
        status_parts = lines[0].split(b" ", 2)
        proto = status_parts[0].upper() if status_parts else b"HTTP/1.1"
        code = status_parts[1] if len(status_parts) > 1 else b""

        if code == b"101":
            if meta_out is not None:
                meta_out["framed_complete"] = True
                meta_out["truncated"] = False
            return head + b"\r\n\r\n", False, None
        if code.startswith(b"1"):
            interim_count += 1
            if interim_count > 8:
                raise ValueError("too many interim 1xx HTTP responses")
            continue
        break

    conn_tokens = set()
    content_length = None
    has_transfer_encoding = False
    te_values = []
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        lname = name.lower()
        lval = value.strip(b" \t").lower()
        if lname == b"connection":
            for tok in lval.split(b","):
                tok = tok.strip(b" \t")
                if tok:
                    conn_tokens.add(tok)
        elif lname == b"content-length":
            if not (lval.isascii() and lval.isdigit()):
                raise ValueError("invalid upstream Content-Length")
            parsed_cl = int(lval)
            if content_length is not None and parsed_cl != content_length:
                raise ValueError("conflicting upstream Content-Length headers")
            content_length = parsed_cl
        elif lname == b"transfer-encoding":
            has_transfer_encoding = True
            te_values.append(lval)

    if has_transfer_encoding and content_length is not None:
        raise ValueError("conflicting upstream Transfer-Encoding and Content-Length")
    is_chunked = False
    if has_transfer_encoding:
        te_tokens = _parse_transfer_encoding_tokens(te_values)
        if not te_tokens or te_tokens[-1] != b"chunked" or te_tokens.count(b"chunked") != 1:
            raise ValueError("invalid upstream Transfer-Encoding")
        is_chunked = True

    if b"close" in conn_tokens:
        can_keep_alive = False
    elif b"keep-alive" in conn_tokens:
        can_keep_alive = True
    else:
        can_keep_alive = proto.startswith(b"HTTP/1.1")

    no_body = method.upper() == "HEAD" or code in (b"204", b"304")
    if no_body:
        if meta_out is not None:
            meta_out["framed_complete"] = True
            meta_out["truncated"] = False
        return head + b"\r\n\r\n", (can_keep_alive and len(buf) == 0), None

    should_buffer = True
    skip_reason = None
    if decide_buffer_fn is not None:
        should_buffer, skip_reason = decide_buffer_fn(head, code, content_length, is_chunked)

    if should_buffer and content_length is not None and content_length > max_buffer_bytes:
        should_buffer = False
        skip_reason = "oversize"

    def _begin_stream(known_length):
        if format_head_fn is not None:
            wire_head, keep_cli, _ = format_head_fn(head, known_length)
        else:
            wire_head, keep_cli = head + b"\r\n\r\n", False
        try:
            client_sock.sendall(wire_head)
        except OSError as exc:
            raise StreamRelayError(str(exc)) from exc
        return keep_cli

    # --- Fast-path immediate streaming for uncacheable or oversize responses ---
    if not should_buffer:
        if is_chunked:
            keep_cli = _begin_stream(0)
            sent, complete = _stream_chunked_remaining(conn, buf, client_sock)
            info = {
                "client_keep_alive": keep_cli and complete,
                "skip_reason": skip_reason or "uncacheable",
                "status_code": code,
                "bytes_streamed": sent,
            }
            return None, (can_keep_alive and complete and len(buf) == 0), info
        if content_length is not None:
            keep_cli = _begin_stream(content_length)
            sent, complete = _stream_exact_bytes(conn, buf, client_sock, content_length)
            info = {
                "client_keep_alive": keep_cli and complete,
                "skip_reason": skip_reason or "uncacheable",
                "status_code": code,
                "bytes_streamed": sent,
            }
            return None, (can_keep_alive and complete and len(buf) == 0), info
        # EOF-delimited uncacheable response
        _begin_stream(None)
        sent = 0
        if buf:
            try:
                client_sock.sendall(buf)
            except OSError as exc:
                raise StreamRelayError(str(exc)) from exc
            sent += len(buf)
            buf.clear()
        while True:
            try:
                chunk = conn.recv(BUF_SIZE)
            except OSError as exc:
                raise StreamRelayError(str(exc)) from exc
            if not chunk:
                break
            try:
                client_sock.sendall(chunk)
            except OSError as exc:
                raise StreamRelayError(str(exc)) from exc
            sent += len(chunk)
        info = {
            "client_keep_alive": False,
            "skip_reason": skip_reason or "uncacheable",
            "status_code": code,
            "bytes_streamed": sent,
        }
        return None, False, info

    # --- Buffer path (with seamless spill-to-stream if chunked/EOF exceeds max_buffer_bytes) ---
    def _mark_meta(framed_complete, truncated):
        if meta_out is not None:
            meta_out["framed_complete"] = bool(framed_complete)
            meta_out["truncated"] = bool(truncated)

    if content_length is not None:
        body, eof = _read_exact_from_buf(conn, buf, content_length)
        complete = (not eof) and (len(body) == content_length)
        _mark_meta(complete, not complete)
        return head + b"\r\n\r\n" + body, (can_keep_alive and complete and len(buf) == 0), None

    if is_chunked:
        raw = bytearray()
        total_decoded = 0
        max_wire_bytes = max_buffer_bytes + max_header_bytes + 65536
        while True:
            size_line, eof = _read_line_from_buf(conn, buf)
            if eof and not size_line:
                _mark_meta(False, True)
                return head + b"\r\n\r\n" + bytes(raw), False, None
            if not size_line.endswith(b"\r\n"):
                raw.extend(size_line)
                _mark_meta(False, True)
                return head + b"\r\n\r\n" + bytes(raw), False, None
            chunk_size = _parse_chunk_size(size_line[:-2])
            if chunk_size is None:
                raw.extend(size_line)
                _mark_meta(False, True)
                return head + b"\r\n\r\n" + bytes(raw), False, None
            if chunk_size == 0:
                raw.extend(size_line)
                trailer_bytes = 0
                while True:
                    trailer, t_eof = _read_line_from_buf(conn, buf)
                    if t_eof and not trailer:
                        _mark_meta(False, True)
                        return head + b"\r\n\r\n" + bytes(raw), False, None
                    trailer_bytes += len(trailer)
                    if trailer_bytes > max_header_bytes:
                        raise RequestTooLargeError(
                            f"HTTP chunked trailers exceed {max_header_bytes} bytes",
                            502,
                            "Bad Gateway",
                        )
                    raw.extend(trailer)
                    if trailer == b"\r\n":
                        _mark_meta(True, False)
                        return head + b"\r\n\r\n" + bytes(raw), (can_keep_alive and len(buf) == 0), None
                    if not trailer.endswith(b"\r\n"):
                        _mark_meta(False, True)
                        return head + b"\r\n\r\n" + bytes(raw), False, None
                    t_inner = trailer[:-2]
                    if b"\r" in t_inner or b"\n" in t_inner or b"\x00" in t_inner:
                        _mark_meta(False, True)
                        return head + b"\r\n\r\n" + bytes(raw), False, None
            if (total_decoded + chunk_size) > max_buffer_bytes or (len(raw) + len(size_line) + chunk_size + 2) > max_wire_bytes:
                # Spill over seamlessly to streaming without dropping the transfer
                keep_cli = _begin_stream(0)
                try:
                    if raw:
                        client_sock.sendall(raw)
                    client_sock.sendall(size_line)
                except OSError as exc:
                    raise StreamRelayError(str(exc)) from exc
                sent_prefix = len(raw) + len(size_line)
                sent_rest, complete = _stream_chunked_remaining(
                    conn, buf, client_sock, pending_chunk_rem=chunk_size + 2
                )
                info = {
                    "client_keep_alive": keep_cli and complete,
                    "skip_reason": "oversize",
                    "status_code": code,
                    "bytes_streamed": sent_prefix + sent_rest,
                }
                return None, (can_keep_alive and complete and len(buf) == 0), info
            total_decoded += chunk_size
            raw.extend(size_line)
            chunk_data, d_eof = _read_exact_from_buf(conn, buf, chunk_size + 2)
            raw.extend(chunk_data)
            if d_eof or len(chunk_data) < chunk_size + 2 or not chunk_data.endswith(b"\r\n"):
                _mark_meta(False, True)
                return head + b"\r\n\r\n" + bytes(raw), False, None

    # EOF-delimited potentially cacheable response: spill over if exceeds max_buffer_bytes
    while True:
        if len(buf) > max_buffer_bytes:
            _begin_stream(None)
            sent = len(buf)
            try:
                client_sock.sendall(buf)
            except OSError as exc:
                raise StreamRelayError(str(exc)) from exc
            buf.clear()
            while True:
                try:
                    chunk = conn.recv(BUF_SIZE)
                except OSError as exc:
                    raise StreamRelayError(str(exc)) from exc
                if not chunk:
                    break
                try:
                    client_sock.sendall(chunk)
                except OSError as exc:
                    raise StreamRelayError(str(exc)) from exc
                sent += len(chunk)
            info = {
                "client_keep_alive": False,
                "skip_reason": "oversize",
                "status_code": code,
                "bytes_streamed": sent,
            }
            return None, False, info
        chunk = conn.recv(BUF_SIZE)
        if not chunk:
            break
        buf.extend(chunk)
    _mark_meta(True, False)
    return head + b"\r\n\r\n" + bytes(buf), False, None


def parse_target(head):
    """Split 'GET http://host:port/path HTTP/1.1' into its parts (handles uppercase scheme, ?query, IPv6)."""
    request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
    method, url, version = request_line.split(" ", 2)
    if url.lower().startswith("http://"):
        url = url[len("http://"):]
    cuts = [i for i in (url.find("/"), url.find("?")) if i != -1]
    cut = min(cuts) if cuts else len(url)
    host_port, rest = url[:cut], url[cut:]
    if not host_port or "@" in host_port or any(ord(ch) <= 32 or ord(ch) == 127 for ch in host_port):
        raise ValueError(f"invalid authority in request target: {host_port!r}")
    path = rest if rest.startswith("/") else "/" + rest
    if host_port.startswith("["):
        end_bracket = host_port.find("]")
        if end_bracket == -1:
            raise ValueError(f"unclosed IPv6 host: {host_port!r}")
        host = host_port[1:end_bracket]
        rem = host_port[end_bracket + 1:]
        if rem:
            if not rem.startswith(":") or not (rem[1:].isascii() and rem[1:].isdigit()):
                raise ValueError(f"invalid IPv6 port: {host_port!r}")
            port = int(rem[1:])
        else:
            port = 80
    else:
        host, colon, port_str = host_port.partition(":")
        if colon:
            if not (port_str.isascii() and port_str.isdigit()):
                raise ValueError(f"invalid port: {port_str!r}")
            port = int(port_str)
        else:
            port = 80
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return method, host, port, path, version


_STANDARD_HOP_BY_HOP = frozenset({
    b"connection",
    b"keep-alive",
    b"proxy-authenticate",
    b"proxy-authorization",
    b"proxy-connection",
    b"te",
    b"trailers",
    b"upgrade",
})


def _collect_hop_by_hop_names(raw_headers):
    """Collect standard RFC 9110 hop-by-hop headers plus safe custom names listed in Connection.

    End-to-end framing and security headers (_PROTECTED_END_TO_END_HEADERS) are never stripped
    via Connection: to prevent HTTP Request Smuggling and cache/auth bypass.
    """
    drop = set(_STANDARD_HOP_BY_HOP)
    for line in raw_headers:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"connection":
            for tok in value.split(b","):
                t = tok.strip().lower()
                if t and t not in _PROTECTED_END_TO_END_HEADERS:
                    drop.add(t)
    return drop


def build_upstream_request(head, body, method, path, version, keep_alive=False):
    """Rewrite the request for the origin server: origin-form path and stripped hop-by-hop headers."""
    req_version = "HTTP/1.1" if keep_alive else version
    raw_headers = head.split(b"\r\n")[1:]
    drop_headers = _collect_hop_by_hop_names(raw_headers)
    te_vals = [
        line.partition(b":")[2].strip(b" \t").lower()
        for line in raw_headers
        if line.partition(b":")[0].strip().lower() == b"transfer-encoding"
    ]
    te_tokens = _parse_transfer_encoding_tokens(te_vals)
    has_chunked = bool(te_tokens) and te_tokens[-1] == b"chunked"
    lines = [f"{method} {path} {req_version}".encode("latin-1")]
    for line in raw_headers:
        name = line.partition(b":")[0].strip().lower()
        if name in drop_headers:
            continue
        if has_chunked and name == b"content-length":
            continue
        lines.append(line)
    lines.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def create_pinned_connection(host, port, timeout=TIMEOUT, connect_hosts=None, require_pinned=False):
    """Connect using pre-resolved, SSRF-validated IP(s) without re-querying DNS (supports dual-stack fallback)."""
    if connect_hosts is None:
        if require_pinned:
            raise OSError(f"Refusing unpinned connection for {host}:{port}")
        return socket.create_connection((host, port), timeout=timeout)
    if isinstance(connect_hosts, str):
        candidates = (connect_hosts,) if connect_hosts else ()
    else:
        candidates = tuple(c for c in connect_hosts if c)
    if not candidates:
        raise OSError(f"No pinned upstream IPs available for {host}:{port}")
    last_err = None
    for addr in candidates:
        try:
            return socket.create_connection((addr, port), timeout=timeout)
        except OSError as exc:
            last_err = exc
    if last_err is not None:
        raise last_err
    raise OSError(f"Failed to connect to pinned upstream {host}:{port}")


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
        if not hasattr(conn, "selected_alpn_protocol"):
            try:
                conn.shutdown(socket.SHUT_WR)
                if select.select([conn], [], [], 0.05)[0]:
                    conn.settimeout(0.05)
                    conn.recv(65536)
            except OSError:
                pass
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
