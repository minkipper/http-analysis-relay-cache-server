#!/usr/bin/env python3
"""
역할 ② TLS 세션: 지정 도메인의 HTTPS 만 복호화(MITM)해서 캐시하고, 나머지 HTTPS 는 기존 터널로 통과시킨다.

  브라우저 ──TLS(우리 CA 가 발급한 인증서)──► 프록시 ──TLS(진짜 인증서를 검증)──► 원 서버
             역할 ① pki.get_cert_for(host)                 ssl.create_default_context()

CONNECT host:443 이 왔고 host 가 지정 도메인일 때:
  1. "200 Connection Established" 를 보낸다
  2. 브라우저 쪽 TLS 종단: host 용 인증서로 server_side 핸드셰이크. ALPN 은 http/1.1 만 제시해서 HTTP/2 를 막는다
  3. 복호화된 요청("GET /path HTTP/1.1")을 읽고 캐시 키 https://host/path 로 LRU 캐시를 조회한다
  4. 미적중이면 원 서버와 새 TLS 연결(인증서·호스트명 검증, ALPN http/1.1)을 맺어 중계하고, 정책에 맞으면 저장한다
  5. 응답을 브라우저 쪽 TLS 로 다시 암호화해서 보낸다. 같은 TLS 연결에서 다음 요청을 계속 받는다(keep-alive)

통합 서버에 연결:
  python3 integrated_proxy_v2.py --mitm example.com,docs.python.org
  curl -x http://127.0.0.1:8888 --cacert certs/ca.crt https://example.com/   (두 번째부터 캐시 HIT)
  브라우저로 보려면 certs/ca.crt 를 신뢰 등록해야 한다 (docs/CA_GUIDE.md)

자체 테스트 (인터넷·CA 등록 없이, 임시 폴더의 CA 로): python3 tls_session.py --self-test
"""
import socket
import ssl
import sys
import threading
import time

import pki
import proxy

ALPN = ["http/1.1"]  # 우리 파서·캐시는 HTTP/1.1 텍스트만 다룬다
IDLE_TIMEOUT = proxy.TIMEOUT  # keep-alive 연결에서 다음 요청을 기다리는 시간(초)
MAX_REQUESTS_PER_CONN = 100  # TLS 연결 하나가 워커 스레드를 끝없이 붙잡지 않게
_HOP_BY_HOP = (b"connection", b"keep-alive", b"proxy-connection")  # 연결마다 다시 정하는 헤더


def parse_targets(spec):
    """'example.com, .wikipedia.org' -> {'example.com', '.wikipedia.org'} (앞에 점이 있으면 하위 도메인 포함)"""
    names = set()
    for item in spec.split(","):
        item = item.strip().lower().rstrip(".")
        if item:
            names.add(item)
    return names


def https_key(host, port, path):
    """캐시 키. HTTP 의 key_from_url 과 같은 규칙: host 소문자, 기본 포트(443) 생략, #조각 제거."""
    host = host.lower().rstrip(".")
    netloc = host if port == 443 else f"{host}:{port}"
    path = path.split("#", 1)[0]
    if not path.startswith("/"):
        path = "/" + path
    return f"https://{netloc}{path}"


def _origin_path(target):
    """요청 줄의 대상 -> 경로. TLS 안에서는 보통 '/a?b' 형태지만 'https://host/a' 형태도 받아 준다."""
    if target.startswith("/"):
        return target
    if target.lower().startswith("https://"):
        rest = target[len("https://"):]
        cuts = [i for i in (rest.find("/"), rest.find("?")) if i != -1]
        path = rest[min(cuts):] if cuts else "/"
        return path if path.startswith("/") else "/" + path
    return None  # 'OPTIONS *' 같은 형태는 다루지 않는다


def _header_value(head, name):
    for line in head.split(b"\r\n")[1:]:
        key, _, value = line.partition(b":")
        if key.strip().lower() == name:
            return value.strip().lower()
    return None


def for_client(response, method, keep_alive):
    """
    원 서버 응답(또는 캐시에 있던 응답)을 브라우저와의 keep-alive 연결에 맞게 고친다.
    반환: (보낼 바이트, 연결을 계속 써도 되는지)

    - 원 서버에는 Connection: close 로 요청했으므로 응답에도 close 가 붙어 있다 -> 연결 관련 헤더를 다시 쓴다
    - 원 서버가 길이 없이 "연결 종료 = 끝" 으로 보냈어도 우리는 이미 끝까지 받았으니 Content-Length 를 붙일 수 있다
    - 본문이 헤더에 적힌 길이와 다르면(잘린 응답) 길이를 믿을 수 없으니 연결을 닫아서 끝을 알린다
    """
    end = response.find(b"\r\n\r\n")
    if end == -1:
        return response, False
    head, body = response[:end], response[end + 4:]
    lines = head.split(b"\r\n")
    status = lines[0].split(b" ", 2)
    code = status[1] if len(status) > 1 else b""
    no_body = method == "HEAD" or code in (b"204", b"304") or code.startswith(b"1")

    # 프록시는 자기 HTTP 버전으로 전달한다 (RFC 9110 6.2). HTTP/1.0 상태 줄에 keep-alive 를 붙이면 클라이언트가 헷갈린다
    status_line = b"HTTP/1.1 " + status[1] + (b" " + status[2] if len(status) > 2 else b"")
    out = [status_line if status[0].startswith(b"HTTP/") and len(status) > 1 else lines[0]]
    framed = no_body
    for line in lines[1:]:
        name, _, value = line.partition(b":")
        name, value = name.strip().lower(), value.strip().lower()
        if name in _HOP_BY_HOP:
            continue
        if name == b"content-length" and not no_body:
            framed = True
            if not value.isdigit() or int(value) != len(body):
                keep_alive = False
        elif name == b"transfer-encoding" and b"chunked" in value:
            framed = True
            if not body.endswith(b"0\r\n\r\n"):
                keep_alive = False
        out.append(line)
    if not framed:
        out.append(b"Content-Length: %d" % len(body))
    out.append(b"Connection: keep-alive" if keep_alive else b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n" + body, keep_alive


class MitmSession:
    """
    통합 서버(role_d_concurrency.MultiThreadedProxyServer)의 CONNECT 분기에서 쓰인다.
      if session.wants(host): session.handle(client_socket, host, port, server, early_data=body)

    targets: 도메인 이름 모음(정확히 일치, '.example.org' 는 하위 도메인 포함) 또는 host -> bool 함수.
             역할 ③ 이 도메인 목록 함수를 만들면 그 함수를 그대로 넘기면 된다.
    cert_for: host -> (인증서 경로, 개인키 경로). 기본값은 역할 ① 의 pki.get_cert_for
    upstream_cafile: 원 서버 인증서를 검증할 CA 파일. None 이면 운영체제/파이썬 기본 신뢰 목록
    """

    def __init__(self, targets, cert_for=pki.get_cert_for, upstream_cafile=None, verbose=True):
        if callable(targets):
            self._is_target = targets
        else:
            names = {name.lower().rstrip(".") for name in targets}
            self._is_target = lambda host: host in names or any(
                n.startswith(".") and (host.endswith(n) or host == n[1:]) for n in names)
        self._cert_for = cert_for
        self._server_contexts = {}  # host -> SSLContext. 요청마다 인증서 파일을 다시 읽지 않게
        self._lock = threading.Lock()
        # 원 서버 쪽: 인증서 체인과 호스트명을 검증한다. 이걸 끄면 사용자는 위조 사이트도 정상으로 보게 된다
        self._upstream_ctx = ssl.create_default_context(cafile=upstream_cafile)
        self._upstream_ctx.set_alpn_protocols(ALPN)
        self.verbose = verbose

    def wants(self, host):
        return bool(self._is_target(host.lower().rstrip(".")))

    def _log(self, message):
        if self.verbose:
            print(message, flush=True)

    def _server_context(self, host):
        with self._lock:
            ctx = self._server_contexts.get(host)
            if ctx is None:
                cert, key = self._cert_for(host)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(cert, key)
                ctx.set_alpn_protocols(ALPN)
                self._server_contexts[host] = ctx
            return ctx

    def handle(self, client_sock, host, port, server, early_data=b""):
        """CONNECT 를 받은 소켓에서 MITM 세션 하나를 끝까지 처리한다. 소켓은 이 함수가 닫는다."""
        try:
            ctx = self._server_context(host)
        except (RuntimeError, ValueError, OSError) as e:
            # 인증서를 못 만들면 몰래 터널로 바꾸지 않고 실패를 드러낸다 (시연 중 원인을 숨기지 않게)
            server.sync.record_error()
            self._log(f"[MITM] {host}: 인증서 준비 실패 ({e})")
            server.send_error(client_sock, 502, "Bad Gateway")
            return

        client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if early_data:
            # 200 을 받기 전에 TLS 첫 바이트를 보낸 클라이언트: wrap_socket 이 그 바이트를 이어받지 못한다
            server.sync.record_error()
            self._log(f"[MITM] {host}: CONNECT 직후 데이터가 먼저 와서 종료")
            return

        try:
            tls = ctx.wrap_socket(client_sock, server_side=True)  # 이후 recv() 는 복호화된 평문을 준다
        except (ssl.SSLError, OSError) as e:
            server.sync.record_error()
            reason = getattr(e, "reason", None) or e
            self._log(f"[MITM] {host}: 브라우저 쪽 TLS 실패 ({reason}) - certs/ca.crt 를 신뢰 등록했는지 확인")
            return

        with tls:
            for _ in range(MAX_REQUESTS_PER_CONN):
                tls.settimeout(IDLE_TIMEOUT)
                try:
                    head, body = server.recv_request(tls)
                except ValueError:
                    server.send_error(tls, 400, "Bad Request")
                    return
                except OSError:
                    return  # 다음 요청 없이 시간 초과, 또는 브라우저가 연결을 닫음
                if not head or not self._serve_one(tls, host, port, server, head, body):
                    return

    def _serve_one(self, tls, host, port, server, head, body):
        """복호화된 요청 하나를 처리한다. 반환값: 같은 연결로 다음 요청을 받아도 되는지."""
        t_start = time.perf_counter()
        try:
            method, target, version = head.split(b"\r\n", 1)[0].decode("latin-1").split(" ", 2)
        except ValueError:
            server.send_error(tls, 400, "Bad Request")
            return False
        path = _origin_path(target)
        if path is None:
            server.send_error(tls, 400, "Bad Request")
            return False

        url = https_key(host, port, path)
        client_keep_alive = version.strip() == "HTTP/1.1" and _header_value(head, b"connection") != b"close"
        use_cache = method == "GET" and not server.disable_cache

        if use_cache:
            cached = server.sync.safe_cache_get(url)
            if cached is not None:
                out, keep = for_client(cached, method, client_keep_alive)
                tls.sendall(out)
                server.sync.record_hit((time.perf_counter() - t_start) * 1000.0, len(cached))
                self._log(f"[MITM HIT ] {method} {url}")
                return keep

        try:
            response, rtt_ms = self._forward(host, port, head, body, method, path, version)
        except ssl.SSLCertVerificationError as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 원 서버 인증서 검증 실패 ({e.verify_message}) -> 502")
            server.send_error(tls, 502, "Bad Gateway")
            return False
        except socket.timeout:
            server.sync.record_error()
            server.send_error(tls, 504, "Gateway Timeout")
            return False
        except OSError as e:
            server.sync.record_error()
            self._log(f"[MITM] {host}: 원 서버 연결 실패 ({e!r}) -> 502")
            server.send_error(tls, 502, "Bad Gateway")
            return False
        if not response:
            server.sync.record_error()
            server.send_error(tls, 502, "Bad Gateway")
            return False

        if use_cache:
            if server.is_cacheable(method, response):  # 저장 금지 규칙은 캐시 정책(역할 C/③) 그대로
                if not server.sync.safe_cache_put(url, response):
                    server.sync.record_cache_rejected()
            else:
                server.sync.record_cache_uncacheable()

        out, keep = for_client(response, method, client_keep_alive)
        tls.sendall(out)
        server.sync.record_miss((time.perf_counter() - t_start) * 1000.0, rtt_ms)
        self._log(f"[MITM MISS] {method} {url}")
        return keep

    def _forward(self, host, port, head, body, method, path, version):
        """원 서버와 새 TLS 연결로 요청을 보내고 응답 전체를 받는다. 반환: (응답 바이트, TCP 연결 시간 ms)"""
        request = proxy.build_upstream_request(head, body, method, path, version)  # 역할 A: Connection: close
        t_conn = time.perf_counter()
        with socket.create_connection((host, port), timeout=proxy.TIMEOUT) as raw:
            rtt_ms = (time.perf_counter() - t_conn) * 1000.0
            with self._upstream_ctx.wrap_socket(raw, server_hostname=host) as upstream:
                upstream.sendall(request)
                chunks = []
                while True:
                    chunk = upstream.recv(proxy.BUF_SIZE)
                    if not chunk:  # 원 서버가 닫음 = 응답 끝 (Connection: close 로 요청했으므로)
                        break
                    chunks.append(chunk)
        return b"".join(chunks), rtt_ms


# ==============================================================================
# 자체 테스트: 임시 폴더에 CA 를 만들고, 로컬 HTTPS 원 서버 + 통합 프록시로 확인 (인터넷 불필요)
# ==============================================================================
def _start_test_origin(cert, key):
    """경로별 호출 횟수를 세는 로컬 HTTPS 원 서버 (HTTP/1.0: 응답마다 연결을 닫음)."""
    import http.server

    calls = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            calls[path] = calls.get(path, 0) + 1
            body = f"body of {path}".encode()
            self.send_response(200)
            if path == "/cookie":
                self.send_header("Set-Cookie", "session=secret")
            if path != "/eof":  # /eof 는 길이 없이 연결 종료로 끝을 알린다
                self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "public, max-age=60")
            self.end_headers()
            self.wfile.write(body)

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, httpd.server_address[1], calls


def _start_test_proxy(session):
    import role_d_concurrency

    srv = role_d_concurrency.MultiThreadedProxyServer(host="127.0.0.1", port=0, mitm_session=session)
    threading.Thread(target=srv.start_server, daemon=True).start()
    return srv, srv.wait_until_ready()


def _connect(proxy_port, host, port, cafile, alpn=("h2", "http/1.1"), server_hostname=None):
    """프록시에 CONNECT 를 보내고 TLS 를 연다. 반환: (CONNECT 응답 바이트, TLS 소켓 또는 None)"""
    raw = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    raw.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode())
    reply = b""
    while b"\r\n\r\n" not in reply:
        chunk = raw.recv(1024)
        if not chunk:
            break
        reply += chunk
    if not reply.startswith(b"HTTP/1.1 200"):
        raw.close()
        return reply, None
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.set_alpn_protocols(list(alpn))
    return reply, ctx.wrap_socket(raw, server_hostname=server_hostname or host)


def _get(tls, host, path):
    """keep-alive 연결에서 응답 하나를 Content-Length 만큼 읽는다. 반환: (헤더, 본문)"""
    tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = tls.recv(4096)
        if not chunk:
            return data, b""
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = int(_header_value(head, b"content-length") or b"0")
    while len(body) < length:
        chunk = tls.recv(4096)
        if not chunk:
            break
        body += chunk
    return head, body


def _self_test():
    import pathlib
    import tempfile

    results = []

    def check(name, cond):
        results.append(cond)
        print(f"[{'PASS' if cond else 'FAIL'}] {name}")

    # 역할 ① 의 CA 를 임시 폴더로 돌려서 실제 certs/ 를 건드리지 않는다
    saved = (pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY, pki.LEAF_KEY, pki.HOST_DIR, dict(pki._issued))
    with tempfile.TemporaryDirectory() as tmp:
        base = pathlib.Path(tmp)
        pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY = base, base / "ca.crt", base / "ca.key"
        pki.LEAF_KEY, pki.HOST_DIR = base / "leaf.key", base / "hosts"
        pki._issued.clear()
        try:
            ca = pki.ensure_ca()
            origin, oport, calls = _start_test_origin(*pki.get_cert_for("localhost"))
            session = MitmSession({"localhost"}, upstream_cafile=ca, verbose=False)
            srv, pport = _start_test_proxy(session)

            check("대상 판정: 정확히 일치 / '.도메인' 은 하위 포함 / 비슷한 이름은 제외",
                  MitmSession({".example.org", "a.com"}).wants("x.example.org")
                  and MitmSession({".example.org"}).wants("example.org")
                  and not MitmSession({".example.org"}).wants("badexample.org")
                  and not MitmSession({"a.com"}).wants("b.a.com"))
            check("캐시 키: 소문자, 기본 포트 443 생략, #조각 제거",
                  https_key("Example.COM.", 443, "/a?b#c") == "https://example.com/a?b"
                  and https_key("example.com", 8443, "/") == "https://example.com:8443/")

            reply, tls = _connect(pport, "localhost", oport, ca)
            check("지정 도메인: CONNECT 200 후 우리 CA 인증서로 TLS 성립", tls is not None)
            check("ALPN: 클라이언트가 h2 를 먼저 제시해도 http/1.1 로 고정", tls.selected_alpn_protocol() == "http/1.1")
            h1, b1 = _get(tls, "localhost", "/static")
            h2, b2 = _get(tls, "localhost", "/static")
            check("keep-alive: 한 TLS 연결에서 요청 2개, 두 번째는 캐시 HIT (원 서버 호출 1번)",
                  b1 == b2 == b"body of /static" and calls.get("/static") == 1
                  and _header_value(h2, b"connection") == b"keep-alive")
            check("원 서버가 HTTP/1.0 이어도 브라우저에는 HTTP/1.1 로 전달", h1.startswith(b"HTTP/1.1 200 OK\r\n"))
            h3, b3 = _get(tls, "localhost", "/eof")
            h4, b4 = _get(tls, "localhost", "/static")
            check("길이 없이 끝난 응답에 Content-Length 를 붙여 연결을 계속 씀",
                  b3 == b"body of /eof" and _header_value(h3, b"content-length") == b"12"
                  and b4 == b"body of /static")
            tls.close()

            _, tls = _connect(pport, "localhost", oport, ca)
            _get(tls, "localhost", "/static")
            check("다른 연결(다른 사용자)도 같은 캐시를 씀", calls.get("/static") == 1)
            _get(tls, "localhost", "/cookie")
            _get(tls, "localhost", "/cookie")
            check("Set-Cookie 응답은 저장하지 않음 (원 서버 호출 2번)", calls.get("/cookie") == 2)
            tls.close()

            for _ in range(2):  # 127.0.0.1 은 대상이 아님 -> 터널: 원 서버 인증서를 직접 받고 캐시 없음
                _, tls = _connect(pport, "127.0.0.1", oport, ca, server_hostname="localhost")
                _get(tls, "localhost", "/tunnel")
                tls.close()
            check("대상이 아닌 host 는 기존 터널로 통과 (캐시 안 됨, 원 서버 호출 2번)", calls.get("/tunnel") == 2)

            try:  # 시스템 신뢰 목록만 쓰는 클라이언트 = 우리 CA 를 등록하지 않은 브라우저
                _connect(pport, "localhost", oport, cafile=None)
                rejected = False
            except ssl.SSLCertVerificationError:
                rejected = True
            _, tls = _connect(pport, "localhost", oport, ca)
            head, _ = _get(tls, "localhost", "/static")
            tls.close()
            check("우리 CA 를 모르는 클라이언트는 TLS 실패, 프록시는 계속 동작",
                  rejected and head.startswith(b"HTTP/1.1 200"))

            strict = MitmSession({"localhost"}, verbose=False)  # 원 서버 검증에 시스템 신뢰 목록만 사용
            srv2, pport2 = _start_test_proxy(strict)
            _, tls = _connect(pport2, "localhost", oport, ca)
            head, _ = _get(tls, "localhost", "/static")
            tls.close()
            check("원 서버 인증서를 신뢰할 수 없으면 502 (위조 사이트를 정상처럼 보여 주지 않음)",
                  head.startswith(b"HTTP/1.1 502"))
            srv.stop()
            srv2.stop()
            origin.shutdown()
        finally:
            pki.CERT_DIR, pki.CA_CERT, pki.CA_KEY, pki.LEAF_KEY, pki.HOST_DIR = saved[:5]
            pki._issued.clear()
            pki._issued.update(saved[5])

    print(f"\n{sum(results)}/{len(results)} passed")
    return all(results)


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(0 if _self_test() else 1)
    print(__doc__)
