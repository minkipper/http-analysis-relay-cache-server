#!/usr/bin/env python3
"""
역할 ③ 캐시 정책 (cache_policy.py)
기획 3: 타겟 도메인 한정 MITM + 정적 리소스 집중 캐싱

[이 모듈이 담당하는 3가지 핵심 정책]
  1. 지정 도메인 목록 · 정규화 (TargetDomainPolicy)
     - 호스트명 정규화(소문자, 포트/스킴 제거, 끝 점 제거, IPv6/RFC 1123 검증)
     - 정확 일치("example.com") 및 하위 도메인(".wikipedia.org" / "*.wikipedia.org") 매칭
     - TLD 광역 와일드카드(".com", ".co.kr" 등) 차단 및 로그인·결제·은행·공공기관 도메인(Never-MITM) 강제 제외
     - 역할 ②(tls_session.MitmSession)에 `targets=policy.is_target_domain` 형태로 바로 전달 가능

  2. 정적 리소스 판별 (classify_static_resource)
     - 응답 Content-Type(MIME 타입)을 1순위로 판별 (예: 위키백과 load.php?only=styles -> text/css 도 정확히 인식)
     - Content-Type 이 없거나 application/octet-stream 인 경우 URL 경로 확장자로 보조 판별
     - 기본값은 이미지·CSS·JS·폰트·미디어 등 정적 리소스만 허용하고 HTML·JSON·XML 등 동적 응답은 제외
     - Content-Disposition: attachment(파일 다운로드) 제외

  3. 저장 금지 규칙 (HTTPSCachePolicy.can_lookup / can_store / is_cacheable)
     - 요청 단계: GET 외 메서드, 민감 경로(/login, /auth, /api, /checkout 등), 민감 쿼리(token, sid 등),
                  Authorization/Cookie/Range 헤더, 요청 Cache-Control: no-store 차단
     - 응답 단계: 200 OK 외 상태 코드, Set-Cookie/WWW-Authenticate/Content-Range,
                  Cache-Control(no-store, private, no-cache, 공유 캐시 기준 s-maxage/max-age <= 0),
                  Pragma: no-cache, Vary: */Cookie/Authorization, 본문 잘림(Content-Length/chunked 불일치) 차단
     - 모든 판정은 (allowed, reason) 형태의 CacheDecision 과 스레드 안전 통계(policy.stats()) 제공

[역할 ②(tls_session.py) / 역할 ④ 통합 예시]
  from cache_policy import HTTPSCachePolicy

  policy = HTTPSCachePolicy.from_spec("ko.wikipedia.org,.wikimedia.org,docs.python.org")
  session = tls_session.MitmSession(targets=policy.is_target_domain)

  # 요청 조회 전:
  if policy.can_lookup(method, path, head).allowed:
      cached = server.sync.safe_cache_get(url)
  # 응답 저장 전:
  if policy.can_store(method, path, response, head).allowed:
      server.sync.safe_cache_put(url, response)

[실행 / 자체 테스트]
  python cache_policy.py --self-test
  python cache_policy.py --check-host ko.wikipedia.org
"""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import ipaddress
import json
import posixpath
import re
import sys
import threading
from urllib.parse import parse_qsl, unquote, urlsplit


# ==============================================================================
# 공통 데이터 구조
# ==============================================================================
@dataclass(frozen=True)
class CacheDecision:
    """정책 판정 결과와 구체적 사유 코드 (로깅·벤치마크 분석용)."""

    allowed: bool
    reason: str

    def __bool__(self) -> bool:
        return self.allowed


# ==============================================================================
# 1. 지정 도메인 목록 · 정규화 (Target Domain Allowlist & Normalization)
# ==============================================================================

# 시연·벤치마크 후보 기본 도메인 프리셋 (정적 자산이 풍부하고 로그인 없이 접근 가능한 HTTPS 사이트)
DEFAULT_TARGET_DOMAINS = (
    "ko.wikipedia.org",
    "en.wikipedia.org",
    "upload.wikimedia.org",
    "docs.python.org",
    "example.com",
)

# 실수로 전체 인터넷 또는 국가별 상업 도메인 전체를 MITM 하지 못하도록 막는 2단계 공용 접미사
_PUBLIC_SUFFIX_SECOND_LEVEL = frozenset({
    "co.kr", "or.kr", "go.kr", "ac.kr", "ne.kr", "re.kr", "pe.kr",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.au", "net.au", "org.au", "com.br", "com.tw",
})

# 보안상 MITM 을 절대 수행하지 않고 항상 기존 CONNECT 터널로 통과시킬 민감 도메인 패턴
NEVER_MITM_DOMAINS = frozenset({
    # 정부 · 공공 · 군 기관
    ".gov",
    ".go.kr",
    ".mil",
    # 주요 포털 · 빅테크 계정 / 결제 전용 호스트
    "accounts.google.com",
    "myaccount.google.com",
    "pay.google.com",
    "nid.naver.com",
    "pay.naver.com",
    "order.pay.naver.com",
    "accounts.kakao.com",
    "kauth.kakao.com",
    "pay.kakao.com",
    "appleid.apple.com",
    "idmsa.apple.com",
    "login.microsoftonline.com",
    "login.live.com",
    "account.microsoft.com",
    # 금융 · 결제 대표 도메인
    ".kftc.or.kr",
    ".toss.im",
    ".tosspayments.com",
    ".inicis.com",
    ".kcp.co.kr",
    ".nicepay.co.kr",
    ".paypal.com",
    ".stripe.com",
})

# 도메인 라벨 단위 정확 일치 시 MITM 제외 (부분 문자열 오탐 방지: 예 'display.com' 은 통과, 'pay.shop.com' 은 제외)
NEVER_MITM_HOST_LABELS = frozenset({
    "login",
    "signin",
    "signon",
    "auth",
    "oauth",
    "oauth2",
    "sso",
    "id",
    "idp",
    "account",
    "accounts",
    "myaccount",
    "pay",
    "payment",
    "payments",
    "checkout",
    "billing",
    "bank",
    "banking",
    "ibanking",
    "card",
    "pg",
    "securepay",
    "cert",
})

# RFC 1123 호스트명: 각 라벨 1~63자, 전체 1~253자, 하이픈 시작/끝 금지
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def normalize_host(raw: str) -> str:
    """
    호스트명 또는 IP 주소를 정규화하고 유효성을 검증합니다.

    처리 규칙:
      - 앞뒤 공백 제거, 소문자 변환
      - 스킴(http://, https://), 경로(/...), 쿼리(?...), 프래그먼트(#...) 제거
      - 포트(:443 등) 제거 및 1~65535 범위 검증
      - FQDN 끝의 단일 점('.') 제거 ('Example.COM.' -> 'example.com')
      - IPv4 / IPv6('[::1]:443' -> '::1') 및 RFC 1123 호스트명 검증

    유효하지 않은 입력이면 ValueError 를 발생시킵니다.
    """
    if not isinstance(raw, str):
        raise ValueError(f"host must be str, got {type(raw).__name__}")

    value = raw.strip().lower()
    if not value:
        raise ValueError("empty host")

    # 스킴이 붙어 들어온 경우 제거
    if "://" in value:
        scheme, _, rest = value.partition("://")
        if scheme not in ("http", "https"):
            raise ValueError(f"unsupported scheme in host: {raw!r}")
        value = rest

    # 경로·쿼리·프래그먼트 제거
    for sep in ("/", "?", "#"):
        if sep in value:
            value = value.split(sep, 1)[0]

    # userinfo(@)나 제어문자·공백 포함 시 거절
    if not value or "@" in value or any(ch.isspace() for ch in value):
        raise ValueError(f"invalid host: {raw!r}")

    # IPv6 대괄호 형식: [::1] 또는 [::1]:443
    if value.startswith("["):
        end_bracket = value.find("]")
        if end_bracket == -1:
            raise ValueError(f"unclosed IPv6 bracket: {raw!r}")
        host_part = value[1:end_bracket]
        remainder = value[end_bracket + 1:]
        if remainder:
            if not remainder.startswith(":"):
                raise ValueError(f"invalid suffix after IPv6 host: {raw!r}")
            _validate_port_str(remainder[1:], raw)
        try:
            return str(ipaddress.ip_address(host_part))
        except ValueError as exc:
            raise ValueError(f"invalid IPv6 address: {raw!r}") from exc

    # 콜론이 2개 이상이면 괄호 없는 순수 IPv6 주소로 시도
    if value.count(":") > 1:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError(f"invalid IPv6 address: {raw!r}") from exc

    # host:port 분리
    if ":" in value:
        host_part, port_str = value.split(":", 1)
        _validate_port_str(port_str, raw)
        value = host_part

    # FQDN 단일 끝 점 제거 (이중 점 '..' 은 아래 정규식에서 거절되도록 1개만 제거)
    if value.endswith("."):
        value = value[:-1]

    if not value:
        raise ValueError(f"empty host after normalization: {raw!r}")

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass

    if not _HOSTNAME_RE.match(value):
        raise ValueError(f"invalid host name: {raw!r}")
    return value


def _validate_port_str(port_str: str, original: str) -> int:
    if not port_str.isdigit():
        raise ValueError(f"invalid port in host: {original!r}")
    port = int(port_str)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range in host: {original!r}")
    return port


def normalize_domain_pattern(pattern: str, allow_public_suffix: bool = False) -> str:
    """
    도메인 패턴을 정규화합니다.
      - 'Example.COM.'       -> 'example.com'      (정확히 일치)
      - '.Wikipedia.ORG'     -> '.wikipedia.org'   (하위 도메인 포함)
      - '*.wikipedia.org'    -> '.wikipedia.org'   (하위 도메인 포함)

    보안상 TLD 단독 와일드카드('.com', '.kr') 및 공용 2단계 접미사('.co.kr' 등)는 거절합니다.
    """
    if not isinstance(pattern, str):
        raise ValueError(f"domain pattern must be str, got {type(pattern).__name__}")

    value = pattern.strip().lower()
    if not value:
        raise ValueError("empty domain pattern")

    wildcard = False
    if value.startswith("*."):
        wildcard = True
        value = value[2:]
    elif value.startswith("."):
        wildcard = True
        value = value[1:]

    if not value or "*" in value:
        raise ValueError(f"unsupported wildcard pattern: {pattern!r}")

    base = normalize_host(value)
    if not wildcard:
        return base

    # IP 주소에는 서브도메인 와일드카드를 허용하지 않음
    try:
        ipaddress.ip_address(base)
        raise ValueError(f"wildcard cannot be applied to IP address: {pattern!r}")
    except ValueError as exc:
        if "wildcard cannot be applied" in str(exc):
            raise

    if not allow_public_suffix:
        if "." not in base or base in _PUBLIC_SUFFIX_SECOND_LEVEL:
            raise ValueError(f"too broad wildcard domain pattern: {pattern!r}")
    return f".{base}"


def parse_target_spec(spec: str) -> set:
    """
    쉼표·공백·줄바꿈으로 구분된 타겟 도메인 문자열을 정규화된 패턴 집합으로 파싱합니다.
    예: 'example.com, *.wikipedia.org, https://Docs.Python.Org/'
      -> {'example.com', '.wikipedia.org', 'docs.python.org'}
    """
    if not spec:
        return set()
    patterns = set()
    for token in re.split(r"[\s,;]+", spec):
        token = token.strip()
        if not token:
            continue
        patterns.add(normalize_domain_pattern(token))
    return patterns


def match_domain(host: str, pattern: str) -> bool:
    """
    정규화된 host 가 정규화된 pattern 과 일치하는지 판정합니다.
      - 'example.com'    : 'example.com' 만 일치 ('a.example.com' 불일치)
      - '.wikipedia.org' : 'wikipedia.org', 'ko.wikipedia.org' 일치 ('badwikipedia.org' 불일치)
    """
    if pattern.startswith("."):
        base = pattern[1:]
        return host == base or host.endswith(pattern)
    return host == pattern


def is_blacklisted_host(host: str, blacklist) -> bool:
    """
    10/11주차 이월 이슈 보완 유틸리티:
    대소문자('GAME.COM'), 끝 점('game.com.'), 'www.' 서브도메인('www.game.com') 우회를 막는
    정규화 기반 블랙리스트 매칭 함수.
    """
    try:
        norm = normalize_host(host)
    except ValueError:
        return False

    candidates = {norm}
    if norm.startswith("www.") and len(norm) > 4:
        candidates.add(norm[4:])

    for raw_entry in blacklist:
        try:
            pat = normalize_domain_pattern(raw_entry, allow_public_suffix=True)
        except ValueError:
            continue
        for cand in candidates:
            if match_domain(cand, pat) or (not pat.startswith(".") and cand.endswith("." + pat)):
                return True
    return False


class TargetDomainPolicy:
    """
    HTTPS MITM 대상 도메인 목록 관리 및 안전 제외(Never-MITM) 판정기.

    역할 ②(tls_session.MitmSession) 연동:
      session = tls_session.MitmSession(targets=domain_policy.is_target)
    """

    def __init__(
        self,
        targets=None,
        include_defaults: bool = False,
        extra_excludes=None,
        enforce_never_mitm: bool = True,
    ):
        self.enforce_never_mitm = enforce_never_mitm
        self._targets = set()
        self._excludes = set()

        if include_defaults:
            for item in DEFAULT_TARGET_DOMAINS:
                self._targets.add(normalize_domain_pattern(item))

        if targets:
            if isinstance(targets, str):
                self._targets.update(parse_target_spec(targets))
            else:
                for item in targets:
                    self._targets.add(normalize_domain_pattern(item))

        if extra_excludes:
            items = parse_target_spec(extra_excludes) if isinstance(extra_excludes, str) else extra_excludes
            for item in items:
                self._excludes.add(normalize_domain_pattern(item, allow_public_suffix=True))

    @property
    def targets(self) -> tuple:
        return tuple(sorted(self._targets))

    def add(self, pattern: str) -> str:
        norm = normalize_domain_pattern(pattern)
        self._targets.add(norm)
        return norm

    def remove(self, pattern: str) -> None:
        norm = normalize_domain_pattern(pattern)
        self._targets.discard(norm)

    def check_sensitive(self, normalized_host: str) -> CacheDecision:
        """민감 도메인(Never-MITM) 또는 명시적 제외 목록에 해당하는지 확인합니다."""
        for exc in self._excludes:
            if match_domain(normalized_host, exc):
                return CacheDecision(False, f"deny:excluded_domain:{exc}")

        if not self.enforce_never_mitm:
            return CacheDecision(True, "ok:never_mitm_disabled")

        for pat in NEVER_MITM_DOMAINS:
            if match_domain(normalized_host, pat):
                return CacheDecision(False, f"deny:never_mitm_domain:{pat}")

        # IP 주소가 아닌 경우 각 DNS 라벨이 민감 키워드인지 정확 일치 검사
        try:
            ipaddress.ip_address(normalized_host)
        except ValueError:
            for label in normalized_host.split("."):
                if label in NEVER_MITM_HOST_LABELS:
                    return CacheDecision(False, f"deny:never_mitm_label:{label}")

        return CacheDecision(True, "ok:not_sensitive")

    def check(self, host: str) -> CacheDecision:
        """호스트가 MITM 대상인지 정규화·민감 도메인 제외·허용 목록 순으로 판정합니다."""
        try:
            norm = normalize_host(host)
        except ValueError:
            return CacheDecision(False, "deny:invalid_host")

        sensitive = self.check_sensitive(norm)
        if not sensitive.allowed:
            return sensitive

        for pat in self._targets:
            if match_domain(norm, pat):
                return CacheDecision(True, f"ok:target_matched:{pat}")

        return CacheDecision(False, "deny:not_in_targets")

    def is_target(self, host: str) -> bool:
        """bool 반환 단축 메서드 (tls_session.MitmSession(targets=...) 직접 전달용)."""
        return self.check(host).allowed


# ==============================================================================
# 2. 정적 리소스 판별 (Static Resource Classification)
# ==============================================================================

STATIC_EXTENSIONS = frozenset({
    # 이미지
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif", ".bmp",
    # 스타일시트 · 스크립트
    ".css", ".js", ".mjs",
    # 웹 폰트
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    # 정적 미디어 (대용량은 LRUCache.max_item_bytes 가 자동 거부)
    ".mp4", ".webm", ".mp3", ".ogg", ".wav",
})

HTML_EXTENSIONS = frozenset({".html", ".htm"})

STATIC_MIME_PREFIXES = (
    "image/",
    "font/",
    "audio/",
    "video/",
)

STATIC_MIME_TYPES = frozenset({
    "text/css",
    "application/javascript",
    "text/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/font-woff",
    "application/font-woff2",
    "application/x-font-woff",
    "application/x-font-ttf",
    "application/x-font-otf",
    "application/vnd.ms-fontobject",
    "application/font-sfnt",
})

HTML_MIME_TYPES = frozenset({
    "text/html",
    "application/xhtml+xml",
})

GENERIC_BINARY_MIMES = frozenset({
    "application/octet-stream",
    "binary/octet-stream",
})


def extract_path_extension(path: str) -> str:
    """URL/경로에서 쿼리·프래그먼트를 제거한 뒤 마지막 세그먼트의 소문자 확장자를 반환합니다."""
    if not path:
        return ""
    parsed = urlsplit(path)
    clean_path = unquote(parsed.path or "")
    _, ext = posixpath.splitext(clean_path)
    return ext.lower()


def parse_content_type(header_value: str) -> str:
    """'text/css; charset=utf-8' -> 'text/css'"""
    if not header_value:
        return ""
    return header_value.split(";", 1)[0].strip().lower()


def is_static_path(path: str, allow_html: bool = False) -> bool:
    """요청 URL 경로의 확장자만으로 정적 리소스 후보인지 빠르게 확인합니다."""
    ext = extract_path_extension(path)
    if ext in STATIC_EXTENSIONS:
        return True
    if allow_html and ext in HTML_EXTENSIONS:
        return True
    return False


def classify_static_resource(
    path: str,
    content_type: str = "",
    content_disposition: str = "",
    allow_html: bool = False,
) -> CacheDecision:
    """
    응답이 캐시 대상 정적 리소스인지 판별합니다.

    판별 우선순위:
      1) Content-Disposition: attachment (명시적 파일 다운로드) -> 거부
      2) Content-Type(MIME 타입)이 명시되어 있고 일반 바이너리가 아닌 경우 -> MIME 기준 판별
         (예: 위키백과 /w/load.php?only=styles 는 확장자가 .php 여도 text/css 이므로 허용,
          반대로 /app.js 가 로그인 페이지 text/html 을 반환하면 안전하게 거부)
      3) Content-Type 이 비어 있거나 application/octet-stream 인 경우 -> URL 확장자 보조 판별
    """
    if content_disposition:
        disp_type = content_disposition.split(";", 1)[0].strip().lower()
        if disp_type == "attachment":
            return CacheDecision(False, "deny:content_disposition_attachment")

    mime = parse_content_type(content_type)
    if mime and mime not in GENERIC_BINARY_MIMES:
        if mime in HTML_MIME_TYPES:
            if allow_html:
                return CacheDecision(True, f"ok:html_mime:{mime}")
            return CacheDecision(False, f"deny:non_static_mime:{mime}")
        if mime in STATIC_MIME_TYPES or mime.startswith(STATIC_MIME_PREFIXES):
            return CacheDecision(True, f"ok:static_mime:{mime}")
        return CacheDecision(False, f"deny:non_static_mime:{mime}")

    ext = extract_path_extension(path)
    if ext in STATIC_EXTENSIONS:
        return CacheDecision(True, f"ok:static_ext:{ext}")
    if allow_html and ext in HTML_EXTENSIONS:
        return CacheDecision(True, f"ok:html_ext:{ext}")
    return CacheDecision(False, "deny:non_static_resource")


# ==============================================================================
# 3. 저장 금지 규칙 (Do-Not-Cache Security & RFC 9111 Rules)
# ==============================================================================

# 로그인 · 인증 · 세션 · 결제 · 동적 API 등 캐시 대상에서 배제할 경로 세그먼트
SENSITIVE_PATH_SEGMENTS = frozenset({
    "login", "logout", "signin", "signout", "signup", "register",
    "auth", "oauth", "oauth2", "sso", "openid", "saml",
    "token", "tokens", "session", "sessions", "csrf",
    "account", "accounts", "profile", "mypage", "settings",
    "password", "passwd", "reset-password", "forgot-password",
    "verify", "2fa", "mfa", "otp",
    "checkout", "payment", "payments", "pay", "billing", "invoice",
    "cart", "basket", "order", "orders",
    "admin", "wp-admin", "wp-login.php",
    "api", "graphql", "rest", "rpc", "ajax", "webhook", "webhooks",
})

# URL 쿼리에 인증 토큰·세션 키 등이 실린 경우 캐시 조회/저장 차단
SENSITIVE_QUERY_KEYS = frozenset({
    "token", "access_token", "id_token", "refresh_token",
    "auth", "authorization", "apikey", "api_key", "key", "secret",
    "password", "passwd", "pwd",
    "session", "sessionid", "session_id", "sid", "phpsessid", "jsessionid",
    "csrf", "csrftoken", "xsrf", "nonce", "code", "sig", "signature",
})


def parse_headers(raw_head: bytes) -> dict:
    """
    HTTP 헤더 블록(bytes, 첫 줄 포함)을 {소문자 헤더명: [값 목록]} 딕셔너리로 파싱합니다.
    Set-Cookie, Cache-Control, Vary 처럼 동일 헤더가 여러 줄 오는 경우를 모두 보존하며,
    단독 LF/CR이 섞여 들어온 경우에도 숨겨진 보안 헤더(Cookie/Authorization 등)를 놓치지 않도록 분리 파싱합니다.
    """
    headers = {}
    if not raw_head:
        return headers
    lines = re.split(rb"\r\n|\n|\r", raw_head)
    for line in lines[1:]:
        if not line or b":" not in line:
            continue
        name, _, value = line.partition(b":")
        k = name.strip().decode("latin-1").lower()
        v = value.strip().decode("latin-1")
        if k:
            headers.setdefault(k, []).append(v)
    return headers


def _normalize_headers_dict(headers) -> dict:
    """외부에서 dict[str, str | list[str]] 형태로 넘긴 헤더를 일관된 형식으로 변환합니다."""
    if not headers:
        return {}
    out = {}
    for k, v in headers.items():
        lk = str(k).strip().lower()
        if isinstance(v, (list, tuple)):
            out[lk] = [str(item).strip() for item in v]
        else:
            out[lk] = [str(v).strip()]
    return out


def parse_cache_control(values) -> dict:
    """
    하나 이상의 Cache-Control 헤더 값을 지시어 딕셔너리로 파싱합니다.
    예: ['public, max-age=0, s-maxage=3600'] -> {'public': None, 'max-age': '0', 's-maxage': '3600'}
    """
    directives = {}
    for raw in values or ():
        for part in raw.split(","):
            token = part.strip()
            if not token:
                continue
            if "=" in token:
                name, _, val = token.partition("=")
                directives[name.strip().lower()] = val.strip().strip('"')
            else:
                directives[token.lower()] = None
    return directives


def _parse_non_negative_int(raw):
    if raw is None:
        return None
    try:
        return int(raw)
    except ValueError:
        return None


# ==============================================================================
# 3-B. TTL(Freshness) 추출 및 조건부 재검증(304 Not Modified) 헬퍼 (RFC 9111)
# ==============================================================================
DEFAULT_CACHE_TTL_SECONDS = 300.0
_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
})


def _parse_http_date(raw: str):
    """RFC 9110 HTTP-date 문자열을 UTC timezone-aware datetime 으로 파싱합니다."""
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw.strip())
    except (TypeError, ValueError, IndexError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_status_code(response_bytes: bytes):
    """원시 HTTP 응답 바이트에서 상태 코드(int)를 추출합니다. 파싱 실패 시 None."""
    if not response_bytes:
        return None
    line_end = response_bytes.find(b"\r\n")
    first_line = response_bytes[:line_end] if line_end != -1 else response_bytes
    parts = first_line.split(b" ", 2)
    if len(parts) < 2 or not parts[0].upper().startswith(b"HTTP/"):
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def extract_cache_metadata(
    response_bytes: bytes,
    default_ttl: float = DEFAULT_CACHE_TTL_SECONDS,
) -> dict:
    """
    RFC 9111 / RFC 5861 공유 캐시 우선순위에 따라 응답에서 TTL(초),
    stale-while-revalidate(SWR), must-revalidate 여부 및 검증자(ETag, Last-Modified)를 추출합니다.
      1) Cache-Control: s-maxage
      2) Cache-Control: max-age
      3) Expires - Date(또는 현재 UTC 시각)
      4) 위 헤더가 모두 없으면 default_ttl
      - 응답에 Age 헤더가 있으면 남은 수명에서 차감합니다.
    """
    if not response_bytes:
        return {
            "ttl": default_ttl,
            "initial_age": 0,
            "etag": None,
            "last_modified": None,
            "swr": None,
            "must_revalidate": False,
        }

    sep = response_bytes.find(b"\r\n\r\n")
    head = response_bytes[:sep] if sep != -1 else response_bytes
    headers = parse_headers(head)

    cc = parse_cache_control(headers.get("cache-control"))
    ttl = None

    if "s-maxage" in cc:
        val = _parse_non_negative_int(cc["s-maxage"])
        if val is not None:
            ttl = float(max(0, val))

    if ttl is None and "max-age" in cc:
        val = _parse_non_negative_int(cc["max-age"])
        if val is not None:
            ttl = float(max(0, val))

    if ttl is None and "expires" in headers:
        exp_dt = _parse_http_date(headers["expires"][0])
        if exp_dt is not None:
            date_dt = _parse_http_date(headers["date"][0]) if "date" in headers else None
            base_dt = date_dt or datetime.now(timezone.utc)
            ttl = max(0.0, (exp_dt - base_dt).total_seconds())
        else:
            # RFC 9111: 파싱 불가능한 Expires(예: "0")는 이미 만료된 것으로 간주
            ttl = 0.0

    if ttl is None:
        ttl = default_ttl

    initial_age = 0
    if "age" in headers:
        age_val = _parse_non_negative_int(headers["age"][0])
        if age_val is not None and age_val > 0:
            initial_age = age_val
            if ttl is not None:
                ttl = max(0.0, ttl - float(age_val))

    swr = None
    if "stale-while-revalidate" in cc:
        swr_val = _parse_non_negative_int(cc["stale-while-revalidate"])
        if swr_val is not None:
            swr = float(max(0, swr_val))

    must_revalidate = ("must-revalidate" in cc) or ("proxy-revalidate" in cc)

    etag = _sanitize_header_token(headers["etag"][0]) if headers.get("etag") else None
    last_modified = _sanitize_header_token(headers["last-modified"][0]) if headers.get("last-modified") else None
    return {
        "ttl": ttl,
        "initial_age": initial_age,
        "etag": etag,
        "last_modified": last_modified,
        "swr": swr,
        "must_revalidate": must_revalidate,
    }


def _sanitize_header_token(raw: str | None) -> str | None:
    """Reject CR/LF/NUL characters in header values to prevent HTTP header injection."""
    if not raw:
        return None
    val = str(raw).strip()
    if not val or "\r" in val or "\n" in val or "\x00" in val:
        return None
    return val


def strip_conditional_headers(request_head: bytes) -> bytes:
    """요청 헤더에서 클라이언트가 보낸 If-None-Match / If-Modified-Since 를 제거합니다 (BG 재검증용)."""
    if not request_head:
        return request_head
    lines = request_head.split(b"\r\n")
    out = [lines[0]]
    for line in lines[1:]:
        name = line.partition(b":")[0].strip().lower()
        if name in (b"if-none-match", b"if-modified-since"):
            continue
        out.append(line)
    return b"\r\n".join(out)


def add_conditional_headers(
    request_head: bytes,
    etag: str = None,
    last_modified: str = None,
) -> tuple:
    """
    STALE 캐시 재검증을 위해 요청 헤더에 If-None-Match / If-Modified-Since 를 주입합니다.
    클라이언트가 이미 조건부 헤더를 보낸 경우에는 간섭하지 않고 (원본, False)를 반환합니다.
    """
    if not request_head or (not etag and not last_modified):
        return request_head, False

    headers = parse_headers(request_head)
    if "if-none-match" in headers or "if-modified-since" in headers:
        return request_head, False

    extra = []
    safe_etag = _sanitize_header_token(etag)
    safe_lm = _sanitize_header_token(last_modified)
    if safe_etag:
        extra.append(f"If-None-Match: {safe_etag}".encode("latin-1"))
    if safe_lm:
        extra.append(f"If-Modified-Since: {safe_lm}".encode("latin-1"))
    if not extra:
        return request_head, False

    return request_head + b"\r\n" + b"\r\n".join(extra), True


def merge_304_response(cached_response: bytes, response_304: bytes) -> bytes:
    """
    원 서버의 304 Not Modified 헤더를 기존 캐시된 200 OK 응답에 병합해
    최신 헤더와 기존 본문이 결합된 완전한 200 OK 응답을 생성합니다.
    """
    c_sep = cached_response.find(b"\r\n\r\n")
    if c_sep == -1:
        return cached_response
    c_head, c_body = cached_response[:c_sep], cached_response[c_sep + 4:]
    c_lines = c_head.split(b"\r\n")
    status_line = c_lines[0]

    r_sep = response_304.find(b"\r\n\r\n")
    r_head = response_304[:r_sep] if r_sep != -1 else response_304
    r_lines = r_head.split(b"\r\n")[1:]

    # 304 에서 갱신할 헤더 수집 (hop-by-hop 및 본문 프레이밍 헤더 제외)
    updates = {}
    for line in r_lines:
        if b":" not in line:
            continue
        name, _, _ = line.partition(b":")
        lname = name.strip().decode("latin-1").lower()
        if not lname or lname in _HOP_BY_HOP_HEADERS or lname in ("content-length", "transfer-encoding"):
            continue
        updates.setdefault(lname, []).append(line)

    merged_lines = [status_line]
    replaced = set()
    for line in c_lines[1:]:
        if b":" not in line:
            merged_lines.append(line)
            continue
        name, _, _ = line.partition(b":")
        lname = name.strip().decode("latin-1").lower()
        if lname in updates:
            if lname not in replaced:
                merged_lines.extend(updates[lname])
                replaced.add(lname)
        elif lname != "age":
            merged_lines.append(line)

    for lname, new_lines in updates.items():
        if lname not in replaced:
            merged_lines.extend(new_lines)

    return b"\r\n".join(merged_lines) + b"\r\n\r\n" + c_body


def inject_age_header(response_bytes: bytes, age_seconds: int) -> bytes:
    """캐시 HIT 응답에 RFC 9111 Age 헤더를 설정(기존 Age 가 있으면 갱신)합니다."""
    if not response_bytes:
        return response_bytes
    sep = response_bytes.find(b"\r\n\r\n")
    if sep == -1:
        return response_bytes
    head, body = response_bytes[:sep], response_bytes[sep + 4:]
    lines = head.split(b"\r\n")
    out = [lines[0]]
    age_val = max(0, int(age_seconds))
    for line in lines[1:]:
        name = line.partition(b":")[0].strip().lower()
        if name == b"age":
            continue
        out.append(line)
    out.append(f"Age: {age_val}".encode("latin-1"))
    return b"\r\n".join(out) + b"\r\n\r\n" + body


def normalize_accept_encoding(request_head: bytes = b"", header_value: str = None) -> str:
    """
    요청 헤더의 Accept-Encoding 값을 순서 무관 정규화 문자열로 변환합니다 (Vary 충돌 방지).
      - 예: 'gzip, deflate, br' / 'br, gzip, deflate' -> 'br,deflate,gzip'
      - q=0 으로 거부된 인코딩은 제외합니다.
      - 헤더가 없거나 허용 인코딩이 비어 있으면 'identity' 를 반환합니다.
    """
    raw_values = []
    if header_value is not None:
        raw_values.append(str(header_value))
    elif request_head:
        headers = parse_headers(request_head)
        raw_values.extend(headers.get("accept-encoding", []))

    encodings = set()
    for raw in raw_values:
        for item in raw.split(","):
            part = item.strip().lower()
            if not part:
                continue
            coding, *params = [p.strip() for p in part.split(";")]
            if not coding:
                continue
            rejected = False
            for param in params:
                if param.startswith("q="):
                    try:
                        if float(param[2:].strip()) <= 0.0:
                            rejected = True
                    except ValueError:
                        pass
            if not rejected:
                encodings.add(coding)

    if not encodings:
        return "identity"
    return ",".join(sorted(encodings))


def _is_complete_chunked_body(body: bytes) -> bool:
    """chunked 본문이 0-크기 종료 청크 및 선택적 트레일러까지 완전한지 검증합니다."""
    pos = 0
    end = len(body)
    while True:
        crlf = body.find(b"\r\n", pos)
        if crlf == -1:
            return False
        size_token = body[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            return False
        if chunk_size < 0:
            return False
        pos = crlf + 2
        if chunk_size == 0:
            while True:
                t_crlf = body.find(b"\r\n", pos)
                if t_crlf == -1:
                    return False
                if t_crlf == pos:
                    return (t_crlf + 2) == end
                pos = t_crlf + 2
        if pos + chunk_size + 2 > end:
            return False
        if body[pos + chunk_size : pos + chunk_size + 2] != b"\r\n":
            return False
        pos += chunk_size + 2


def vary_cache_key(base_key: str, request_head: bytes = b"") -> str:
    """기본 URL 캐시 키에 정규화된 Accept-Encoding 변형 키를 결합합니다."""
    if not base_key:
        return base_key
    enc = normalize_accept_encoding(request_head=request_head)
    return f"{base_key}|ae={enc}"


def check_sensitive_path(path: str) -> CacheDecision:
    """URL 경로 세그먼트와 쿼리 파라미터에 민감 키워드(로그인·결제·API·토큰)가 있는지 검사합니다.
    역슬래시(\\), 다중 퍼센트 인코딩(%256c...), 세미콜론 파라미터(;jsessionid=...), '..' 우회를 모두 정규화합니다.
    """
    if not path:
        return CacheDecision(True, "ok:path_clean")

    if "://" in path:
        parsed = urlsplit(path)
        raw_path, raw_query = parsed.path or "", parsed.query or ""
    else:
        no_frag = path.split("#", 1)[0]
        raw_path, _, raw_query = no_frag.partition("?")

    decoded_path = raw_path.replace("\\", "/")
    for _ in range(4):
        nxt = unquote(decoded_path)
        if nxt == decoded_path:
            break
        decoded_path = nxt
    decoded_path = decoded_path.replace("\\", "/")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in decoded_path):
        return CacheDecision(False, "deny:sensitive_path:control_char")
    norm_path = posixpath.normpath(decoded_path).lower()
    for seg in norm_path.split("/"):
        if not seg:
            continue
        base_seg = seg.split(";", 1)[0].strip()
        if base_seg in SENSITIVE_PATH_SEGMENTS:
            return CacheDecision(False, f"deny:sensitive_path:{base_seg}")

    if raw_query:
        for key, _ in parse_qsl(raw_query, keep_blank_values=True):
            lk = unquote(key).strip().lower()
            if lk in SENSITIVE_QUERY_KEYS:
                return CacheDecision(False, f"deny:sensitive_query:{lk}")

    return CacheDecision(True, "ok:path_clean")


# ==============================================================================
# 통합 정책 파사드 (HTTPSCachePolicy)
# ==============================================================================
class HTTPSCachePolicy:
    """
    역할 ③ 통합 캐시 정책 클래스.
      - TargetDomainPolicy (지정 도메인 목록·정규화 + Never-MITM 안전망)
      - 요청 단계 저장/조회 금지 규칙 (can_lookup)
      - 응답 단계 저장 금지 규칙 + 정적 리소스 판별 (can_store)
      - 역할 C / 역할 ② 호환 단축 메서드 (is_cacheable)
      - 스레드 안전한 사유별 판정 통계 (stats)
    """

    def __init__(
        self,
        targets=None,
        include_defaults: bool = False,
        extra_excludes=None,
        static_only: bool = True,
        allow_html: bool = False,
        block_request_cookie: bool = True,
        respect_request_no_cache: bool = False,
        enforce_never_mitm: bool = True,
    ):
        self.domains = TargetDomainPolicy(
            targets=targets,
            include_defaults=include_defaults,
            extra_excludes=extra_excludes,
            enforce_never_mitm=enforce_never_mitm,
        )
        self.static_only = static_only
        self.allow_html = allow_html
        self.block_request_cookie = block_request_cookie
        self.respect_request_no_cache = respect_request_no_cache

        self._stats_lock = threading.Lock()
        self._domain_counts = Counter()
        self._lookup_counts = Counter()
        self._store_counts = Counter()

    @classmethod
    def from_spec(cls, spec: str = "", include_defaults: bool = False, **kwargs) -> "HTTPSCachePolicy":
        """CLI `--mitm` 문자열로부터 정책 객체를 생성합니다."""
        targets = parse_target_spec(spec) if spec else set()
        return cls(targets=targets, include_defaults=include_defaults, **kwargs)

    def _record(self, bucket: Counter, decision: CacheDecision) -> CacheDecision:
        with self._stats_lock:
            bucket[decision.reason] += 1
        return decision

    # ---------- 1) 도메인 판정 (역할 ② MitmSession 연동) ----------
    def check_target_domain(self, host: str) -> CacheDecision:
        return self._record(self._domain_counts, self.domains.check(host))

    def is_target_domain(self, host: str) -> bool:
        """`tls_session.MitmSession(targets=policy.is_target_domain)` 으로 바로 전달합니다."""
        return self.check_target_domain(host).allowed

    # ---------- 2) 요청 단계 캐시 조회/사용 허용 판정 ----------
    def evaluate_request(
        self,
        method: str,
        path: str = "/",
        request_head: bytes = b"",
        request_headers: dict = None,
    ) -> CacheDecision:
        """
        캐시 조회 전에 요청 자체의 안전성을 판정합니다.
        로그인/쿠키/인증/Range/민감 경로 요청은 캐시 HIT 도, 캐시 저장도 하지 않습니다.
        """
        norm_method = (method or "").strip().upper()
        if norm_method != "GET":
            return CacheDecision(False, f"deny:method_{norm_method or 'unknown'}")

        path_decision = check_sensitive_path(path)
        if not path_decision.allowed:
            return path_decision

        headers = parse_headers(request_head) if request_head else _normalize_headers_dict(request_headers)

        if "authorization" in headers or "proxy-authorization" in headers:
            return CacheDecision(False, "deny:request_authorization")

        if self.block_request_cookie and "cookie" in headers:
            return CacheDecision(False, "deny:request_cookie")

        if "range" in headers or "if-range" in headers:
            return CacheDecision(False, "deny:request_range")

        req_cc = parse_cache_control(headers.get("cache-control"))
        if "no-store" in req_cc:
            return CacheDecision(False, "deny:request_no_store")
        if self.respect_request_no_cache:
            if "no-cache" in req_cc:
                return CacheDecision(False, "deny:request_no_cache")
            if any("no-cache" in v.lower() for v in headers.get("pragma", ())):
                return CacheDecision(False, "deny:request_pragma_no_cache")

        return CacheDecision(True, "ok:request_eligible")

    def can_lookup(
        self,
        method: str,
        path: str = "/",
        request_head: bytes = b"",
        request_headers: dict = None,
    ) -> CacheDecision:
        """요청 단계 판정 및 통계 기록."""
        decision = self.evaluate_request(
            method=method,
            path=path,
            request_head=request_head,
            request_headers=request_headers,
        )
        return self._record(self._lookup_counts, decision)

    # ---------- 3) 응답 단계 캐시 저장 허용 판정 ----------
    def evaluate_response_head(
        self,
        method: str,
        path: str,
        resp_head: bytes,
        request_head: bytes = b"",
        request_headers: dict = None,
        skip_request_check: bool = False,
    ) -> CacheDecision:
        """
        응답 헤더만으로 캐시 가능 여부를 사전 판정합니다 (스트리밍 릴레이 즉시 분기용).
        본문 수신 전에 비캐시 응답을 걸러내 TTFB 지연과 불필요한 메모리 버퍼링을 제거합니다.
        """
        if not skip_request_check:
            req_decision = self.evaluate_request(
                method=method,
                path=path,
                request_head=request_head,
                request_headers=request_headers,
            )
            if not req_decision.allowed:
                return req_decision

        if not resp_head:
            return CacheDecision(False, "deny:empty_response")

        first_line = resp_head.split(b"\r\n", 1)[0]
        status_parts = first_line.split(b" ", 2)
        if len(status_parts) < 2 or not status_parts[0].startswith(b"HTTP/"):
            return CacheDecision(False, "deny:malformed_status")
        status_code = status_parts[1].decode("latin-1", errors="ignore")
        if status_code != "200":
            return CacheDecision(False, f"deny:status_{status_code}")

        headers = parse_headers(resp_head)
        if "set-cookie" in headers or "set-cookie2" in headers:
            return CacheDecision(False, "deny:response_set_cookie")
        if "www-authenticate" in headers:
            return CacheDecision(False, "deny:response_www_authenticate")
        if "content-range" in headers:
            return CacheDecision(False, "deny:response_content_range")

        cc_values = headers.get("cache-control")
        cc = parse_cache_control(cc_values)
        if "no-store" in cc:
            return CacheDecision(False, "deny:cache_control_no_store")
        if "private" in cc:
            return CacheDecision(False, "deny:cache_control_private")
        if "no-cache" in cc:
            return CacheDecision(False, "deny:cache_control_no_cache")

        if "s-maxage" in cc:
            s_maxage = _parse_non_negative_int(cc["s-maxage"])
            if s_maxage is None or s_maxage <= 0:
                return CacheDecision(False, "deny:cache_control_s_maxage_zero")
        elif "max-age" in cc:
            max_age = _parse_non_negative_int(cc["max-age"])
            if max_age is None or max_age <= 0:
                return CacheDecision(False, "deny:cache_control_max_age_zero")

        if not cc_values:
            if any("no-cache" in v.lower() for v in headers.get("pragma", ())):
                return CacheDecision(False, "deny:pragma_no_cache")

        _supported_vary = frozenset({"accept-encoding"})
        for vary_val in headers.get("vary", ()):
            vary_fields = {f.strip().lower() for f in vary_val.split(",") if f.strip()}
            if "*" in vary_fields:
                return CacheDecision(False, "deny:vary_star")
            if vary_fields & {"cookie", "authorization"}:
                return CacheDecision(False, "deny:vary_sensitive")
            if vary_fields - _supported_vary:
                return CacheDecision(False, "deny:vary_unsupported")

        meta = extract_cache_metadata(resp_head + b"\r\n\r\n")
        if (
            meta["ttl"] is not None
            and meta["ttl"] <= 0.0
            and not (meta["etag"] or meta["last_modified"] or (meta["swr"] and meta["swr"] > 0.0))
        ):
            return CacheDecision(False, "deny:already_expired_no_validator")

        if self.static_only:
            content_type = headers.get("content-type", ("",))[-1]
            content_disposition = headers.get("content-disposition", ("",))[-1]
            return classify_static_resource(
                path=path,
                content_type=content_type,
                content_disposition=content_disposition,
                allow_html=self.allow_html,
            )

        return CacheDecision(True, "ok:cacheable")

    def evaluate_response(
        self,
        method: str,
        path: str,
        response_bytes: bytes,
        request_head: bytes = b"",
        request_headers: dict = None,
        skip_request_check: bool = False,
        chunked_verified: bool = False,
    ) -> CacheDecision:
        """
        응답을 LRU 캐시에 저장해도 되는지 종합 판정합니다.
        (요청 안전성 -> HTTP 상태/보안 헤더/Cache-Control/Vary -> 본문 완전성 -> 정적 리소스 판별)
        """
        if not skip_request_check:
            req_decision = self.evaluate_request(
                method=method,
                path=path,
                request_head=request_head,
                request_headers=request_headers,
            )
            if not req_decision.allowed:
                return req_decision

        if not response_bytes:
            return CacheDecision(False, "deny:empty_response")

        end = response_bytes.find(b"\r\n\r\n")
        if end == -1:
            return CacheDecision(False, "deny:malformed_response")

        resp_head = response_bytes[:end]
        body_len = len(response_bytes) - (end + 4)

        first_line = resp_head.split(b"\r\n", 1)[0]
        status_parts = first_line.split(b" ", 2)
        if len(status_parts) < 2 or not status_parts[0].startswith(b"HTTP/"):
            return CacheDecision(False, "deny:malformed_status")
        status_code = status_parts[1].decode("latin-1", errors="ignore")
        if status_code != "200":
            return CacheDecision(False, f"deny:status_{status_code}")

        headers = parse_headers(resp_head)

        # 개인정보 · 인증 · 부분 응답 헤더 차단
        if "set-cookie" in headers or "set-cookie2" in headers:
            return CacheDecision(False, "deny:response_set_cookie")
        if "www-authenticate" in headers:
            return CacheDecision(False, "deny:response_www_authenticate")
        if "content-range" in headers:
            return CacheDecision(False, "deny:response_content_range")

        # Cache-Control (RFC 9111 공유 캐시 규칙: s-maxage 가 max-age 보다 우선)
        cc_values = headers.get("cache-control")
        cc = parse_cache_control(cc_values)
        if "no-store" in cc:
            return CacheDecision(False, "deny:cache_control_no_store")
        if "private" in cc:
            return CacheDecision(False, "deny:cache_control_private")
        if "no-cache" in cc:
            return CacheDecision(False, "deny:cache_control_no_cache")

        if "s-maxage" in cc:
            s_maxage = _parse_non_negative_int(cc["s-maxage"])
            if s_maxage is None or s_maxage <= 0:
                return CacheDecision(False, "deny:cache_control_s_maxage_zero")
        elif "max-age" in cc:
            max_age = _parse_non_negative_int(cc["max-age"])
            if max_age is None or max_age <= 0:
                return CacheDecision(False, "deny:cache_control_max_age_zero")

        # HTTP/1.0 Pragma: no-cache (RFC 9111: Cache-Control 이 없을 때만 적용)
        if not cc_values:
            if any("no-cache" in v.lower() for v in headers.get("pragma", ())):
                return CacheDecision(False, "deny:pragma_no_cache")

        # Vary: * 또는 캐시 키(Accept-Encoding)로 분리하지 않는 헤더에 의존하는 응답은 공유 캐시 저장 금지 (RFC 9111 §4.1)
        _supported_vary = frozenset({"accept-encoding"})
        for vary_val in headers.get("vary", ()):
            vary_fields = {f.strip().lower() for f in vary_val.split(",") if f.strip()}
            if "*" in vary_fields:
                return CacheDecision(False, "deny:vary_star")
            if vary_fields & {"cookie", "authorization"}:
                return CacheDecision(False, "deny:vary_sensitive")
            if vary_fields - _supported_vary:
                return CacheDecision(False, "deny:vary_unsupported")

        # 본문 완전성 검사 (역할 C lru_cache.is_cacheable 과 동일 기준, 트레일러 포함 지원)
        chunked = any("chunked" in v.lower() for v in headers.get("transfer-encoding", ()))
        if chunked:
            if not chunked_verified and not _is_complete_chunked_body(response_bytes[end + 4:]):
                return CacheDecision(False, "deny:truncated_chunked")
        elif "content-length" in headers:
            cl_raw = headers["content-length"][-1].strip()
            if not cl_raw.isdigit() or body_len != int(cl_raw):
                return CacheDecision(False, "deny:truncated_body")

        # Age 차감 후 이미 만료(ttl<=0)되었고 검증자(ETag/Last-Modified)나 SWR 창도 없으면 저장 무의미
        meta = extract_cache_metadata(response_bytes)
        if (
            meta["ttl"] is not None
            and meta["ttl"] <= 0.0
            and not (meta["etag"] or meta["last_modified"] or (meta["swr"] and meta["swr"] > 0.0))
        ):
            return CacheDecision(False, "deny:already_expired_no_validator")

        # 정적 리소스 집중 캐싱 판별
        if self.static_only:
            content_type = headers.get("content-type", ("",))[-1]
            content_disposition = headers.get("content-disposition", ("",))[-1]
            return classify_static_resource(
                path=path,
                content_type=content_type,
                content_disposition=content_disposition,
                allow_html=self.allow_html,
            )

        return CacheDecision(True, "ok:cacheable")

    def can_store(
        self,
        method: str,
        path: str,
        response_bytes: bytes,
        request_head: bytes = b"",
        request_headers: dict = None,
        skip_request_check: bool = False,
        chunked_verified: bool = False,
    ) -> CacheDecision:
        """응답 단계 판정 및 통계 기록."""
        decision = self.evaluate_response(
            method=method,
            path=path,
            response_bytes=response_bytes,
            request_head=request_head,
            request_headers=request_headers,
            skip_request_check=skip_request_check,
            chunked_verified=chunked_verified,
        )
        return self._record(self._store_counts, decision)

    def is_cacheable(
        self,
        method: str,
        response_bytes: bytes,
        path: str = "/",
        request_head: bytes = b"",
    ) -> bool:
        """
        역할 C(lru_cache.is_cacheable(method, response)) 및 역할 ②(tls_session.py) 호환 인터페이스.
        """
        return self.can_store(
            method=method,
            path=path,
            response_bytes=response_bytes,
            request_head=request_head,
        ).allowed

    def stats(self) -> dict:
        """스레드 안전하게 도메인/요청/저장 판정 사유별 누적 통계를 반환합니다 (역할 ④ 보고서용)."""
        with self._stats_lock:
            return {
                "targets": list(self.domains.targets),
                "static_only": self.static_only,
                "allow_html": self.allow_html,
                "block_request_cookie": self.block_request_cookie,
                "domain_decisions": dict(self._domain_counts),
                "lookup_decisions": dict(self._lookup_counts),
                "store_decisions": dict(self._store_counts),
            }


# ==============================================================================
# 자체 테스트 (python cache_policy.py --self-test)
# ==============================================================================
def _make_resp(
    body: bytes = b"payload",
    status: str = "200 OK",
    headers: dict = None,
    include_length: bool = True,
) -> bytes:
    lines = [f"HTTP/1.1 {status}".encode("latin-1")]
    hdrs = dict(headers or {})
    if include_length and not any(k.lower() == "content-length" for k in hdrs) and not any(
        k.lower() == "transfer-encoding" for k in hdrs
    ):
        hdrs["Content-Length"] = str(len(body))
    for k, v in hdrs.items():
        if isinstance(v, (list, tuple)):
            for item in v:
                lines.append(f"{k}: {item}".encode("latin-1"))
        else:
            lines.append(f"{k}: {v}".encode("latin-1"))
    return b"\r\n".join(lines) + b"\r\n\r\n" + body


def _run_self_tests() -> bool:
    results = []

    def check(name: str, cond: bool):
        results.append(bool(cond))
        print(f"[{'PASS' if cond else 'FAIL'}] {name}")

    print("=== 1. 도메인 정규화 및 타겟 매칭 ===")
    check(
        "호스트 정규화: 대소문자, 끝 점, 포트, 스킴, IPv6",
        normalize_host("Example.COM.") == "example.com"
        and normalize_host("https://Docs.Python.Org:443/3/") == "docs.python.org"
        and normalize_host("[::1]:443") == "::1"
        and normalize_host("127.0.0.1:8443") == "127.0.0.1",
    )

    bad_hosts_rejected = True
    for bad in ("", "bad host.com", "example.com..", "user@example.com", "example.com:99999", "-bad.com"):
        try:
            normalize_host(bad)
            bad_hosts_rejected = False
        except ValueError:
            pass
    check("비정상 호스트명 ValueError 거절", bad_hosts_rejected)

    broad_rejected = True
    for broad in ("*", ".", ".com", "*.org", "*.co.kr", ".127.0.0.1"):
        try:
            normalize_domain_pattern(broad)
            broad_rejected = False
        except ValueError:
            pass
    check("광역 TLD/공용 접미사/IP 와일드카드 거절", broad_rejected)

    parsed_targets = parse_target_spec("Example.COM., *.wikipedia.org, https://docs.python.org:443/")
    check(
        "CLI 타겟 스펙 파싱 (*.도메인 -> .도메인 통일)",
        parsed_targets == {"example.com", ".wikipedia.org", "docs.python.org"},
    )

    dom = TargetDomainPolicy(targets=["example.com", ".wikipedia.org", ".wikimedia.org"])
    check(
        "정확 일치 / 하위 도메인 일치 / 유사 이름 오매칭 방지",
        dom.is_target("example.com")
        and not dom.is_target("sub.example.com")
        and dom.is_target("ko.wikipedia.org")
        and dom.is_target("wikipedia.org")
        and dom.is_target("UPLOAD.WIKIMEDIA.ORG.")
        and not dom.is_target("badwikipedia.org"),
    )

    broad_dom = TargetDomainPolicy(targets=[".wikipedia.org", ".google.com", ".naver.com", ".shop.example"])
    check(
        "Never-MITM 안전망: 로그인·결제·계정·정부 도메인은 타겟과 겹쳐도 강제 제외",
        not broad_dom.is_target("accounts.google.com")
        and not broad_dom.is_target("nid.naver.com")
        and not broad_dom.is_target("pay.naver.com")
        and not broad_dom.is_target("login.wikipedia.org")
        and not broad_dom.is_target("auth.shop.example")
        and not broad_dom.is_target("www.korea.go.kr")
        and broad_dom.is_target("display.shop.example"),  # 'pay' 부분문자열 오탐 없음 확인
    )

    check(
        "10/11주차 보완: 블랙리스트 대소문자·www.·끝 점 정규화 매칭",
        is_blacklisted_host("GAME.COM.", {"game.com"})
        and is_blacklisted_host("www.game.com", {"game.com"})
        and is_blacklisted_host("sub.game.com", {"game.com"})
        and not is_blacklisted_host("mygame.com", {"game.com"}),
    )

    print("\n=== 2. 정적 리소스 판별 (MIME 우선 + 확장자 보조) ===")
    check(
        "정적 MIME 허용 (이미지·CSS·JS·폰트, 쿼리/파라미터 포함)",
        classify_static_resource("/w/load.php?modules=site&only=styles", "text/css; charset=utf-8").allowed
        and classify_static_resource("/static/app", "application/javascript; charset=utf-8").allowed
        and classify_static_resource("/thumb/photo", "image/webp").allowed
        and classify_static_resource("/font/inter", "font/woff2").allowed,
    )
    check(
        "동적 MIME 거부 (URL 이 .js/.png 로 끝나도 text/html·application/json 이면 차단)",
        not classify_static_resource("/static/app.js", "text/html; charset=utf-8").allowed
        and not classify_static_resource("/data/logo.png", "application/json").allowed
        and not classify_static_resource("/index.html", "text/html").allowed,
    )
    check(
        "Content-Type 미지정/octet-stream 시 확장자 보조 판별 및 attachment 차단",
        classify_static_resource("/assets/logo.png?v=2", "application/octet-stream").allowed
        and classify_static_resource("/assets/style.css#top", "").allowed
        and not classify_static_resource("/download/report.png", "image/png", "attachment; filename=r.png").allowed
        and not classify_static_resource("/download/file.bin", "application/octet-stream").allowed,
    )
    check(
        "allow_html=True 옵션 시 HTML 허용",
        classify_static_resource("/", "text/html; charset=utf-8", allow_html=True).allowed,
    )

    print("\n=== 3. 저장 금지 규칙 (요청 단계 + 응답 단계 + RFC 9111) ===")
    policy = HTTPSCachePolicy(include_defaults=True)

    # 요청 단계 검사
    req_plain = b"GET /static/app.css HTTP/1.1\r\nHost: ko.wikipedia.org\r\n"
    req_cookie = b"GET /static/app.css HTTP/1.1\r\nHost: ko.wikipedia.org\r\nCookie: sid=secret\r\n"
    req_auth = b"GET /static/app.css HTTP/1.1\r\nHost: ko.wikipedia.org\r\nAuthorization: Bearer tok\r\n"
    req_range = b"GET /media/clip.mp4 HTTP/1.1\r\nHost: ko.wikipedia.org\r\nRange: bytes=0-1023\r\n"
    req_nostore = b"GET /static/app.css HTTP/1.1\r\nHost: ko.wikipedia.org\r\nCache-Control: no-store\r\n"

    check("정상 정적 GET 요청 조회 허용", policy.can_lookup("GET", "/static/app.css", req_plain).allowed)
    check(
        "비-GET 메서드 / Cookie / Authorization / Range / 요청 no-store 차단",
        policy.can_lookup("POST", "/static/app.css", req_plain).reason == "deny:method_POST"
        and policy.can_lookup("GET", "/static/app.css", req_cookie).reason == "deny:request_cookie"
        and policy.can_lookup("GET", "/static/app.css", req_auth).reason == "deny:request_authorization"
        and policy.can_lookup("GET", "/media/clip.mp4", req_range).reason == "deny:request_range"
        and policy.can_lookup("GET", "/static/app.css", req_nostore).reason == "deny:request_no_store",
    )
    check(
        "민감 경로(/login, /api, /checkout) 및 민감 쿼리(?token=...) 차단",
        policy.can_lookup("GET", "/login/style.css", req_plain).reason == "deny:sensitive_path:login"
        and policy.can_lookup("GET", "/api/v1/items.js", req_plain).reason == "deny:sensitive_path:api"
        and policy.can_lookup("GET", "/checkout/summary", req_plain).reason == "deny:sensitive_path:checkout"
        and policy.can_lookup("GET", "/img/avatar.png?token=abc", req_plain).reason == "deny:sensitive_query:token",
    )

    # 응답 단계 검사
    resp_css = _make_resp(b"body{color:#000}", headers={"Content-Type": "text/css; charset=utf-8", "Cache-Control": "public, max-age=3600"})
    resp_smaxage = _make_resp(b"\x89PNG...", headers={"Content-Type": "image/png", "Cache-Control": "public, max-age=0, s-maxage=3600"})
    resp_smaxage0 = _make_resp(b"\x89PNG...", headers={"Content-Type": "image/png", "Cache-Control": "public, max-age=3600, s-maxage=0"})
    resp_maxage0 = _make_resp(b"\x89PNG...", headers={"Content-Type": "image/png", "Cache-Control": "public, max-age=0"})
    resp_cookie = _make_resp(b"body{}", headers={"Content-Type": "text/css", "Set-Cookie": "id=1; HttpOnly"})
    resp_private = _make_resp(b"body{}", headers={"Content-Type": "text/css", "Cache-Control": "private, max-age=60"})
    resp_nostore = _make_resp(b"body{}", headers={"Content-Type": "text/css", "Cache-Control": "no-store"})
    resp_nocache = _make_resp(b"body{}", headers={"Content-Type": "text/css", "Cache-Control": "no-cache"})
    resp_pragma = _make_resp(b"body{}", headers={"Content-Type": "text/css", "Pragma": "no-cache"})
    resp_vary_star = _make_resp(b"body{}", headers={"Content-Type": "text/css", "Vary": "*"})
    resp_vary_cookie = _make_resp(b"body{}", headers={"Content-Type": "text/css", "Vary": "Accept-Encoding, Cookie"})
    resp_vary_enc = _make_resp(b"body{}", headers={"Content-Type": "text/css", "Vary": "Accept-Encoding"})
    resp_html = _make_resp(b"<html>hi</html>", headers={"Content-Type": "text/html; charset=utf-8"})
    resp_404 = _make_resp(b"not found", status="404 Not Found", headers={"Content-Type": "text/css"})
    resp_trunc = b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nContent-Length: 50\r\n\r\nshort"
    resp_chunk_ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n"
    resp_chunk_bad = b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n"

    check("정상 정적 CSS 응답 저장 허용", policy.can_store("GET", "/a.css", resp_css, req_plain).allowed)
    check(
        "RFC 9111 공유 캐시: s-maxage>0 은 max-age=0 보다 우선(허용), s-maxage=0/max-age=0 은 거부",
        policy.can_store("GET", "/a.png", resp_smaxage, req_plain).allowed
        and policy.can_store("GET", "/a.png", resp_smaxage0, req_plain).reason == "deny:cache_control_s_maxage_zero"
        and policy.can_store("GET", "/a.png", resp_maxage0, req_plain).reason == "deny:cache_control_max_age_zero",
    )
    check(
        "Set-Cookie / private / no-store / no-cache / Pragma:no-cache / 404 차단",
        policy.can_store("GET", "/a.css", resp_cookie, req_plain).reason == "deny:response_set_cookie"
        and policy.can_store("GET", "/a.css", resp_private, req_plain).reason == "deny:cache_control_private"
        and policy.can_store("GET", "/a.css", resp_nostore, req_plain).reason == "deny:cache_control_no_store"
        and policy.can_store("GET", "/a.css", resp_nocache, req_plain).reason == "deny:cache_control_no_cache"
        and policy.can_store("GET", "/a.css", resp_pragma, req_plain).reason == "deny:pragma_no_cache"
        and policy.can_store("GET", "/a.css", resp_404, req_plain).reason == "deny:status_404",
    )
    check(
        "Vary: * 및 Vary: Cookie 차단 / Vary: Accept-Encoding 허용",
        policy.can_store("GET", "/a.css", resp_vary_star, req_plain).reason == "deny:vary_star"
        and policy.can_store("GET", "/a.css", resp_vary_cookie, req_plain).reason == "deny:vary_sensitive"
        and policy.can_store("GET", "/a.css", resp_vary_enc, req_plain).allowed,
    )
    check(
        "정적 리소스 전용 기본값: HTML 응답 거부 + 본문 잘림/불완전 chunked 거부 / 완전 chunked 허용",
        policy.can_store("GET", "/", resp_html, req_plain).reason == "deny:non_static_mime:text/html"
        and policy.can_store("GET", "/a.css", resp_trunc, req_plain).reason == "deny:truncated_body"
        and policy.can_store("GET", "/a.css", resp_chunk_bad, req_plain).reason == "deny:truncated_chunked"
        and policy.can_store("GET", "/a.css", resp_chunk_ok, req_plain).allowed,
    )

    print("\n=== 4. 역할 ②/C 인터페이스 호환 및 스레드 안전 통계 ===")
    check(
        "is_cacheable(method, response) 2인자 호환 및 callable is_target_domain 확인",
        callable(policy.is_target_domain)
        and policy.is_target_domain("ko.wikipedia.org")
        and policy.is_cacheable("GET", resp_css)
        and not policy.is_cacheable("GET", resp_html),
    )

    # 16개 스레드 동시 판정 통계 일관성 테스트
    conc_policy = HTTPSCachePolicy(include_defaults=True)
    barrier = threading.Barrier(16)

    def _worker():
        barrier.wait(timeout=5.0)
        for _ in range(25):
            conc_policy.is_target_domain("ko.wikipedia.org")
            conc_policy.can_store("GET", "/a.css", resp_css, req_plain)

    threads = [threading.Thread(target=_worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    st = conc_policy.stats()
    check(
        "16-스레드 동시 정책 판정 통계 무손실 (각 400회 일치)",
        sum(st["domain_decisions"].values()) == 400
        and sum(st["store_decisions"].values()) == 400,
    )

    print("\n=== 5. TTL(Freshness) 추출 및 304 조건부 재검증 헬퍼 ===")
    r_smax = (
        b"HTTP/1.1 200 OK\r\nCache-Control: public, max-age=60, s-maxage=120\r\n"
        b"Age: 20\r\nETag: \"v1\"\r\nLast-Modified: Wed, 21 Oct 2025 07:28:00 GMT\r\n"
        b"Content-Length: 2\r\n\r\nhi"
    )
    meta_smax = extract_cache_metadata(r_smax)
    check(
        "s-maxage 최우선 + Age 차감(120-20=100) + ETag/Last-Modified 추출",
        meta_smax["ttl"] == 100.0
        and meta_smax["etag"] == '"v1"'
        and meta_smax["last_modified"] == "Wed, 21 Oct 2025 07:28:00 GMT",
    )
    r_exp = (
        b"HTTP/1.1 200 OK\r\nDate: Wed, 21 Oct 2025 07:28:00 GMT\r\n"
        b"Expires: Wed, 21 Oct 2025 07:33:00 GMT\r\nContent-Length: 2\r\n\r\nhi"
    )
    check(
        "Expires - Date 기반 TTL 계산(300초)",
        extract_cache_metadata(r_exp)["ttl"] == 300.0,
    )
    cond_head, injected = add_conditional_headers(req_plain, etag='"v1"', last_modified="Wed, 21 Oct 2025 07:28:00 GMT")
    cond_dup, injected_dup = add_conditional_headers(cond_head, etag='"v2"')
    check(
        "조건부 헤더 주입 및 기존 조건부 요청 보호",
        injected and b"If-None-Match: \"v1\"" in cond_head and b"If-Modified-Since:" in cond_head and not injected_dup,
    )
    resp_304 = (
        b"HTTP/1.1 304 Not Modified\r\nCache-Control: public, max-age=600\r\n"
        b"ETag: \"v1-new\"\r\n\r\n"
    )
    merged = merge_304_response(r_smax, resp_304)
    check(
        "304 응답 병합: 200 OK·기존 본문 유지 + 새 Cache-Control/ETag 반영",
        parse_status_code(merged) == 200
        and merged.endswith(b"\r\n\r\nhi")
        and b"max-age=600" in merged
        and b'ETag: "v1-new"' in merged,
    )
    aged = inject_age_header(r_smax, 42)
    check("Age 헤더 갱신 삽입", b"Age: 42\r\n" in aged and b"Age: 20" not in aged)
    check(
        "Accept-Encoding 정규화 및 Vary 캐시 키 분리 (순서 무관, q=0 제외, identity 기본값)",
        normalize_accept_encoding(header_value="gzip, deflate, br") == "br,deflate,gzip"
        and normalize_accept_encoding(header_value="br, gzip;q=1.0, deflate;q=0.5, zstd;q=0") == "br,deflate,gzip"
        and normalize_accept_encoding(b"GET /a.css HTTP/1.1\r\nHost: example.com") == "identity"
        and vary_cache_key("https://a/x.css", b"GET /x.css HTTP/1.1\r\nAccept-Encoding: gzip")
        != vary_cache_key("https://a/x.css", b"GET /x.css HTTP/1.1\r\nAccept-Encoding: br"),
    )

    passed = sum(results)
    print(f"\n{passed}/{len(results)} passed")
    return all(results)


def main() -> None:
    parser = argparse.ArgumentParser(description="Role ③: HTTPS MITM Target Domain & Static Cache Policy")
    parser.add_argument("--self-test", action="store_true", help="Run comprehensive self-tests")
    parser.add_argument("--targets", default="", help="Comma-separated target domains (default: built-in presets)")
    parser.add_argument("--check-host", default="", help="Check whether a host is eligible for MITM caching")
    args = parser.parse_args()

    if args.self_test:
        sys.exit(0 if _run_self_tests() else 1)

    policy = (
        HTTPSCachePolicy.from_spec(args.targets)
        if args.targets
        else HTTPSCachePolicy(include_defaults=True)
    )
    if args.check_host:
        decision = policy.check_target_domain(args.check_host)
        print(json.dumps({"host": args.check_host, "allowed": decision.allowed, "reason": decision.reason}, ensure_ascii=False))
        return

    print(json.dumps(policy.stats(), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
