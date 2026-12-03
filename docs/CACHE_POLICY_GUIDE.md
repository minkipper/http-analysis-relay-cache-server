# HTTPS 캐시 정책 가이드 (역할 ③ 캐시 정책)

기획 3(**타겟 도메인 한정 MITM + 정적 리소스 집중 캐싱**)에서 **무엇을 복호화하고, 무엇을 캐싱하며, 무엇을 절대 저장하지 않을지** 결정하는 `cache_policy.py`의 설계와 연동 가이드입니다.

---

## 1. 3단계 정책 구조

### ① 지정 도메인 목록 · 정규화 (`TargetDomainPolicy`)
- **호스트 정규화 (`normalize_host`)**: 대소문자, 스킴(`https://`), 포트(`:443`), 경로, FQDN 끝 점(`.`), IPv6(`[::1]`)를 정규화하고 RFC 1123 / IP 유효성을 검증합니다.
- **패턴 매칭 (`normalize_domain_pattern`, `match_domain`)**:
  - `example.com`: 정확히 `example.com`만 일치
  - `.wikipedia.org` 또는 `*.wikipedia.org`: `wikipedia.org` 및 모든 하위 도메인(`ko.wikipedia.org` 등) 일치 (`badwikipedia.org` 오매칭 방지)
  - 보안상 TLD 단독 와일드카드(`.com`, `.org`) 및 2단계 공용 접미사(`.co.kr` 등)는 거절합니다.
- **Never-MITM 안전망 (`NEVER_MITM_DOMAINS`, `NEVER_MITM_HOST_LABELS`)**:
  - 설령 넓은 도메인을 타겟으로 넣더라도 정부(`.go.kr`, `.gov`), 포털 계정/결제(`accounts.google.com`, `nid.naver.com`, `pay.*`), 인증/금융 라벨(`login`, `auth`, `oauth`, `sso`, `bank`, `checkout` 등)을 가진 호스트는 **강제로 MITM 제외(기존 CONNECT 터널 유지)**합니다.
  - 부분 문자열이 아니라 **DNS 라벨 단위 정확 일치**로 검사하므로 `display.example.com` 같은 정상 도메인은 오탐하지 않습니다.
- **기본 시연 프리셋 (`DEFAULT_TARGET_DOMAINS`)**:
  - `ko.wikipedia.org`, `en.wikipedia.org`, `upload.wikimedia.org`, `docs.python.org`, `example.com`

### ② 정적 리소스 판별 (`classify_static_resource`)
1. `Content-Disposition: attachment`(명시적 파일 다운로드)는 거부합니다.
2. **응답 `Content-Type`(MIME 타입) 1순위 판별**:
   - 허용: `image/*`, `font/*`, `audio/*`, `video/*`, `text/css`, `application/javascript`, `text/javascript` 등
   - 거부: `text/html`, `application/json`, `application/xml`, `text/event-stream` 등 동적 콘텐츠
   - 장점: 위키백과의 `/w/load.php?modules=site&only=styles`처럼 URL 확장자가 `.php`여도 `text/css`면 정확히 캐싱하고, 반대로 `/app.js`가 로그인 HTML 페이지(`text/html`)를 반환하면 안전하게 차단합니다.
3. **`Content-Type` 미지정 또는 `application/octet-stream` 시 URL 확장자 보조 판별**:
   - `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.svg`, `.ico`, `.avif`, `.css`, `.js`, `.mjs`, `.woff`, `.woff2`, `.ttf`, `.otf`, `.mp4`, `.webm` 등

### ③ 저장 금지 규칙 (`HTTPSCachePolicy.can_lookup` / `can_store`)
- **요청 단계 차단 (`can_lookup`)** — 캐시 조회·저장 모두 스킵:
  - `GET` 외 메서드 (`POST`, `PUT`, `DELETE` 등)
  - 민감 경로 세그먼트 (`/login`, `/logout`, `/auth`, `/oauth`, `/session`, `/account`, `/checkout`, `/payment`, `/cart`, `/admin`, `/api`, `/graphql` 등)
  - 민감 쿼리 파라미터 (`?token=`, `?access_token=`, `?api_key=`, `?sid=`, `?csrf=` 등)
  - `Authorization`, `Proxy-Authorization`, `Cookie`(기본 차단), `Range`/`If-Range`, 요청 `Cache-Control: no-store`
- **응답 단계 차단 (`can_store`)**:
  - `200 OK` 외 상태 코드
  - `Set-Cookie`, `Set-Cookie2`, `WWW-Authenticate`, `Content-Range`
  - `Cache-Control`: `no-store`, `private`, `no-cache`, 그리고 **RFC 9111 공유 캐시 규칙**(`s-maxage <= 0`이거나 `s-maxage` 없이 `max-age <= 0`인 경우 차단; `max-age=0, s-maxage=3600`은 허용)
  - `Cache-Control` 부재 시 `Pragma: no-cache`
  - `Vary: *`, `Vary: Cookie`, `Vary: Authorization`
  - 본문 잘림 (`Content-Length` 불일치, `Transfer-Encoding: chunked`의 `0\r\n\r\n` 미종료)

---

## 2. 역할 ②(`tls_session.py`) · 역할 ④ 통합 방법

`tls_session.MitmSession`은 이미 `targets`에 `host -> bool` 함수를 받도록 설계되어 있습니다.

### 2.1 `integrated_proxy_v2.py`에서 정책 객체 생성 및 연결

```python
import cache_policy
import tls_session

policy = cache_policy.HTTPSCachePolicy.from_spec(
    mitm_hosts,
    include_defaults=not bool(mitm_hosts),  # --mitm 미지정 시 프리셋 사용 등 선택 가능
    static_only=True,
    allow_html=False,
    block_request_cookie=True,
)
session = tls_session.MitmSession(
    targets=policy.is_target_domain,
    cache_policy=policy,  # 아래 2.2 연동 시 전달
    verbose=verbose,
)
```

### 2.2 `tls_session.py`의 `_serve_one()` 연동 포인트 (2곳)

1. **캐시 조회 전 (`use_cache` 판정)**:
   ```python
   lookup_ok = (
       self._policy.can_lookup(method, path, head).allowed
       if self._policy is not None
       else (method == "GET")
   )
   use_cache = lookup_ok and not server.disable_cache
   ```
2. **캐시 저장 전 (`is_cacheable` 판정)**:
   ```python
   decision = (
       self._policy.can_store(method, path, response, head)
       if self._policy is not None
       else None
   )
   can_store = decision.allowed if decision is not None else server.is_cacheable(method, response)
   ```

> **참고**: `policy.is_cacheable(method, response)`는 기존 역할 C(`lru_cache.is_cacheable`)와 동일한 2인자 시그니처도 지원하며, 종료 시 `policy.stats()`를 호출하면 사유별(`ok:static_mime:...`, `deny:request_cookie`, `deny:non_static_mime:text/html` 등) 누적 통계를 역할 ④ 성능 분석 보고서에 바로 활용할 수 있습니다.

---

## 3. 실행 및 자체 테스트

```bash
# 전체 자체 테스트 실행
py cache_policy.py --self-test

# 특정 도메인의 MITM 대상 판정 확인
py cache_policy.py --check-host ko.wikipedia.org
py cache_policy.py --check-host accounts.google.com
py cache_policy.py --targets "example.com,*.wikipedia.org" --check-host login.wikipedia.org
```
