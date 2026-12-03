# 1203 build — 통합 HTTP/HTTPS 릴레이 · 분석 · 캐시 프록시 서버

이 폴더에는 기본 HTTP 중계/캐시/분석 프록시(역할 A~D)와 선택적 HTTPS TLS 캐싱(역할 1~3)을 하나로 통합한 실행 빌드 및 핵심 모듈이 들어 있습니다.

> [!IMPORTANT]
> **필수 확인: Root CA 인증서를 별도로 OS에 등록하지 않으면 HTTPS 대상 사이트가 열리지 않습니다.**
>
> 이 프로그램을 처음 실행하면 실행 파일 옆에 `certs/ca.crt`, `certs/ca.key`, `certs/leaf.key` 가 자동으로 생성되지만, **OS 신뢰할 수 있는 루트 인증 기관 저장소에 자동으로 등록되지는 않습니다.**
>
> 따라서 인증서 등록 명령어를 따로 실행하지 않은 상태에서 HTTPS 대상 도메인에 접속하면 브라우저에서 **`net::ERR_CERT_AUTHORITY_INVALID`** 오류가 발생하며(프록시 측에서는 `SSLV3_ALERT_CERTIFICATE_UNKNOWN` / `WinError 10053` 등으로 연결이 끊어짐), 대상 HTTPS 페이지가 정상적으로 표시되지 않습니다.
>
> 1. 프록시를 최소 1회 실행해 `certs/ca.crt` 파일을 생성한 뒤,
> 2. 아래 **인증서 등록 명령어**를 별도로 실행하고,
> 3. **열려 있던 Chrome 창을 모두 닫은 다음 프록시를 다시 실행**해야 HTTPS 대상 사이트가 정상 동작합니다.

---

## 1. 파일 구성

| 파일명 | 설명 | 비고 |
| --- | --- | --- |
| `integrated_https_proxy_bundle.py` | **단일 파일 독립 실행본 (권장)** | `http_parser.py`, `lru_cache.py`, `proxy.py`, `cache_policy.py`, `pki.py`, `role_d_concurrency.py`, `tls_session.py`, `integrated_https_proxy.py` 등 8개 모듈을 하나의 파일에 내장. 다른 `.py` 파일 없이 이 파일 단독으로 실행 가능 |
| `integrated_https_proxy.py` | 통합 프록시 진입점 소스 | 저장소 루트의 `proxy.py`, `http_parser.py`, `lru_cache.py`, `role_d_concurrency.py` 및 같은 폴더의 역할 1~3 모듈을 함께 import하여 실행 |
| `pki.py` | 역할 1 — 동적 CA 및 호스트별 인증서 발급 (`HTTP Relay Cache Server Dev CA`) | `certs/ca.crt`, `certs/ca.key`, `certs/leaf.key`, `certs/hosts/<host>.crt` 생성 |
| `tls_session.py` | 역할 2 — HTTPS TLS MITM / Blind Tunnel 세션 관리 | `MitmSession`, ALPN `["http/1.1"]`, 클라이언트 keep-alive 처리 |
| `cache_policy.py` | 역할 3 — HTTPS MITM 대상 도메인 및 정적 리소스 캐시 정책 | `DEFAULT_TARGET_DOMAINS`, `NEVER_MITM_DOMAINS`, 정적 MIME 필터, RFC 9111 규칙, 블랙리스트 정규화 |

---

## 2. 실행 전 필수 설정: Root CA 인증서 생성 및 등록 (Windows 기준)

### Step 1. `certs/ca.crt` 생성
`integrated_https_proxy_bundle.py` (또는 `integrated_https_proxy.py`)를 한 번 실행하면 실행 위치 기준 `certs/ca.crt`가 자동 생성됩니다.

- Windows 환경에서 `openssl.exe`가 `PATH`에 없더라도 통합 실행본은 자동으로 **`wsl --exec openssl`** 브리지를 통해 인증서를 생성합니다.
- 네이티브 `openssl`이 이미 `PATH`에 있다면 `python -c "import pki"` 로도 `certs/ca.crt`를 먼저 생성할 수 있습니다.
- 인증서를 아직 등록하기 전 첫 실행에서 Chrome이 `net::ERR_CERT_AUTHORITY_INVALID`를 띄웠다면, Chrome을 닫아 프록시를 종료한 뒤 Step 2를 진행하세요.

### Step 2. Root CA 등록 명령어 실행 (필수)
PowerShell에서 `certs\ca.crt`가 있는 폴더 기준으로 아래 명령어를 실행해 현재 사용자 신뢰할 수 있는 루트 인증 기관 저장소에 등록합니다.

```powershell
certutil -user -addstore Root "certs\ca.crt"
```

> GUI로 직접 등록하려면 `certs\ca.crt`를 더블클릭한 뒤 **인증서 설치 → 현재 사용자 → 모든 인증서를 다음 저장소에 저장 → 신뢰할 수 있는 루트 인증 기관**을 선택해도 됩니다.

### Step 3. Chrome 재실행
인증서 등록 직후에는 기존 Chrome 프로세스가 이전 신뢰 상태를 유지할 수 있으므로, **열려 있는 Chrome 창을 닫은 상태에서** 프록시를 다시 실행하세요.

### (선택) 데모/테스트 후 Root CA 제거 명령어
테스트를 마친 뒤 개발용 루트 인증서를 Windows 저장소에서 제거하려면 아래 명령어를 실행합니다.

```powershell
certutil -user -delstore Root "HTTP Relay Cache Server Dev CA"
```

---

## 3. 빠른 실행 방법

### 1) 내장 자가 테스트 (`--self-test`)
브라우저나 OS Root CA 등록 없이 Role 3(21개), Role 2(12개), Unified E2E(5개) 검증을 실행합니다.

```powershell
python integrated_https_proxy_bundle.py --self-test
```

### 2) 기본 HTTPS 통합 프록시 실행 (Root CA 등록 후)
`127.0.0.1:8888` 프록시를 띄우고 기본 URL(`https://docs.python.org/3/`)로 Chrome을 자동 실행합니다.

```powershell
python integrated_https_proxy_bundle.py
```

### 3) 인증서 등록 없이 HTTP 전용 데모 실행 (`--no-https-cache`)
Root CA 인증서를 등록하지 않고 일반 HTTP 중계/캐시 동작만 확인하려면 `--no-https-cache` 옵션을 사용합니다.

```powershell
python integrated_https_proxy_bundle.py --no-https-cache --url "http://www.arngren.net/"
```

---

## 4. 주요 CLI 옵션

| 옵션 | 기본값 | 설명 |
| --- | --- | --- |
| `--host` | `127.0.0.1` | 프록시 바인딩 주소 |
| `--port` | `8888` | 프록시 수신 포트 |
| `--mitm <spec>` | Role 3 `DEFAULT_TARGET_DOMAINS` | 쉼표(`,`)로 구분된 HTTPS MITM 캐싱 대상 도메인 목록. 비워 두면 기본 대상 도메인 사용 |
| `--no-https-cache` | 비활성화 | 선택적 HTTPS TLS 캐싱을 끄고 모든 `CONNECT` 요청을 Blind Tunnel로 통과 |
| `--allow-html` | 비활성화 | 대상 HTTPS 도메인에서 `text/html` 응답도 캐싱 허용 |
| `--allow-request-cookie` | 비활성화 | 브라우저가 인증 목적이 아닌 `Cookie` 헤더를 보내도 정적 자산 캐싱 허용 |
| `--max-bytes` | `10485760` (10 MB) | 메모리 LRU 캐시 최대 총 용량 |
| `--max-item-bytes` | 기본 설정값 | 단일 캐시 항목 최대 크기 |
| `--max-threads` | `64` | 동시 요청 처리 최대 스레드 수 |
| `--single-thread` | 비활성화 | 단일 스레드 모드로 실행 |
| `--no-cache` | 비활성화 | 캐시 저장/조회 비활성화 |
| `--url <url>` | `https://docs.python.org/3/` (`--no-https-cache` 시 `http://www.arngren.net/`) | 자동 실행되는 Chrome 시작 URL |
| `--no-browser` | 비활성화 | Chrome 자동 실행 비활성화 |
| `--quiet` | 비활성화 | 콘솔 로그 출력 최소화 |
| `--save-report <path>` | 미지정 | 종료 시 요약/분석 리포트 파일 저장 경로 |
| `--self-test` | 비활성화 | 통합 내장 테스트 실행 후 종료 |

---

## 5. 환경 및 동작 참고 사항

- **기본 HTTPS 대상 도메인 (`DEFAULT_TARGET_DOMAINS`)**: `ko.wikipedia.org`, `en.wikipedia.org`, `upload.wikimedia.org`, `docs.python.org`, `example.com`
- **기본 시작 URL이 `https://docs.python.org/3/`인 이유**: `https://ko.wikipedia.org/wiki/HTTP` 등 Wikimedia 계열은 봇 정책으로 인해 `429` (`Please respect our robot policy https://w.wiki/4wJS when crawling us`) 응답이 반환될 수 있습니다. 반면 `https://docs.python.org/3/`는 `/3/_static/py.svg`, `/3/_static/pydoctheme.css` 등 정적 리소스가 `200 OK`로 정상 응답되어 HTTPS 캐싱 동작을 안정적으로 확인할 수 있습니다.
- **보안 예외 도메인 (`NEVER_MITM_DOMAINS`)**: 금융/인증/민감 도메인은 HTTPS 복호화 없이 Blind Tunnel로 우회합니다.
- **OpenSSL 요구사항**: 호스트별 인증서 동적 발급(`pki.py`)에는 OpenSSL이 필요합니다. Windows에 `openssl.exe`가 없으면 실행 시 `wsl --exec openssl`을 자동으로 사용하므로 WSL과 `openssl`이 설치되어 있어야 HTTPS MITM 기능을 사용할 수 있습니다.
