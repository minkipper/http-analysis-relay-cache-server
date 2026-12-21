# [컴퓨터 네트워크 팀 프로젝트] 초기 README 기획안 대비 최종 구현 차이점 분석 보고서

- **프로젝트명**: 멀티스레드 기반 고성능 HTTP/HTTPS 프록시 및 LRU 캐싱 서버 구현 (팀 `CACHE_COW`)
- **비교 기준**:
  1. **최초 커밋 README (`834f208`)**: *Building a Relay Cache Server through HTTP Protocol Analysis* (주차 9~15 초기 기술 아키텍처 구상안)
  2. **4인 팀 기획안 README (`e012088`)**: *멀티스레드 기반 고성능 HTTP 프록시 및 LRU 캐싱 서버 구현* (역할 A~D 분담 확정안)
  3. **최종 완성본 (`최종 버전/`, 커밋 `ea5e785`)**: 8개 모듈 통합 아키텍처 + 단일 Windows 실행파일(`LRUProxyServer.exe`, `8.58 MB`) + 14주차 최종 실측 검증 패키지
- **작성 일시**: 2026-12-21

---

## 1. 보고서 목적 및 비교 개요

본 보고서는 프로젝트 시작 시점에 작성한 **최초 `README.md`(`834f208` 초기 구상안 및 `e012088` 4인 팀 기획안)**와 10~14주차 개발·실측을 거쳐 완성한 **최종 제출본(`최종 버전/`, `LRUProxyServer.exe`)** 간의 구조적·기능적·운영적 차이점을 객관적으로 정리한다.

초기 기획은 **평문 HTTP 중심의 학습용 중계 캐시 서버**로 출발했으나, 실제 웹 환경(HTTPS 보편화, Fastly CDN의 짧은 TTL, 브라우저 L1 캐시 간섭, Chrome Preconnect 유휴 소켓에 의한 HoL Blocking)에서 직면한 공학적 문제를 매 주차 실측으로 진단하고 해결하는 과정에서 **선택적 HTTPS MITM, RFC 9111 표준 캐시 정합성, HTTP/HTTPS 이중 업스트림 연결 풀링, 듀얼 콘솔 실시간 제어, 독립 실행파일(`.exe`) 배포**까지 고도화되었다.

---

## 2. 핵심 항목별 한눈에 비교 (초기 README vs 최종 완성본)

| 비교 항목 | 최초 커밋 README (`834f208`) | 4인 팀 기획안 README (`e012088`) | 최종 완성본 (`최종 버전/`, `ea5e785`) |
| :--- | :--- | :--- | :--- |
| **지원 프로토콜** | 평문 HTTP 전용 | 평문 HTTP 전용 | **HTTP + HTTPS** (`CONNECT` 터널링 + **지정 도메인 선택적 HTTPS MITM**) |
| **팀 역할 및 모듈 구조** | 기능별 디렉터리 구상 (`src/proxy/`, `src/cache/`, `src/agent/`, `bench/`) | 4인 1단계 모듈 (`proxy.py`, `http_parser.py`, `lru_cache.py`, `role_d_concurrency.py`) | **4인 2단계 8모듈 통합** (기존 4모듈 + `pki.py`, `tls_session.py`, `cache_policy.py`, `integrated_https_proxy.py`) |
| **실행 환경 및 제약** | Python 기반 (세부 제약 미명시) | Python 3(`socket`, `threading` 전용), WSL(Ubuntu Linux) | **Windows 11 / Python 3.12·3.14 표준 라이브러리 + `openssl`** (사설 인증서 발급용 최소 예외) |
| **배포 형태** | 소스코드 직접 실행 | 4개 `.py` 모듈 통합 루프 실행 | **단일 Windows 실행파일 `LRUProxyServer.exe` (`8.58 MB`, Python 불필요)** + `LRUProxyServer.spec` + `src/` |
| **LRU 캐시 엔진** | 스레드 안전 LRU + `Cache-Control`/`ETag`/`304` 구상 | 딕셔너리+이중 연결 리스트 O(1) LRU (기본 메모리 캐시) | **바이트 상한(`max_bytes`) + 단일 대형 항목 거부 + `__slots__` O(1) LRU + `FRESH`/`STALE`/`MISS` 3상태 판별** |
| **HTTP 표준 정합성** | `Cache-Control`, `ETag`, `304` 개념 제시 | 기본 HTTP 헤더 파싱·URL 추출 | **RFC 9111 TTL 우선순위(`s-maxage`→`max-age`→`Expires-Date`, `Age` 차감), `304` 헤더 병합·`200` 복원, `Vary: Accept-Encoding` 분리, 요청/응답 양방향 `chunked`** |
| **연결 풀링 (L4/TLS)** | L4 TCP Keep-Alive 연결 풀링 구상 | 미포함 (초기 `Connection: close`) | **HTTP(`UpstreamHttpPool`) + HTTPS(`UpstreamTlsPool`) 이중 풀링** + stale 소켓 자동 복구 (TLS 재사용률 **92.11%**) |
| **보안·접근 제어** | 미포함 | 정적 유해 사이트 블랙리스트 (`set` 검색) | **대소문자·`www.`·끝점 정규화 `403` 차단 + 실행 중 동적 `block`/`unblock` + `Allowlist`/`Never-MITM` 이중 안전망 + 위조 원 서버 `502` 차단** |
| **브라우저 연동 및 L1 캐시 처리** | 언급 없음 | 수동 브라우저 프록시 설정 | **Chromium(Chrome/Edge/Brave) 자동 탐지·격리 프로필 실행 + 응답 헤더 제어로 브라우저 L1 캐시 가로채기 차단** (`--keep-browser-cache`로 L1+L2 하이브리드 전환 가능) |
| **Upstage Solar AI 에이전트** | `AGENTS.md` 기반 `solar-pro`/`solar-mini` 상시 자동 정책 튜닝 루프 | 기획안에서 일시 생략 (코어 소켓 집중) | **`SolarProxyAgent`(`solar-pro4`) 통합** — 세션 종료 시 도구 호출(`get_proxy_report`, `get_cache_config`) 기반 종합 진단 + `.env` 자동 탐지 + 미설정 시 로컬 폴백 |
| **모니터링 및 운영 UI** | 실시간 모니터링 대시보드 구상 | 미포함 | **듀얼 콘솔 아키텍처** (메인 요청 로그 창 + 별도 `LiveDashboard`·`ControlServer` 로컬 RPC 실시간 제어 창) |
| **검증 및 평가 방법** | `bench.py` 워크로드 벤치마크 구상 | 응답 속도 비교 테스트 | **4계층 검증**: 자동 회귀 **96/96 PASS**(`--self-test` 50 + `lru_cache` 46), 내부 스윕 벤치, 실제 HTTP/HTTPS **Chrome CDP 실측**, **Wireshark 3장면 패킷 캡처** |

---

## 3. 영역별 상세 차이점 분석

### 3.1 프로토콜 및 아키텍처: 평문 HTTP 중계기 → 선택적 HTTPS MITM 통합 프록시
- **초기 README**: `834f208`과 `e012088` 모두 **평문 HTTP**만을 대상으로 설계되었다. 현대 웹 트래픽의 대부분이 HTTPS라는 현실적 제약은 초기 기획 단계에서 다루어지지 않았다.
- **최종 구현**: 11주차 HTTP 실측(`www.arngren.net`) 이후 HTTPS 캐싱의 필요성이 도출되어, 기존 4개 코어 모듈을 유지한 채 4인 2단계 확장 모듈(`pki.py`, `tls_session.py`, `cache_policy.py`, `integrated_https_proxy.py`)을 결합했다.
  - 전체 HTTPS를 무분별하게 복호화하지 않고 **지정 공개 도메인(`Allowlist`)만 TLS 종단(ALPN `http/1.1` 고정)**하며, 비대상 도메인 및 금융·정부·계정(`Never-MITM`, 예: `accounts.google.com`)은 복호화 없이 L4 암호화 `CONNECT` 터널로 투명 통과시킨다.
  - 사설 Root CA는 `%LOCALAPPDATA%\LRUProxyServer\certs`에 저장되며, CN 이름만 검사하던 초기 방식의 인증서 불일치 오류(`ERR_CERT_AUTHORITY_INVALID`)까지 **SHA-1 지문 대조 검증 및 구버전 CA 자동 정리**로 해결했다.

### 3.2 캐싱 엔진 및 RFC 9111 정합성: 개념 구상 → 실전 웹 표준 준수
- **초기 README**: `834f208`에서 `Cache-Control`, `ETag`, `304`를 목표로 제시했으나, `e012088` 4인 기획안에서는 우선 구현 난이도를 고려해 단순 URL 기반 메모리 LRU로 범위를 좁혔다.
- **최종 구현**: 10주차의 바이트 기반 O(1) LRU 위에 12~14주차에 걸쳐 초기 비전을 넘어서는 프로토콜 정합성을 완성했다.
  - **만료·재검증 파이프라인**: `_Node.__slots__`에 `stored_at`, `expires_at`, `etag`, `last_modified`를 저장해 `FRESH` / `STALE` / `MISS` 3상태를 O(1)로 판별하고, `STALE` 시 `If-None-Match`·`If-Modified-Since`를 주입해 원 서버 `304 Not Modified` 응답을 기존 본문과 병합(`merge_304_response`)해 `200 OK`로 복원한다.
  - **공유 캐시 보안 및 호환성**: RFC 9111 공유 캐시 규칙(`s-maxage` 우선, `Age` 차감, `private`·`Set-Cookie`·`Cookie`·`/login`·`?token=` 제외), **`Vary: Accept-Encoding` 키 정규화 분리**(`gzip, br == br, gzip`, `q=0` 제외), 요청/응답 양방향 **`chunked` 프레이밍**을 추가했다.
  - **브라우저 L1 캐시 가로채기 방지**: Chrome 130+가 `--disk-cache-size=1`만으로는 메모리 캐시를 유지해 프록시 캐시 적중을 가로채는 문제를 해결하기 위해, 프록시 내부 캐시는 원본 헤더를 보존하되 기본 데모 모드에서 브라우저 응답 복사본에만 `Cache-Control: no-store`를 부여하도록 고도화했다(`--keep-browser-cache`로 L1+L2 하이브리드 전환 가능).

### 3.3 L4 연결 풀링 및 멀티스레드 동시성: 단일 TCP 풀 구상 → HTTP/HTTPS 이중 풀링
- **초기 README**: `834f208`은 HTTP TCP Keep-Alive 풀링을 제시했고, `e012088`은 1차 구현에서 풀링 없이 `Connection: close`로 출발했다.
- **최종 구현**: 11주차 `arngren.net` 실측에서 매 요청 TCP 재연결(`Connection: close`)로 인해 Cold 로딩이 Direct 대비 1.96배 느려지는 현상을 진단한 뒤, 13주차에 **HTTP(`UpstreamHttpPool`)와 HTTPS(`UpstreamTlsPool`) 양쪽 모두에 업스트림 연결 풀링**을 구현했다.
  - `Content-Length`·`chunked`·무본문(`204/304/HEAD`) 응답 경계를 판별하는 `recv_response()`와 stale 소켓 자동 재시도를 구현해, 13주차 `No-Cache` 구간 Load를 **50.6% 단축**, 14주차 실측에서 TLS 풀 재사용률 **92.11%**를 달성했다.
  - 동시성 측면에서는 `BoundedSemaphore(64)`와 `cache_lock`/`stats_lock` 분리, 네트워크 I/O 구간의 Lock 비점유 설계로 11주차 단일 스레드의 `>180초` HoL Blocking을 제거하고 Lock 평균 대기 시간을 **`0.0004 ms`** 수준으로 유지했다.

### 3.4 보안 필터링 및 운영 인터페이스: 정적 차단 → 실시간 듀얼 콘솔 제어
- **초기 README**: `834f208`에는 유해 사이트 차단 기능이 없었고, `e012088`에서 `BLACKLIST` 정적 `set` 조회가 추가되었다.
- **최종 구현**:
  - 대소문자(`GAME.COM`), `www.` 서브도메인, 끝 점(`game.com.`) 우회를 차단하는 도메인 정규화를 적용하고 HTTP·HTTPS(`CONNECT` 이전 단계) 모두에서 `403 Forbidden`을 반환한다.
  - 별도 터미널 창으로 자동 실행되는 **듀얼 콘솔(`LiveDashboard` + `ControlServer` RPC)**을 구축해, 프록시 재시작 없이 실행 중 `block`·`unblock`·`list`·`clear` 명령과 실시간 적중률·지연·TLS 풀 통계를 조작·관측할 수 있다.

### 3.5 Upstage Solar AI 에이전트: 상시 자율 튜닝 구상 → 종료 시 종합 진단 + 안전 폴백
- **초기 README (`834f208`)**: 별도 `src/agent/` 디렉터리와 `AGENTS.md` 규칙 파일에 기반해 `solar-pro`/`solar-mini`가 실시간으로 TTL·객체 크기·풀 크기를 자율 변경하는 구조를 구상했다.
- **최종 구현**: `role_d_concurrency.py`의 `SolarProxyAgent`(기본 모델 `solar-pro4`)로 통합하여, 프록시 종료 시 실제 세션 통계와 캐시 설정을 도구 호출(`get_proxy_report`, `get_cache_config`, `adjust_cache_policy`)로 조회해 종합 진단 리포트를 출력하도록 구현했다.
  - 실시간 트래픽 처리 중 외부 LLM API 호출로 인한 지연·오작동 위험을 원천 차단하는 한편, `.env` 상위 경로 자동 탐색과 미설정 시 **로컬 규칙 기반 폴백**, EXE 종료 시 결과 화면 유지(`Enter` 대기)까지 완비했다.

### 3.6 개발·검증 환경 및 최종 배포: WSL 소스 실행 → Windows 단일 EXE & 4계층 실측
- **초기 README**: WSL(Ubuntu Linux)에서 Python 소스를 수동 실행하고, `bench.py`로 단일 벤치마크를 수행하는 수준이었다.
- **최종 구현**:
  - **배포**: PyInstaller(`LRUProxyServer.spec`)로 8개 모듈을 단일 Windows 실행파일 **`최종 버전/LRUProxyServer.exe` (`8.58 MB`)**로 패키징해 Python 미설치 환경에서도 더블클릭만으로 실행 가능하다.
  - **검증**: 단순 스크립트 측정에서 벗어나 ① 자동 회귀 테스트 **96/96 PASS**, ② 내부 3모드·스레드·용량 스윕(`14.96×` RPS), ③ 실제 외부 HTTP(`arngren.net` `6.97×`)·HTTPS(`docs.python.org` 하이브리드 최단 **`87.63 ms`**) Chrome Headless CDP 실측, ④ Wireshark 3장면 동시 패킷 캡처(2차 HIT 원 서버 **`0 pkts / 0 B`**)의 4계층 검증 체계로 확장했다.

---

## 4. 초기 기획 대비 초과 달성 vs 의도적 변경·현행 한계 정리

| 구분 | 항목 | 상세 내용 및 근거 |
| :--- | :--- | :--- |
| **초기 기획 대비<br>초과 달성** | 선택적 HTTPS MITM & 사설 PKI | `pki.py` + `tls_session.py` + `cache_policy.py` (`Allowlist` + `Never-MITM` + 위조 `502` 차단 + SHA-1 지문 검증) |
| **초기 기획 대비<br>초과 달성** | 프로토콜 정합성 강화 | `Vary: Accept-Encoding` 정규화 분리, 요청/응답 양방향 `chunked`, 브라우저 L1 캐시 가로채기 방지 |
| **초기 기획 대비<br>초과 달성** | 운영 UX 및 단일 EXE 배포 | 듀얼 콘솔 실시간 RPC(`block`/`unblock`/`clear`), 브라우저 자동 실행, 독립 실행파일 `LRUProxyServer.exe` |
| **초기 기획 대비<br>초과 달성** | 실전 다계층 검증 | 자동 회귀 96항목, Wireshark 3장면 패킷 증빙, **브라우저 L1 vs 프록시 L2 vs 하이브리드(L1+L2)** 비교 실측 |
| **의도적 설계 변경** | 디렉터리·모듈 구조 | `src/proxy·cache·agent` 3폴더 대신 4인 협업 충돌을 막는 역할별 독립 모듈 + 최종 `최종 버전/src/` 통합 |
| **의도적 설계 변경** | Solar Agent 동작 시점 및 규칙 위치 | 별도 `AGENTS.md`·상시 자동 튜닝 → 코드 내장 프롬프트·세션 종료 시 종합 진단(`solar-pro4`) + 로컬 폴백 |
| **의도적 설계 변경** | 순수 표준 라이브러리 예외 | HTTPS 사설 인증서 생성은 Python 표준 라이브러리로 불가하므로 `openssl` 호출만 최소 예외로 허용 |
| **현재 남아 있는 한계** | 평문 HTTP Client↔Proxy 구간 | 업스트림(Proxy↔Origin)은 HTTP/HTTPS 모두 풀링 적용이나, 평문 HTTP의 Client↔Proxy 구간은 1요청 1연결 |
| **현재 남아 있는 한계** | HTTPS ALPN `http/1.1` 고정 및 휘발성 | HTTP/2 미지원에 따른 1차 Cold 오버헤드(`181~218 ms`) 및 인메모리 캐시 특성상 재시작 시 캐시 초기화 |

---

## 5. 주차별 진화 요약 (W9 → W14)

1. **9주차 (초기 README `834f208` → `e012088`)**: HTTP 중계 캐시·TCP 풀링·Solar Agent 초기 아키텍처 수립 후, 4인 역할 분담(A~D)과 블랙리스트 보안 요구사항 확정.
2. **10주차**: 4인 코어 모듈(`proxy.py`, `http_parser.py`, `lru_cache.py`, `role_d_concurrency.py`) 1차 구현 및 단위·동시성 검증 완료.
3. **11주차**: 실제 해외 HTTP 사이트(`www.arngren.net`, 205리소스/2.04 MB) Chrome CDP 실측 — Warm **6.97배 가속(`13.43s → 1.93s`)** 입증, 단일 스레드 HoL Blocking 및 `Connection: close` Cold 지연 원인 진단.
4. **12주차**: 4인 2단계 확장으로 **선택적 HTTPS MITM(`pki.py`, `tls_session.py`, `cache_policy.py`, `integrated_https_proxy.py`)**, 블랙리스트 정규화, 내부 스윕 벤치마크(`14.96×` RPS) 완성.
5. **13주차**: **업스트림 HTTP/HTTPS 연결 풀링**(`No-Cache` **50.6% 단축**, `Static-Only` Direct 추월), **듀얼 콘솔**, **Wireshark 3장면 패킷 증빙**(2차 HIT 원 서버 `0 pkts`) 확보.
6. **14주차 (최종 완성본 `ea5e785`)**: **RFC 9111 TTL·`304` 재검증·`Vary`·요청 `chunked`** 구현, **브라우저 L1 vs 프록시 L2 vs 하이브리드(L1+L2, 최단 `87.63 ms`)** 6시나리오 실측, **단일 Windows 실행파일 `LRUProxyServer.exe`** 패키징 및 SHA-1 CA 검증·브라우저 L1 가로채기 차단·Upstage Solar 종료 진단 유지까지 최종 마무리.

---

## 6. 결론

초기 `README.md`가 제시한 핵심 목표(**HTTP 프로토콜 분석, O(1) 스레드 안전 LRU 캐시, L4 연결 풀링, Upstage Solar AI 진단**)는 최종 완성본에서 **100% 달성**되었을 뿐만 아니라, 실전 웹 검증 과정에서 발견된 공학적 과제를 해결하며 **선택적 HTTPS MITM, RFC 9111 표준 정합성, 실시간 보안 제어 듀얼 콘솔, Wireshark·Chrome CDP 4계층 실측, 단일 EXE 배포(`LRUProxyServer.exe`)**까지 확장되었다. 일부 의도적 구조 조정(모듈 편성, Solar Agent의 종료 시 진단화, `openssl` 최소 예외) 역시 4인 병렬 협업과 실전 안정성을 높이기 위한 합리적 엔지니어링 판단이었음을 정량 검증 결과(`96/96 PASS`, HTTP `6.97×`, HTTPS 하이브리드 `87.63 ms`, TLS 풀 `92.11%`)로 입증했다.
