# 멀티스레드 기반 고성능 HTTP/HTTPS 프록시 및 LRU 캐싱 서버 — 최종 제출본 (`최종 버전/`)

> **2026-2 컴퓨터 네트워크 팀 프로젝트 (팀 CACHE_COW) 최종 완성본 패키지 (2026-12-21)**  
> **포함 구성:** 최종 단일 실행파일(`LRUProxyServer.exe`) · 전체 최신 8모듈 소스(`src/`) · 브라우저 vs 프록시 비교 분석 보고서(MD/PDF) · 최종 발표 슬라이드(`docs/`) · 실측 원시 데이터 및 Wireshark 분석 결과(`data/`) · 최종 시연 영상(`LRU_캐시_프록시_서버_소개영상.mp4`)

---

## 1. 빠른 실행 방법

### 방법 A. Windows 단일 실행파일 바로 실행 (Python 불필요)
1. (선택) Upstage Solar AI 진단을 사용하려면 `.env.example`을 같은 폴더에 `.env`로 복사해 `UPSTAGE_API_KEY`를 입력합니다. *(미설정 시 로컬 폴백으로 정상 동작합니다.)*
2. 최초 1회 HTTPS 캐싱용 사설 Root CA 등록이 필요하면 PowerShell에서 아래 명령을 실행합니다.
   ```powershell
   .\LRUProxyServer.exe --install-ca
   ```
3. **`LRUProxyServer.exe`**를 실행하면 **메인 프록시 요청 로그 콘솔**과 **실시간 성능 대시보드·블랙리스트 제어 콘솔**이 함께 뜨며, 선택한 브라우저(Chrome/Edge 등)가 자동으로 연결됩니다.
   - 제어 콘솔 실시간 명령: `block <도메인>`, `unblock <도메인>`, `list`, `clear`, `quit`
   - 통합 자체 테스트(50/50) 실행:
     ```powershell
     .\LRUProxyServer.exe --self-test
     ```

### 방법 B. Python 소스코드로 실행 (Python 3.10+ 표준 라이브러리 전용)
```powershell
python src/integrated_https_proxy.py
```

### 통합 검증 및 단위 테스트 재현 (선택)
```powershell
.\LRUProxyServer.exe --self-test                  # 단일 EXE 통합 3단계 검증 (50/50 PASS)
python src/integrated_https_proxy.py --self-test  # 분산 8모듈 통합 검증 (50/50 PASS)
python src/lru_cache.py                           # O(1) LRU + TTL 단위 검증 (46/46 PASS)
```

---

## 2. 최종 폴더 구성

| 파일 / 폴더 | 설명 |
| :--- | :--- |
| **`LRUProxyServer.exe`** | 10~14주차 최신 8개 모듈(선택적 HTTPS MITM · 업스트림 TLS 풀링 · 듀얼 콘솔 · RFC 9111 TTL/`304` · `Vary: Accept-Encoding` · 요청 측 `chunked`)을 단일 패키징한 **Windows 독립 실행파일** (`8.58 MB`, `--self-test` `50/50 PASS`) |
| **`LRUProxyServer.spec`** | `LRUProxyServer.exe` 재현 빌드용 PyInstaller 설정 파일 |
| **`브라우저_캐싱_vs_프록시_캐싱_비교_보고서.pdf` / `.md`** | 브라우저 기본 캐시(L1, Private) vs 우리 프록시 캐시(L2, Shared) vs 2계층 하이브리드(L1+L2) 6시나리오 Chrome CDP 실측 심층 비교 보고서 |
| **`LRU_캐시_프록시_서버_소개영상.mp4`** | 최종 완성본 발표·시연 영상 (60fps, `35.9 MB`) |
| `src/` | 최신 8개 분산 모듈 원본(`proxy.py`, `http_parser.py`, `lru_cache.py`, `role_d_concurrency.py`, `pki.py`, `tls_session.py`, `cache_policy.py`, `integrated_https_proxy.py`) 및 성능 분석 도구(`role4_analysis.py`) |
| `data/` | Chrome CDP 실측 원시 JSON/CSV(`browser_vs_proxy_benchmark.json`, `docs_python_1212v2_cdp_benchmark.csv`), Wireshark 3장면 분석 요약(`wireshark_3scenes_summary.json`), 내부 스윕 벤치마크(`benchmark_summary.csv`, `domain_probe.csv`, `performance_report.html`) |
| `docs/` | 14주차 최종 보고서(`14주차_보고서.pdf`/`.md`), 초기 README 대비 차이점 보고서(`초기_README_대비_최종구현_차이점_보고서.pdf`/`.md`), 최종 발표 슬라이드(`CACHE_COW_최종발표_슬라이드_시안.pdf`, `최종발표_슬라이드_시안.html`) |
| `.env.example` | Upstage Solar AI 에이전트용 선택 환경변수 예시 파일 |

---

## 3. 관련 최종 문서
* **14주차 최종 보고서:** [`../14주차/14주차_보고서.md`](../14주차/14주차_보고서.md) ([PDF](docs/14주차_보고서.pdf))
* **브라우저 vs 프록시 비교 보고서:** [`브라우저_캐싱_vs_프록시_캐싱_비교_보고서.pdf`](브라우저_캐싱_vs_프록시_캐싱_비교_보고서.pdf) ([Markdown](브라우저_캐싱_vs_프록시_캐싱_비교_보고서.md))
* **최종 발표 슬라이드:** [`docs/CACHE_COW_최종발표_슬라이드_시안.pdf`](docs/CACHE_COW_최종발표_슬라이드_시안.pdf)
* **초기 README 대비 최종 구현 차이점 보고서:** [`docs/초기_README_대비_최종구현_차이점_보고서.pdf`](docs/초기_README_대비_최종구현_차이점_보고서.pdf) ([Markdown](docs/초기_README_대비_최종구현_차이점_보고서.md))
