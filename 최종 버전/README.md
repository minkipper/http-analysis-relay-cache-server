# 최종 버전: 실행과 재현 안내

모든 명령은 **이 폴더(`최종 버전/`)에서** 실행합니다. macOS와 Linux 기준이며, Windows에서는 `python3` 대신 `python`을 씁니다.

- Python 3.9 이상, `openssl` (추가 패키지 없음)
- macOS 27, Python 3.9와 3.12에서 확인했습니다.

## 1. 동작 확인

```bash
python3 src/integrated_https_proxy.py --self-test
```

마지막 줄에 `UnifiedE2E=13/13 PASS`가 나오면 정상입니다. 인터넷이 필요 없습니다.

## 2. 캐시가 동작하는 모습 보기

터미널 하나에서 프록시를 켭니다. 인증서를 등록할지 물으면 `n`을 입력해도 됩니다.

```bash
python3 src/integrated_https_proxy.py --no-browser
```

다른 터미널에서 아래 명령을 **두 번** 실행합니다. 두 번째에는 프록시 화면에 `HIT` 또는 `SWR`(만료된 응답을 먼저 주고 뒤에서 갱신)이 나오고 시간이 크게 줄어듭니다.

```bash
curl --cacert src/certs/ca.crt -x http://127.0.0.1:8888 -o /dev/null -s -w '%{time_total}s\n' https://docs.python.org/3/_static/pygments.css
```

`Ctrl+C`로 끄면 통계와 에이전트의 조정 기록이 출력됩니다.

브라우저로 쓰려면 `--no-browser`를 빼고 실행합니다. HTTPS 사이트를 저장하려면 프록시가 만든 인증서를 신뢰하도록 등록해야 합니다. 방법과 주의할 점은 [인증서 안내](../docs/CA_GUIDE.md)에 있습니다. 등록하지 않아도 측정과 테스트는 모두 실행됩니다.

## 3. Solar 에이전트

`.env.example`을 `src/.env`로 복사하고 `UPSTAGE_API_KEY`를 입력합니다.

```bash
cp .env.example src/.env
```

에이전트는 30초마다 다음을 반복합니다. 요청이 20건보다 적으면 더 모일 때까지 기다립니다.

1. 적중률, 밀려난 뒤 다시 요청된 수, 실제로 쓰인 크기를 읽습니다.
2. Solar가 도구 호출로 캐시 크기를 늘릴지, 줄일지, 그대로 둘지 정합니다.
3. 코드가 변경 폭을 제한합니다. 부족하다는 증거가 있을 때만 한 번에 2배까지 늘리고, 최근에 쓴 양보다 작게 줄이지 않습니다.
4. 다시 측정해서 적중률이 2%p 넘게 떨어졌으면 이전 설정으로 되돌립니다.

키가 없으면 단순 규칙이 대신 결정합니다. Solar에는 숫자 지표와 설정, 조정 기록만 보내고 방문한 주소는 보내지 않습니다. `--agent-interval 0`으로 끌 수 있습니다.

## 4. 측정 재현

| 명령 | 내용 | 걸리는 시간 |
|---|---|---|
| `python3 bench/measure.py` | 요청률별 부하, 페이지 로딩, 동시 접속 | 약 17분 |
| `python3 bench/browser.py` | 실제 Chrome의 페이지 로딩 (Chrome 필요, macOS·Linux) | 약 2분 |
| `python3 bench/agent.py` | 고정 설정, 단순 규칙, Solar 비교 (API 키 필요) | 약 8분 |
| `python3 bench/charts.py` | 결과로 그래프 다시 그리기 | 몇 초 |

앞의 세 명령은 `--reps 1` 또는 `--sets 1`로 짧게 돌려볼 수 있습니다. 측정 방법의 자세한 설명은 각 파일의 맨 위에 있습니다.

결과는 `data/measurements/<날짜-시각>/`에 원자료와 함께 저장됩니다. `summary.json`의 `source_sha256`은 측정에 쓴 `src/` 코드의 지문입니다.

| 보고서의 측정 | 폴더 | 측정한 코드 |
|---|---|---|
| 요청률별 부하 | `20261226-173813` | 커밋 `9a51fe3` |
| 동시 접속 | `20261226-174733` | 커밋 `9a51fe3` |
| 페이지 로딩 (로컬, arngren.net) | `20261226-174815`, `20261226-174817` | 커밋 `9a51fe3` |
| 실제 Chrome | `20261226-180425-browser` | 커밋 `9a51fe3` |
| 에이전트 비교 (첫 설계) | `20261226-181156-agent` | 개발 중 코드 |
| 에이전트 비교 (최종) | `20261226-182032-agent` | 커밋 `59759dd` |

`9a51fe3` 이후에는 에이전트 부분만 바뀌었고, 성능 측정은 에이전트를 끄고 했습니다.

## 5. 폴더 구성

| 위치 | 내용 |
|---|---|
| `src/proxy.py` | 소켓 송수신, 원 서버 연결과 재사용, 터널 |
| `src/http_parser.py` | HTTP 요청 해석, 차단 목록 |
| `src/lru_cache.py` | 바이트 용량 기준 LRU 캐시, 만료 시간 |
| `src/cache_policy.py` | 무엇을 얼마나 저장할지에 대한 HTTP 표준 규칙 |
| `src/pki.py`, `src/tls_session.py` | 사설 인증서 발급, 지정한 사이트의 HTTPS 처리 |
| `src/role_d_concurrency.py` | 작업 스레드, 통계, 에이전트 |
| `src/role4_analysis.py` | 초기 분석 도구 (현재 측정에는 쓰지 않음) |
| `src/integrated_https_proxy.py` | 전체를 합친 서버와 실행 옵션 |
| `bench/` | 측정과 그래프 스크립트 |
| `data/measurements/` | 측정 원자료 |
| `data/demo/` | 소개 영상에 쓴 실제 프록시 로그와 화면 녹화의 시간 기록 |
| `docs/최종_보고서.md` | 최종 보고서 |

이전 단계의 보고서와 데이터는 저장소의 `14주차/`에 있으며, 현재 결과의 근거로 쓰지 않습니다.
