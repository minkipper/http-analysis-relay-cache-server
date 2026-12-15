# 1212v2 듀얼 콘솔 버전 (실시간 로그 + 별도 성능·블랙리스트 제어 창)

`1212` 업스트림 연결 풀링 빌드를 기반으로, **요청 로그 창**과 **실시간 성능·블랙리스트 제어 창**을 두 개의 터미널로 분리한 버전입니다.

## 실행 방법
```powershell
py 1212v2\integrated_https_proxy.py
```

## 창별 역할
1. **기존 터미널 (프록시 서버)**
   - `[HTTPS HIT ]`, `[HTTPS MISS]`, `[CACHE HIT]`, `[CACHE MISS]`, `[BLOCKED]`, `[BLACKLIST + / -]` 등 실시간 요청 로그 출력 (`[HTTPS TUNNEL]`은 `--verbose-tunnel` 시 표시)
2. **새로 뜨는 터미널 (성능 & 블랙리스트 제어 콘솔)**
   - 상단: 실시간 캐시 저장 개수/용량(`KB / MB`, `%`), `HIT/MISS` 적중률, 평균 지연/가속 배율, HTTPS MITM/터널/연결 풀 통계, 현재 블랙리스트 목록
   - 하단 `Command > ` 입력 명령어:
     - `block <도메인>` : 실행 중 즉시 블랙리스트 추가 (예: `block naver.com`)
     - `unblock <도메인>` : 블랙리스트 해제 (예: `unblock naver.com`)
     - `list` : 현재 블랙리스트 조회
     - `clear` : LRU 캐시 비우기
     - `quit` : 제어 창 닫기 (프록시 종료 시에도 자동 종료)

## 자체 테스트 명령어
```powershell
py 1212v2\integrated_https_proxy.py --self-test
```
