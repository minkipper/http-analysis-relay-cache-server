# 팀 Root CA 생성·등록 가이드 (역할 ① PKI)

HTTPS 지정 도메인 캐싱(MITM)을 테스트하려면, 브라우저가 **우리 팀 Root CA(사설 인증서)를 신뢰**해야 합니다.
이 문서는 CA를 만들고, 테스트 PC에 등록하고, **테스트가 끝나면 삭제**하는 방법을 설명합니다.

> ⚠️ **안전 수칙 (반드시 지킬 것)**
> - CA는 **각자 자기 PC에서 직접 생성**합니다. `certs/` 폴더는 Git에 올라가지 않도록 설정되어 있습니다.
> - `certs/ca.key`(CA 개인 키)는 **절대 공유·업로드하지 않습니다.** 유출되면 그 CA를 신뢰하는 PC의 HTTPS가 위조될 수 있습니다.
> - **본인 PC, 본인 브라우저, 본인 트래픽**에서만 사용합니다. 다른 사람의 PC에 등록하지 않습니다.
> - 테스트가 끝나면 **등록한 CA를 삭제**합니다. (아래 "삭제" 항목)

---

## 1. 준비: openssl 확인

```bash
openssl version
```

- macOS, WSL(Ubuntu): 기본으로 설치되어 있습니다.
- Windows: Git for Windows를 설치하면 함께 들어 있습니다. (Git Bash에서 실행)

## 2. CA 생성

레포 폴더에서 실행합니다. 처음 한 번만 만들어지고, 이후에는 기존 CA를 그대로 사용합니다.

```bash
python3 pki.py
```

생성되는 파일 (`certs/`, Git 제외):

| 파일 | 설명 |
|---|---|
| `certs/ca.crt` | 팀 Root CA 인증서 → **브라우저에 등록하는 파일** |
| `certs/ca.key` | CA 개인 키 → **절대 공유 금지** |
| `certs/leaf.key` | 도메인 인증서들이 함께 쓰는 개인 키 |
| `certs/hosts/<도메인>.crt` | 도메인별 인증서 (프록시가 필요할 때 자동 발급) |

특정 도메인 인증서를 미리 만들어 확인하려면:

```bash
python3 pki.py ko.wikipedia.org
```

```bash
openssl verify -CAfile certs/ca.crt certs/hosts/ko.wikipedia.org.crt
```

`OK`가 나오면 정상입니다.

## 3. 등록

### macOS (크롬·사파리 공통)

```bash
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db certs/ca.crt
```

- 실행하면 맥 로그인 비밀번호를 묻는 창이 뜹니다. **직접 입력**합니다.
- 화면으로 하려면: `certs/ca.crt` 더블클릭 → 키체인 접근에서 **"HTTP Relay Cache Server Dev CA"** 더블클릭 → **신뢰 → "이 인증서 사용 시: 항상 신뢰"** → 창 닫고 비밀번호 입력

### Windows (크롬·엣지 공통)

명령 프롬프트(cmd)에서 레포 폴더로 이동 후:

```bat
certutil -user -addstore Root certs\ca.crt
```

- 확인 창이 뜨면 **"예"** 를 누릅니다.
- 화면으로 하려면: `certmgr.msc` 실행 → **신뢰할 수 있는 루트 인증 기관 → 인증서** 우클릭 → **모든 작업 → 가져오기** → `certs\ca.crt` 선택

### WSL에서 프록시를 실행하고, 브라우저는 Windows에서 쓰는 경우

CA는 WSL에서 만들고, **`ca.crt`만 Windows로 복사해서 위 Windows 방법으로 등록**합니다.

```bash
cp certs/ca.crt /mnt/c/Users/$(cmd.exe /c "echo %USERNAME%" 2>/dev/null | tr -d '\r')/Desktop/
```

### Firefox (모든 OS)

Firefox는 OS와 별도의 인증서 저장소를 씁니다.
**설정 → 개인 정보 및 보안 → 인증서 보기 → 인증 기관 → 가져오기** → `certs/ca.crt` 선택 → **"이 CA가 웹사이트를 식별하도록 신뢰"** 체크

## 4. 등록 확인

macOS:

```bash
security verify-cert -c certs/hosts/ko.wikipedia.org.crt
```

`...certificate verification successful.`이 나오면 정상입니다.
(브라우저에서의 최종 확인은 역할 ② TLS 세션이 완성된 뒤, 지정 도메인을 프록시로 열었을 때 **경고 없이 열리는지**로 합니다.)

## 5. 삭제 (테스트가 끝나면 꼭!)

macOS:

```bash
security delete-certificate -c "HTTP Relay Cache Server Dev CA" ~/Library/Keychains/login.keychain-db
```

Windows:

```bat
certutil -user -delstore Root "HTTP Relay Cache Server Dev CA"
```

Firefox: **인증서 보기 → 인증 기관**에서 "HTTP Relay Cache Server Dev CA" 선택 → **삭제 또는 신뢰하지 않음**

마지막으로 PC에 남은 파일도 지웁니다.

```bash
rm -rf certs
```

---

## 역할 ② (TLS 세션)에서 사용하는 방법

```python
import ssl
import pki

cert_path, key_path = pki.get_cert_for("ko.wikipedia.org")  # 처음이면 발급, 이후엔 재사용
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert_path, key_path)
```

- 호스트 이름은 대소문자·끝의 점을 정리하고, 이상한 문자가 섞이면 `ValueError`로 거절합니다. (요청에서 온 값이므로)
- 여러 스레드가 같은 새 도메인을 동시에 요청해도 인증서는 한 번만 발급됩니다.
