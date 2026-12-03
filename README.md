# MediChain 로컬 실행

이 폴더만으로 MediChain 웹앱 4종과 원장 데이터베이스를 PC에서 실행합니다. 추가 패키지 설치는 필요 없고 Node.js만 있으면 됩니다.

## 스크린샷

**운영 콘솔** — 실시간 운송 경로, 온도 이탈 경보, 원장 실시간 피드

![운영 콘솔](docs/screenshots/console.png)

**규제기관 콘솔** — 전 구간 원장 무결성 검증과 운송별 원본·KPIS 대조

![규제기관 콘솔](docs/screenshots/regulator.png)

| 수령처 앱 | 기사용 모바일 |
| --- | --- |
| <img src="docs/screenshots/receiver.png" alt="수령처 앱" width="320"> | <img src="docs/screenshots/driver.png" alt="기사용 모바일" width="320"> |

**로그인 (데모 계정 선택)**

![로그인](docs/screenshots/login.png)

## 실행

1. Node.js LTS 설치 (https://nodejs.org). 명령 프롬프트에서 `node -v` 로 확인.
2. 이 폴더의 `start.bat` 을 더블클릭. 또는 명령 프롬프트에서 `node server.js`.
3. 브라우저에서 http://localhost:8080 이 열립니다.
4. 처음에는 원장이 비어 있습니다. 운영 콘솔에 관제원(김관제) 또는 품질책임자로 로그인해 **데모 시나리오 생성**을 누르세요.

| 주소 | 앱 |
| --- | --- |
| http://localhost:8080/ | 운영 콘솔 (관제원·품질책임자·제조사) |
| http://localhost:8080/app.html | 수령처 앱 |
| http://localhost:8080/driver.html | 기사용 모바일 |
| http://localhost:8080/regulator.html | 규제기관 콘솔 |

종료는 서버 창에서 `Ctrl+C`. 종료할 때 데이터를 저장합니다.

## 파일 구성

| 파일 | 역할 |
| --- | --- |
| `server.js` | 로컬 원장 서버. 화면 파일 제공 + 원장 API(`/api`) + 실시간 변경 알림(`/api/events`) |
| `local-db.js` | 화면이 쓰는 데이터베이스 사용법을 로컬 서버로 연결하는 모듈 |
| `lib.js` | 공통 체인코드 계층 (권한·상태 전이, EPCIS 2.0, 해시 원장, 머클 앵커, 인증서 서명, GS1 해석) |
| `index.html` `app.html` `driver.html` `regulator.html` | 앱 화면 |
| `style.css` | 공통 스타일 |
| `data/store.json` | 원장 데이터 전체 (서버가 1초마다 저장) |
| `data/ledger.jsonl` | 원장 블록 덧붙이기 기록 (감사용 사본) |

## 데이터 다루기

- **초기화:** 서버를 끈 뒤 `data` 폴더를 지우고 다시 실행하면 빈 원장으로 시작합니다.
- **백업:** 서버를 끈 상태에서 `data` 폴더를 통째로 복사합니다.
- **위변조 확인:** `store.json` 의 블록이나 EPCIS 원본을 직접 고치면, 규제기관 콘솔의 전체 체인 검증과 운송별 원본 대조에서 불일치로 드러납니다.
- 이 폴더는 OneDrive 안에 있으므로, 서버 실행 중에는 OneDrive 동기화가 `store.json` 을 자주 올립니다. 문제가 되면 `data` 폴더를 OneDrive 밖으로 옮기는 것을 권합니다.

## 주의

- 기본값은 이 PC에서만 접속할 수 있습니다(`127.0.0.1`).
- `node server.js --lan` 으로 실행하면 같은 망의 다른 PC도 접속할 수 있지만 다음 두 가지에 주의하세요.
  - 로그인·권한 검사가 없어 망 안의 누구나 원장에 기록할 수 있습니다.
  - 다른 PC에서 `http://` 로 접속하면 브라우저가 해시·서명 기능(Web Crypto)을 막아 앱이 동작하지 않습니다. 다른 PC에서 쓰려면 HTTPS 설정이 필요합니다.
- 계정은 데모용 목록에서 고르는 방식이고, 블록체인은 공유 데이터베이스 + 잠금으로 흉내 낸 프로토타입입니다. 실제 Hyperledger Fabric 연동은 운영 아키텍처 설계서를 따릅니다.
- 이 폴더의 데이터는 claude.ai에 배포된 웹앱의 데이터와 별개입니다.
