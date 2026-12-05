# 로컬 HTTP 요청 수집과 검증·기록·복원 연결 v48

## 2026-12-03 로컬 정적 파일의 서버측 응답 완료 영수증

기존 요청 기록은 응답 **시작** 시점에 저장한다. 운영자가 별도 저장소를 구성하면 같은 서버 발급 `request_id`로 **응답 완료** 영수증도 조회할 수 있다. 기본값은 꺼져 있다. 이 선택은 기존 응답, 요청 기록, 인증·권한 판단 및 위협 점수를 바꾸지 않는다.

로컬 Uvicorn의 h11 전송 함수에 직접 연결하고, loopback 주소를 사용한다. 등록한 원시 경로에 대한 쿼리와 본문이 없는 GET, 상태 200, 길이가 선언된 전체 파일만 대상이다. 서버의 전송 함수가 오류 없이 반환한 바이트를 세고, 마지막 전송에서 h11의 완료 상태를 확인한다. 응답 길이와 SHA-256이 운영자가 독립적으로 등록한 파일과 모두 일치하고 앱이 정상 종료해야 서명한다. 이는 **서버의 로컬 전송 계층에 넘긴 응답 본문 바이트**를 뜻한다. 원격 클라이언트가 실제 수신했는지, 사용자가 누구인지, 파일에 접근할 권한이 있는지는 알 수 없다.

### 운영자가 선택하는 방법

1. 비공개 로컬 디렉터리에 완료 영수증 전용 SQLite 파일 경로를 정한다. 운영자가 검증한 정적 파일의 SHA-256·바이트 수와 정확한 ASCII 경로 바이트의 SHA-256을 준비한다. 파일·경로 목록은 코드에 내장하지 않는다.
2. 아래와 같이 전용 Ed25519 서명 키와 범위를 설정한다. 최초 1회만 `initialize()`로 새 저장소를 만든다. 재시작 때는 기존 파일을 같은 키·범위로 다시 연다. 서명 키와 공개키 핀은 별도로 관리한다.
3. 기존 요청 수집기를 최외곽에 두고 `http="h11"`을 명시한 loopback Uvicorn에서 실행한다. 제품의 접근 판단 경로에 영수증을 입력하지 않는다. `protected_access_only=True`로 POST만 수집하는 기존 구성은 정적 GET을 수집하지 않는다.

```python
from scripts.f1_lab.web_request_capture import RequestCaptureMiddleware
from scripts.f1_lab.web_response_completion import CompletionSpool, StaticFileScope, read_verified

asset = StaticFileScope(tenant_id=tenant, server_id=server, target_sha256=path_digest,
                        file_sha256=verified_file_digest, file_bytes=verified_file_size)
spool = CompletionSpool(private_database_path, [asset], operator_signing_key)
spool.initialize()  # 최초 1회
app = RequestCaptureMiddleware(application, existing_request_sink, completion_spool=spool)

# 별도 조회 프로세스에서 운영자 공개키와 기존 요청 저장소의 독립적인 행을 사용한다.
receipt = read_verified(private_database_path, stored_capture, asset, operator_public_key)
```

조회 시 서명, 요청 ID·시각·메서드·목적 경로·빈 요청 본문·상태, 테넌트·서버·등록 파일, 발급 시각 및 만료를 함께 검증한다. 유효기간은 응답 시작 관측부터 30초다. 같은 ID를 다시 쓰거나 기한을 연장할 수 없다. 잠긴 저장소·용량 초과·트랜잭션 실패는 완료 근거를 추가하지 않는다. 재요청에는 새 ID를 발급한다.

HEAD, 빈 파일, 압축·부분 응답, 전송 도중 오류·중단, 중복 종료, 다른 ASGI 전송 구현 및 감싸진 전송 함수는 완료 영수증을 만들지 않는다. 연결을 닫는 응답도 보수적으로 제외한다. 키와 저장소는 로컬 감사 운영자가 통제한다고 가정한다. 이 검사는 과거 WordPress 트래픽의 누락된 본문을 채우거나 탐지 성능을 측정하지 않는다.

전용 회귀 35개는 `python -m pytest -q tests/test_f1_web_response_completion.py`로 실행한다. 실제 loopback 서버에서 파일을 두 조각으로 보낸 뒤 기존 요청 기록과 대조했다. 별도 연결에서 첫 조각만 읽고 연결을 닫았을 때는 서버가 마지막 전송 호출에서 예외를 내지 않아도 완료 행이 없었다. 기존 요청 수집·접근 근거·서명 근거·리다이렉트·장부·백업까지 포함한 223개 시험이 Windows(Uvicorn 0.52.4)와 WSL Ubuntu(Uvicorn 0.54.0)에서 각각 통과했다.

## 2026-12-02 수신·응답 오류 처리

로컬 수집기는 HTTP 수신 메시지에 유형이 없거나 형식이 잘못된 경우에도 오류 기록을 남기고 400을 반환한다. 모두 수신하지 못한 본문에는 해시나 완료 표시를 남기지 않는다.

본문을 읽는 중 연결이 끊겨 전송 계층에서 오류가 발생해도 같은 끊김 상태로 한 번 기록한다. 이미 수신한 바이트 수를 보존하고 요청 핸들러에는 본문을 전달하지 않는다. 전송 오류의 상세 정보도 응답에 포함하지 않는다. 본문 일부를 받은 뒤 연결이 끊긴 경우를 포함해 Windows와 WSL Linux에서 관련 시험이 각각 188개 통과했다.

핸들러가 상태를 보내지 않고 종료하거나 응답 본문을 먼저 보내려고 하면 오류를 한 번 기록하고 500을 반환한다. 정상 응답과 권한 처리 경로는 기존 방식으로 검증했다. Windows와 WSL Linux에서 웹 요청 수집·리다이렉트·서명 근거·보관·복원 관련 시험이 각각 180개 통과했다.

## 초기 구현과 시험

2026-11-13 · `extra`에서 **실제 loopback TCP HTTP 요청의 바이트 수집**을 기존 웹 근거 검증·
영속 기록·암호화 복원 경로에 연결했다. 작성한 관측 객체를 입력하던 이전 예제에서,
서버가 받은 본문과 인증/권한/실행 hook 결과를 입력으로 만드는 단계로 진행했다.

실행 예제10개에서 로컬 HTTP9건을 수집했고5건이 서명 검증/기록 경로에 들어갔다.
서버 소유 고정 시험 프로그램4회 실행을 관측했고, 통제된 권한 거부/실행 불일치의 위험 기록이
암호화 복원 후에도 유지됐다. **운영 관측0·새 독립 최종 사례0·F1 성능 평가0**이다.
[공개 실행 근거](infrastructure-results/extra-web-capture-v48-20261113.json)에 결과와 지문을 기록했다.

## 수집 경로

```mermaid
flowchart LR
    H[127.0.0.1 실제 HTTP] --> C[서버 난수 ID·전체 수신 바이트 SHA]
    C --> A[기존 API-key 검증·서버 소유 서비스 세션]
    A --> P[서버 정책의 허용/거부]
    P --> E[고정 시험 프로그램의 실제 자식 프로세스 관측]
    A --> S[역할별 서명·같은 요청으로 결속]
    P --> S
    E --> S
    S --> V[v45 검증]
    V --> D[v46 영속 위험·검토]
    D --> B[v47 checkpoint·암호화 백업/복원]
```

- [web_request_capture.py](../scripts/f1_lab/web_request_capture.py): ASGI 수신/응답 시작 관측, 메타데이터 spool, 기존 검증/기록 연결.
- [web_capture_lab.py](../scripts/f1_lab/web_capture_lab.py): 실제 API-key 검증과 로컬 서비스 세션, 고정 정책/시험 프로그램을 가진 시험 서버.
- [web_capture_transport.py](../scripts/f1_lab/web_capture_transport.py): 임시 loopback listener와 종료 확인.
- [실행 예제](../scripts/run_web_capture_controls.py): 고정된 기존 모델을 로드해 HTTP 수집부터 복원까지 확인.

기존 `app/security.py`의 API-key digest 검증 함수를 재사용했다.
기존 운영 `app`/승인·복구/PEP에 middleware를 설치하거나 팀원 브랜치를 변경하지 않았다.
다른 ASGI 서비스에 적용하려면 인증/PDP/실행 지점이 명시적 `ServerObservation`을 제공해야 한다.
hook이 없으면 맥락 미확인으로 남으며 헤더에서 대신 만들어 넣지 않는다.

## 실제로 확보한 것과 추정하지 않는 것

| 항목 | 구현/관측 | 범위 |
|---|---|---|
| 요청 ID | 서버 난수32hex. 클라이언트 ID를 권한·중복 키로 채택하지 않음 | 재시도마다 새 HTTP 수신 ID. 업무 작업의 exactly-once 보장은 아님 |
| 본문 | ASGI에서 실제 수신한 전체 바이트의 SHA·크기 | 원문 저장 없음. 미완료/거부된 스트림을 빈 본문으로 바꾸지 않음 |
| 인증 | 실제 수신 API key를 기존 hash 비교 코드로 확인 | 로컬 서비스 계정이며 외부 IdP/OIDC·실제 사람·기기 확인이 아님 |
| 세션 | 서버 메모리의 service-session ID/버전/활성 상태 | 클라이언트 세션 헤더 무시. 운영 세션 저장소/분산 회수 인수는 미완료 |
| MFA | API-key 요청에 `not_used`로 명시 | MFA 성공을 만들지 않으며 정상 요청도 검토 상태 유지 |
| 권한 | 고정 서버 정책의 역할·method·경로 대조 결과 | 외부 기업 PDP 연동 아님 |
| 실행 | 실제 생성한 자식 PID와 인터프리터 지문·요청 결속 | 같은 서버가 관측한 고정 Python 시험 프로그램이며 독립 EDR/attestation 아님 |

시험의 `.php` 경로는 로컬 자원 alias다. 실제 PHP 엔진·파일 업로드 기능은 구현하지 않았다.
실행 프로그램은 서버에 고정된 본문 checksum 처리만 하며 query의 인코딩 명령을 실행하지 않는다.
거부 경로는 기본적으로 실행을 차단한다. 명시적 로컬 fault 설정에서만 거부 뒤 고정 프로그램을
실행시켜 검증 경로가 모순을 기록하는지 시험했다. 이 설정은 HTTP 입력으로 바꿀 수 없다.
이 사례를 실제 웹셸 침해나 공격 탐지 성공률로 표현하지 않는다.

인증/권한/실행 서명 키는 서로 다르지만 같은 시험 프로세스 안에 있다.
서명은 등록한 source와 결속/무결성을 검사하며 실제 수집기 분리·센서 진실성·하드웨어 attestation을 증명하지 않는다.
외부 서비스가 보내는 임의 JSON/헤더를 신뢰된 관측으로 채택하는 endpoint도 만들지 않았다.

## 누락·위조·실패 처리

수신 본문은 최대1MiB·1024조각·전체 수신5초로 제한하고 원래 조각 순서대로 handler에 전달한다.
끊김·시간 초과·잘못된 stream·한도 초과는 `body_sha256=null`과 미완료 상태로 남긴다.
실제로 완전한 빈 본문을 받은 경우만 빈 바이트 SHA를 기록한다.
제어 문자·모호한 raw target을 임의로 정리해 정상 URL로 바꾸지 않는다.

`X-User`, `X-Tenant`, `X-Session`, `X-Session-Version`, `X-Request-ID`는 신뢰된 신원/세션을 바꾸지 못한다.
실제 TCP 시험은 proxy header와 client 환경 proxy를 비활성화했다.
일반 적용에서는 ASGI 서버/역방향 proxy의 신뢰 설정을 별도로 인수해야 한다.
없는 peer IP·주체·세션·자원/권한/실행 정보를 정상 기본값으로 채우지 않는다.

기존 v45~47 연결은 인코딩 명령 요청 범위에 한정한다. 이 범위를 벗어난 요청도 메타데이터를
수집하지만 서명 검증/탐지 성공으로 세지 않는다. 같은 관측 projection의 case hash가 같아도
서버 요청 ID와 전체 요청 결속으로 서로 다른 HTTP 요청을 구분한다.

응답 시작 전에 수집/기록을 호출한다. 저장 실패는503으로 노출하고 정상 수집 완료로 반환하지 않는다.
그러나 handler는 이미 실행됐을 수 있으므로503이 업무 실행 rollback을 뜻하지 않는다.
capture의 status는 ASGI 응답 시작 시점의 application status이며 클라이언트 최종 전달 성공을 증명하지 않는다.
응답 시작 전 application 예외도 세부 예외 문자열 없이500 수집 기록으로 남긴다.

## 영속성과 개인정보

요청 메타데이터 spool은 새 비공개 폴더에 난수 ID별 JSON을 원자적으로 게시하고 최대1000건으로 제한한다.
본문/원문 target·인증 키·서명 개인키·평문 세션은 저장하지 않고 SHA·크기·상태·결과를 남긴다.
수집된 요청을 복원 대조에 사용할 때는 같은 tenant의 지정 collector 운영자만 분리된 복사본을 얻는다.
이 요청 객체 map은 메모리에만 있고 재시작 후 재구성을 보장하지 않는다.

spool은 단일 프로세스의 관측 메타데이터이며 서명된 원본 증거 보관소가 아니다.
권한 있는 관측이 갖춰진5건의 결과는 별도 v46 기록부에 남겼다.
재시작/암호화 복원으로 위험을 유지하는 경계와, 원본 proof/요청 상관 자료를 장기 보관하는 작업은 구분한다.
다중 worker·수신 전 durable intake·원본 증거 보관과 사건 검토/종결 연결은 후속이다.

## 검증 결과

| 실제 TCP 사례 | 결과 |
|---|---|
| 완전한 binary body | 수신 SHA와 고정 child가 처리한 SHA 일치 |
| 자격 증명 누락/오류 |401, 신원/세션을 만들어 검증하지 않음 |
| 실제 서버 정책 거부 |403, child 실행 없음 |
| 사용자/세션/요청/forwarded 헤더 위조 | 서버 관측/난수 ID 유지 |
| 완전한 빈 본문 | 실제 빈 바이트 SHA |
| 본문 초과 |413, 미완료/지문 없음, handler 미실행 |
| 로컬 service-session 폐기 |401, header로 새 세션 생성 불가 |
| 통제된 거부+실행 불일치 | 서명 검증된 adverse 기록 |
| 위 기록 암호화 백업→복원 | adverse·경보 유지 |

예제10조건·HTTP9건·영속 결정5건·고정 child4회다. listener와 child는 종료했다.
표본은 이미 관찰한 로컬 개발/기능 자료이며 정상/위협 독립 정답이 없다. 최종 평가에 재사용하지 않는다.
기존 고정 모델3종은 실제로 로드했지만 본문 SHA 추가를 새로운 탐지 특징이나 F1 개선으로 계산하지 않는다.
기존 공개 원시1,259,637행은 이번에 재생하지 않았다.

신규 테스트28개 포함 최종 Windows415·network none Linux Docker415개 통과, 실패/skip0·Ruff 통과다.
ASGI 조각 전달·타임아웃/끊김·본문/target 한도·실제 TCP·인증/정책/실행·spool 실패·운영자 범위를 검사했다.
Linux756소스 전후 동일·exit0/OOM false·해당 소유 컨테이너 제거를 확인했다.
전체 앱 회귀·외부 IdP/EDR·기업 운영/독립 성능 평가의 완료는 아니다.

## 재현과 다음 단계

실제 실행은 `runtime/f1/web-capture-controls-v48-20261113`, 관련 시험은 `runtime/f1/web-capture-tests-v48-20261113`이다.
[고정 프로토콜](../infra/f1-lab/web-capture-controls-protocol.json)의 SHA는
`5ebaa094a9f120e69144ffcd8f94bca1f8c61453c2cb711a4bdb52375d486a0d`다.

```powershell
.venv\Scripts\python.exe -m scripts.run_web_capture_controls --plan infra/f1-lab/web-capture-controls-protocol.json --expected-plan-sha256 5ebaa094a9f120e69144ffcd8f94bca1f8c61453c2cb711a4bdb52375d486a0d --output runtime/f1/web-capture-controls-new
```

고정한 기존 receipt/모델과 새 폴더가 필요하다. 자격 증명·서명 키와 예제 복구 키는 메모리에서 생성해
재실행 지문은 달라질 수 있다. 예제 암호문은 같은 실행에서 복원한 기능 산출물이고 운영 키를 별도로 제공하지 않는다.
공개 JSON에는 요청 원문/본문/키를 넣지 않았다. 단위 시험의 별도 임시 키 파일도 Git에는 포함하지 않는다.

다음은 실제 운영 IdP/PDP/실행 수집기·세션 저장소 연결, durable intake와 원본 증거 보관,
writer 절체 및 상위 사건 검토/종결 흐름의 인수다.
`local`/`test` 외에는 활성화하지 않았고 유료 API/AWS·다운로드·GitHub push·병합은0이다.

### 웹 요청에서 경로를 가리킨 매개변수 확인

로컬 수집 실험에서 `LocalWebCaptureLab(..., observe_parameter_references=True)`로 시작하면, 온전하게 수집한 GET 요청 중 검증한 경로 형태에 해당하는 건에만 `parameter_reference_review: relative_parent_v1`이 남는다. 기본값은 꺼짐이다. 매개변수 이름과 경로 원문은 저장하지 않는다. 분석가는 같은 수집 기록에서 인증 상태와 별도로 이 표시를 확인할 수 있다. 일반 문서에도 상대 경로가 쓰이므로 표시 자체로 차단하거나 세션을 회수하지 않는다.

Windows와 Linux에서 이 표시를 켜고 인증에 실패한 정상적인 문서 참조 요청을 보내 401과 실행 횟수 0을 확인했다. 본문이 허용량을 초과하면 413과 함께 기록되며 경로 표시는 붙지 않았다. 연구용 판정과 수집 코드가 공개 요청 223,796행에서 전부 같은 결과를 냈다. [자료별 일치 건수](infrastructure-results/wp-parameter-capture-parity-20261203.json)
