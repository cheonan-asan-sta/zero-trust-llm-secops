# 로컬 WordPress 로그인 근거 전달과 복구

로컬 WordPress에서 게이트웨이가 생성한 요청 ID를 접근 로그, WordPress 인증 로그, PHP 오류 로그에 공통으로 기록한다. 수집기는 호스트가 관리하는 세 파일에서 해당 요청을 연결하고, 정상 로그인·오입력·정책 거절·인증 후 서비스 장애를 구분할 수 있는 기록에 Ed25519 서명을 붙인다. API는 서명, 요청 ID, 이벤트 전체 지문, 수집기 계정 및 유효 시간 30초를 확인한다.

기존 로그인 전달 경로 `/analysis/login-delivery`와 SQLite 대기열·감사를 사용한다. WordPress 수집기 계정과 공개키를 지정한 로컬 또는 테스트 환경에서 사용한다. 근거가 없거나 만료된 이벤트에는 기존 규칙 결과를 보존하면서 운영자 검토를 표시한다. 계정 정책 거절은 검토 대기로 기록한다. 인증 후 장애는 서비스 장애로 기록하고 기존 위협 신호가 있다면 그대로 남긴다. 서명 위조, 다른 요청의 근거, 다른 계정의 수집은 API가 거절한다.

로컬 WordPress 훅은 기존 계정을 확인한 경우에만 해당 계정 ID의 HMAC을 남긴다. 같은 계정에서 현재 요청이 시작되기 전 60초 내 비밀번호 실패 두 건이 끝났고, 현재 요청도 같은 방식으로 실패한 경우 수집기는 반복 횟수를 서명 근거에 담는다. API는 검증된 반복 실패를 `repeated_invalid`로 기록하고 운영자 검토를 연다. 이 분류에는 연결된 앱 인증 결과가 필요하다. 검토는 로그인 승인이나 접근 권한 변경을 자동 실행하지 않는다. 계정 식별자 원문과 비밀번호는 수집 로그에 저장하지 않는다.

## 재현

Windows의 XAMPP와 체크섬을 확인한 WordPress 6.6.1 ZIP을 사용한다. 기존 임시 설치 도구는 연구 커밋 `809aa61`의 `scripts/collect_local_wp_navigation.py`이며, Windows CRLF 작업본을 사용한다. 저장소 루트에서 다음을 실행한다.

```powershell
python -m scripts.run_wordpress_login_delivery_acceptance WORDPRESS_ZIP FIXTURE_HELPER OUTPUT_JSON
```

시험은 실제 WordPress와 MariaDB를 임시 디렉터리에서 실행한다. 분석 API가 꺼진 상태에서 첫 전송을 시도하고, 같은 SQLite 큐로 송신기를 다시 열어 루프백 FastAPI가 수신하는지 확인한다. 감사 결과는 수신 계정으로 조회해 원래 요청 ID와 대조한다. 시험 종료 후 임시 사이트와 데이터베이스를 정리한다.

반복 실패와 일반 오입력을 함께 비교하려면 고정한 64건 계획을 사용한다.

```powershell
python -m scripts.evaluate_wordpress_login_holdout WORDPRESS_ZIP FIXTURE_HELPER OUTPUT_JSON --plan tests/fixtures/wordpress-login-repeat-holdout.json
```

## 분리 실행

분석 API는 로컬 모드, API 키 인증, SQLite 감사 저장소로 실행한다. `WORDPRESS_LOGIN_TRUST_PATH`에 수집기 `tenant_id`·`collector_subject`, 키 유효 기간 `active_from`·`active_until`, Ed25519 `public_key_pem`을 넣은 로컬 JSON 파일 경로를 지정한다. API에는 공개키를, 송신기에는 같은 키 쌍의 개인키 파일을 둔다. 수집기 API 키는 `WP_LOGIN_COLLECTOR_API_KEY` 환경 변수에서 읽는다.

```powershell
python -m scripts.wordpress_login_collector ACCESS_LOG AUTH_LOG PHP_ERROR_LOG QUEUE_DB SIGNING_KEY --origin http://127.0.0.1:8000 --tenant local --subject WP_COLLECTOR_SUBJECT --follow
```

수집기가 실행되는 동안 파일에 새 로그가 완전한 행으로 추가되어야 한다. 로그가 빠져 있으면 최대 5초 동안 연결을 기다리고, 그 뒤에도 증거가 부족하면 검토 이벤트로 보낸다. 한 번 큐에 들어간 요청은 뒤늦은 로그로 교체되지 않는다. 디스크에 저장된 요청은 API 장애 이후 다시 보내며, API가 저장했지만 응답이 끊긴 경우에도 같은 분석과 감사 기록을 재사용한다. 소스 파일 크기가 16 MiB 또는 100,000행을 넘기기 전에 회전시키고 이전 로그를 별도 보존한다. 대기열과 이미 수집한 요청을 기록하는 SQLite 파일을 재시작 사이에 보관한다.

로그 회전 뒤에도 직전 60초의 실패 기록을 사용하려면 `--previous-logs ACCESS.1 AUTH.1 ERRORS.1`로 직전 로그 세 파일을 지정한다. 활성 파일과 보존 파일에 같은 기록이 겹치면 한 번만 사용한다. 파일 안에서 중복된 인증 근거나 서로 다른 인증 결과는 검토 대기로 처리한다. 이미 전송한 요청은 같은 SQLite 기록으로 중복을 막는다. 직전 60초의 기록을 읽을 수 있도록 회전과 보존 주기를 설정한다.

PHP의 장애 주입과 제한 계정은 임시 시험 설치에만 있다. 실제 운영의 서버 오류와 인증 결과를 연계하려면 운영 로그가 같은 요청 ID를 기록해야 한다. 기존 공개 WordPress 자료에서 이 조건을 충족하는 별도 검증 자료는 확인하지 못했다. 공개 로그 지표와 로컬 시험 지표를 별도로 관리한다. [Organization Y 공개 자료](https://zenodo.org/records/20001206) · [ModSec-WP 공개 필드](https://zenodo.org/records/21872151)
