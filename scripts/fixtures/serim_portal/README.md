# 세림로지스 업무 포털

가상 물류기업의 임직원 자료실입니다. 로그인과 로그아웃은 WordPress 세션을, 문서와 승인·활동 기록은 로컬 MariaDB를 사용합니다.

## 실행

Windows에서 프로젝트 Python 환경과 XAMPP를 사용합니다. 저장소 루트에서 체크섬을 확인한 WordPress 6.6.1 ZIP 경로를 지정합니다.

~~~powershell
python -m scripts.serim_portal --package runtime/wp-admin-access-acceptance-20261204/wordpress-6.6.1.zip
~~~

http://127.0.0.1:51956 에서 엽니다. 데이터는 runtime/serim-portal에 저장됩니다. 다른 로컬 환경은 --state와 --port로 지정합니다. 종료는 Ctrl+C입니다.

| 계정 | accounts.json의 암호 키 | 용도 |
| --- | --- | --- |
| operations | employee | 운영팀 직원. 팀 문서 등록, 제한 문서 승인 요청 |
| dispatch | dispatch | 배송팀 직원. 본인에게 발급된 승인과 다른 직원의 승인 구분 |
| security_desk | operator | 문서와 계정 정책 관리, 감사 기록 조회 |
| fixture_restricted | restricted | 접근 중지 정책에 따른 로그인 거절 확인 |

암호 파일은 지정한 로컬 상태 폴더에 생성됩니다. 대시보드 연결에는 실행 시 출력한 임시 API 키를 사용합니다.
직원 화면과 운영자 화면을 동시에 보려면 브라우저 프로필을 나누거나 한쪽을 시크릿 창에서 엽니다.

## 업무와 관제

1. 직원은 운영 문서함에서 제목 또는 파일명으로 검색하고, PDF 또는 TXT 파일을 최대 2MB까지 팀 문서로 등록합니다. 보안 운영자는 승인 필요 문서도 등록할 수 있습니다. 등록 확인에는 [배송 교대 인수인계](배송_교대_인수인계.txt)를 사용할 수 있습니다.
2. 직원은 「배송 예외 처리 기준」을 열기 위해 업무 사유를 적고 신청합니다. 운영자는 요청을 승인하거나 반려합니다. 반려에는 의견이 필요하며 이미 처리된 요청에는 다시 결정할 수 없습니다.
3. 직원과 문서에 한정된 승인은 30분 유효합니다. 다운로드할 때마다 서버가 현재 승인을 확인합니다. 회수하면 같은 로그인 세션의 다음 다운로드가 거부됩니다.
4. 직원 계정 관리에서 정지하면 기존 WordPress 세션과 유효한 문서 승인이 종료됩니다. 복구하면 새로 로그인할 수 있고 제한 문서는 새로 승인받아야 합니다.
5. 문서 활동 기록과 SecOps의 **업무 포털 기록**에서 같은 요청 ID를 조회할 수 있습니다. 문서와 계정 기록은 포털이 집행한 결과입니다. 로그인 거절은 WordPress에서 수집한 실제 인증 결과로, 서명 검증 후 대시보드 **분석 로그**에서 조회합니다.

로그인 원본과 전송 대기열은 상태 폴더의 `login-telemetry`에 저장합니다. 분석 서버가 중단되면 미전송 기록을 대기열에 남기고 복구 후 재시도합니다. 서명 근거에는 유효기간이 적용됩니다. 모든 서비스는 로컬 루프백에 바인딩하며 분석기는 규칙 모드를 사용합니다.

## 브라우저 확인

Playwright Python과 Microsoft Edge가 설치된 환경에서 전용 상태 폴더로 실행합니다. 브라우저 테스트는 가상 직원으로 파일을 생성하고 문서 승인을 변경합니다.

~~~powershell
python -m scripts.serim_portal --package runtime/wp-admin-access-acceptance-20261204/wordpress-6.6.1.zip --state runtime/serim-qa --port 51958 --ready runtime/serim-qa/ready.json
~~~

별도 터미널에서 같은 폴더를 지정합니다.

~~~powershell
python -m scripts.test_serim_portal_browser --state runtime/serim-qa --ready runtime/serim-qa/ready.json --output runtime/serim-qa/results.json
~~~

테스트의 390px 휴대전화, 768px 태블릿, 1024px 화면 확인은 브라우저에서 각 화면 크기를 적용해 수행합니다.
