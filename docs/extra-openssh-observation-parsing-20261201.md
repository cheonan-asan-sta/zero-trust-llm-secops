# 공개 OpenSSH 로그의 인증 관측 비교

제로트러스트 판단에 쓰는 인증 근거는 관측한 사건의 종류를 그대로 보존해야 합니다. SSH 접속에는 비밀번호 실패 외에도 사용자 조회, 인증 방식 협상, 재시도 제한, 인증 전 연결 종료, 세션 열림·닫힘이 각각 기록됩니다. SSH의 `none` 방식 요청은 인증 방식 조회에도 쓰입니다. [RFC 4252 §5.2](https://www.rfc-editor.org/rfc/rfc4252#section-5.2)

## 자료와 비교 방법

- Loghub-2k의 OpenSSH 2,000행과 별도 Linux 로그 2,000행을 소스 커밋 `ac4aad2ea86f561e5a0acbc6587fa28b487259f9`에서 고정했습니다. 각 원문과 수정된 구조화 CSV의 SHA-256을 확인합니다. 원본과 게시자의 주석은 로컬 평가 폴더에 보관했습니다. [Loghub 자료](https://github.com/logpai/loghub) · [수정된 템플릿 자료](https://github.com/logpai/loghub-2.0) · [Loghub 연구 논문](https://arxiv.org/abs/2008.06448)
- 원문만 읽어 서술된 관측을 분류하고, 이후 게시자의 템플릿과 비교했습니다. Linux의 일부 템플릿 ID는 다른 PAM 서비스와 공유하므로 게시자 구성요소가 `sshd` 또는 `sshd(pam_unix)`인 677행만 SSH 비교에 사용했습니다. 임의의 시각대, 사람 신원, 권한, MFA 상태는 생성하지 않았습니다.

## 비교 결과

| 검증 | 처음 실행 | 보강 후 |
| --- | ---: | ---: |
| OpenSSH 관측 유형이 템플릿과 일치 | 1,997 / 2,000 | 2,000 / 2,000 |
| OpenSSH 명시적 인증 실패 누락 | 1 | 0 |
| OpenSSH 명시적 인증 실패로 잘못 표시 | 0 | 0 |
| Linux SSH 관측 유형이 템플릿과 일치 | 489 / 677 | 677 / 677 |
| Linux의 다른 서비스 1,323행에 SSH 관측을 부여 | 0 | 0 |

기존 공통 키워드에서 OpenSSH 명시적 인증 실패 1,012행은 모두 표시됐고, 그 외에도 245행에 같은 실패 표시가 붙었습니다. 이는 미등록 사용자 관측 226행, 묶음 요약 12행, 인증 방법 협상 4행, 재시도 제한 3행이었습니다. SSH용 비교기는 이들을 분리하고, 반복 횟수 요약을 개별 시도로 합산하지 않습니다.

OpenSSH에서 계정 앞 공백을 처리해 최초 불일치 세 건을 재현 후 수정했습니다. Linux 자료를 이 상태로 돌렸을 때 구형 PAM의 사용자 확인과 세션 열림·닫힘을 구분하지 못했습니다. `sshd(pam_unix)` 서비스에서 해당 문구를 처리한 뒤 같은 자료에서 다시 확인했습니다. 따라서 최종 수치는 두 출처의 관측 분류 회귀 결과입니다. 공개 자료의 템플릿은 공격 여부를 판정하는 정답이 아니므로 탐지 성능 목표는 이 시험의 범위 밖입니다. 운영 탐지, 권한 부여, 승인, 사용자 차단에는 연결하지 않았습니다.

## 재현

```powershell
python -m scripts.evaluate_public_openssh_outcomes OpenSSH_2k.log OpenSSH_2k.log_structured_corrected.csv --output openssh-report.json
python -m scripts.evaluate_public_openssh_outcomes Linux_2k.log Linux_2k.log_structured_corrected.csv --cohort linux --output linux-report.json
python -m pytest -q tests/test_public_openssh_outcomes.py
```

Windows와 WSL Linux에서 두 집계의 JSON 바이트가 같았습니다. 출력은 관측 유형별 건수와 파일 지문만 포함합니다. [OpenSSH 집계](infrastructure-results/openssh-observation-parsing-20261201.json) · [Linux 집계](infrastructure-results/linux-ssh-observation-parsing-20261201.json)
