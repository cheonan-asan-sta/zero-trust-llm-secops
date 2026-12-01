# 12월 2일 로컬 운영 검증

`extra`에서 분석 장애가 발생한 시간대의 기록을 조회하고, 정책 후보의 설정 변화와 모델 검토 상태를 확인하는 흐름을 개선했습니다.

## 화면에서 확인하는 방법

| 확인할 것 | 화면과 동작 |
| --- | --- |
| 장애 시간대 원인 | **관제 개요 → Hybrid 분석 경로 → 최근 1시간**에서 규칙 전환 건수나 사유를 누릅니다. 서버가 집계한 시간 범위가 로그 검색과 내보내기에 그대로 적용됩니다. |
| 지연이 큰 분석 경로 | **경로별 분석 시간**에서 평균과 P95를 확인합니다. **규칙 전환 사유**에서 응답 시간 초과와 호출 대기의 처리 시간을 각각 볼 수 있습니다. 시간은 감사 저장 직전까지를 측정합니다. |
| 요청이 없는 자원의 정책 영향 | **신호 입력 및 세션 제어 → 접근 정책 변경 비교 → 바뀐 자원 설정**에서 완화된 항목과 해당 자원의 비교 요청 수를 확인합니다. 후보를 적용하기 전 검토에 사용합니다. |
| 모니터링 계정 권한 | `metrics` 전용 역할로 `/internal/metrics`의 집계를 가져옵니다. 운영자의 테넌트 감사 기록은 기존 화면에서 조회합니다. |

업무별 설정과 사용자 흐름은 [대시보드 가이드](dashboard-guide.md), [접근 정책 비교](extra-policy-change-preview-design.md)에 있습니다.

## 로컬 검증 범위

- 감사 기간의 시작은 포함하고 종료는 제외합니다. 두 테넌트와 서로 다른 표기 시간대를 사용해 새 기록이 들어왔을 때 같은 커서에서 기존 결과가 유지되는지 SQLite에서 확인합니다. JSONL 및 연합 JSONL은 확인된 기록이 변경됐을 때 새 조회를 요구합니다.
- 모의 공급자에 실제 횟수의 시간 초과를 만들고 로컬 Prometheus와 Alertmanager를 연결합니다. 모델 검토 실패, 호출 대기, 스크레이프 실패의 발화와 해제를 개별 확인합니다.
- 기존 360건의 저장 모델 응답을 규칙·기본 Hybrid·전체 검토 Hybrid에서 재생합니다. 동일한 1,080건의 판단과 평가 결과를 대조합니다. 모델 성능의 새 표본은 별도입니다.

## 검증 결과

| 확인 | 결과 |
| --- | --- |
| Linux 회귀 | 경보 설정과 모니터링 역할을 포함한 검증 소스에서 9,233건 통과, 7건 제외, 실패 0건. 로컬 OIDC 인증 경로를 추가한 집중 시험 77건 통과 |
| 브라우저 | WSL Chromium 운영 흐름 182개·기본 흐름 57개, Windows Edge 운영 흐름 174개 통과. 화면 한글 렌더링은 Windows Edge와 한글 글꼴이 있는 Chromium에서 확인 |
| 감사 저장소 3종 | SQLite·JSONL·연합 JSONL에 각 421건을 저장. 동일 범위의 두 테넌트 결과 158건과 40건을 페이지별로 대조. 다른 테넌트 커서는 세 저장소 모두 거절 |
| 실제 조회 만료 | HTTP와 실제 시계에서 서버를 재시작한 뒤 기존 조회가 이어지고 15분 후 만료되는 흐름을 3회 확인. 새 조회에서는 그 사이에 들어온 기록을 확인 |
| 경보 연동 | 로컬 상호 TLS를 통해 실패 4건·호출 대기 5건·검토 완료 8건을 집계. 세 경보의 발화와 해제 8건을 Alertmanager에서 확인 |
| 후보 정책 CLI | 합성 요청 6건에서 판단 3건 변화. 요청이 없던 자원에는 완화 항목 7개를 표시. Windows와 WSL JSON 결과의 바이트가 일치 |
| 저장 모델 응답 재생 | 360건에 세 운영 모드를 적용한 1,080개 판단과 평가가 이전 기록과 일치. 모델 API 호출 0건 |

테스트의 경보 기준은 최근 5분과 1분 지속으로 설정했습니다. 실패와 호출 대기는 모의 모델로 만들었습니다. Windows에서 지원하지 않는 운영 작업은 WSL Chromium에서 확인했습니다. 로컬 환경에서 5만 건으로 실행한 집계 시험은 감사 기록을 적재한 메모리에서 계산 시간만 비교했습니다.

Windows 전체 회귀 첫 실행에서는 권한 회수 시험 1건이 격리 HTTP 워커의 15초 기동 제한에서 멈췄습니다. 같은 소스에서 단독 재실행해 회수 후 접근 거부와 감사 기록 0건을 확인했습니다. Windows 시험 워커가 처음 실행될 때 최대 30초를 기다리도록 조정했고, 수정한 시험도 통과했습니다.

## 다시 실행하기

```powershell
python -m pytest -q tests/test_audit_paging.py tests/test_hybrid_analysis_routing.py tests/test_dashboard_identity.py tests/test_zero_trust_operations.py tests/test_trusted_signals.py
python -m scripts.test_dashboard_operations_browser --output-dir runtime/local-operations-browser
promtool test rules infra/observability/hybrid-alerts.test.yaml
python -m scripts.replay_hybrid_development --directory runtime/local-hybrid-replay
```

브라우저 확인에는 로컬 Playwright 및 Chromium이 필요합니다. Prometheus 규칙 시험은 합성 카운터를 읽습니다. 실제 API와 운영 계정에 접속하지 않는 로컬 시험 명령입니다.
