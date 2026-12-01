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

## 다시 실행하기

```powershell
python -m pytest -q tests/test_audit_paging.py tests/test_hybrid_analysis_routing.py tests/test_dashboard_identity.py tests/test_zero_trust_operations.py tests/test_trusted_signals.py
python -m scripts.test_dashboard_operations_browser --output-dir runtime/local-operations-browser
promtool test rules infra/observability/hybrid-alerts.test.yaml
python -m scripts.replay_hybrid_development --directory runtime/local-hybrid-replay
```

브라우저 확인에는 로컬 Playwright 및 Chromium이 필요합니다. Prometheus 규칙 시험은 합성 카운터를 읽습니다. 실제 API와 운영 계정에 접속하지 않는 로컬 시험 명령입니다.
