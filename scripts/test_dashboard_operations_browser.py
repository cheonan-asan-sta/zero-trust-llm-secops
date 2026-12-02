"""Exercise authenticated dashboard writes against real isolated APIs, without paid calls."""

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.error import URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import urlopen

from playwright.sync_api import expect, sync_playwright

from tests.test_api_key_accounts import account

ROOT = Path(__file__).resolve().parents[1]


def run(args, directory, report):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    log = (args.output_dir / "server.log").open("w")
    process = subprocess.Popen([
        args.app_python, "-m", "tests.dashboard_operations_fixture", "--directory",
        str(directory / "data"), "--port", str(port), "--sqlite-audit", "--hybrid-routing",
    ], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)

    def check(name, condition=True):
        report["checks"].append({"name": name, "passed": bool(condition)})
        if not condition:
            raise AssertionError(name)

    def require_one_audit_retry(requests):
        def handle(route):
            requests.append((route.request.method, route.request.url))
            if len(requests) == 1:
                route.fulfill(
                    status=503, headers={"Retry-After": "1"},
                    json={"detail": "Audit query capacity is temporarily exhausted"},
                )
            else:
                route.continue_()
        return handle

    try:
        deadline = time.monotonic() + 40
        while True:
            if process.poll() is not None:
                raise RuntimeError("Synthetic server failed; inspect server.log")
            try:
                with urlopen(base + "/health", timeout=1):
                    break
            except (URLError, TimeoutError):
                if time.monotonic() > deadline:
                    raise RuntimeError("Synthetic server did not start") from None
                time.sleep(0.1)
        with sync_playwright() as pw:
            browser = pw.chromium.launch(**({"channel": args.browser_channel} if args.browser_channel else {}))
            errors, external = [], []

            def login(subject, url=base, timezone_id=None):
                context = browser.new_context(viewport={"width": 1440, "height": 1080}, timezone_id=timezone_id)
                page = context.new_page()
                page.set_default_timeout(12000)
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("request", lambda req: external.append(req.url) if not req.url.startswith(base + "/") else None)
                page.goto(url)
                page.locator("#autoRefresh").uncheck()
                page.locator("#connectionButton").click()
                page.locator("#credentialType").select_option("api_key")
                page.locator("#credential").fill("synthetic-" + subject + "-key")
                page.get_by_role("button", name="적용하고 조회").click()
                expect(page.locator("#connectionDialog")).not_to_be_visible()
                expect(page.locator("#refresh")).to_be_enabled()
                return page

            page = login("requester")
            headers = {"X-API-Key": "synthetic-requester-key"}
            metadata = page.request.get(base + "/auth/dashboard-catalog", headers=headers).json()

            def operation(target, path, method="POST"):
                entry = next(o for o in metadata["operations"] if o["path"] == path and o["method"] == method)
                target.locator('a[href="#' + entry["group"] + '"]').click()
                target.locator('[data-operation="' + entry["id"] + '"]').click()
                expect(target.locator("#operationPrepare")).to_be_visible()

            def fill(target, body):
                for name, value in body.items():
                    field = target.locator("#op-body-" + name)
                    if field.evaluate("e=>e.tagName") == "SELECT":
                        field.select_option(str(value))
                    else:
                        field.fill(json.dumps(value) if isinstance(value, (dict, list)) else str(value))

            def execute(target, path, status=200):
                target.locator("#operationPrepare").click()
                expect(target.locator("#operationConfirmation")).to_be_visible()
                target.locator("#operationAcknowledge").check()
                with target.expect_response(lambda response: response.url == base + path and response.request.method != "GET") as received:
                    target.locator("#operationExecute").click()
                check("actual_" + path + "_" + str(len(report["checks"])), received.value.status == status)
                expected_message = ("접근 거부" if path == "/zero-trust/protected-access" and status == 403 else
                                    "모의 실행 결과" if path.endswith("/execute") else "처리 완료")
                expect(target.locator("#operationMessage")).to_contain_text(expected_message)
                return received.value.json()

            # Every available backend contract renders, including nested JSON fields.
            for width in (1440, 390):
                page.set_viewport_size({"width": width, "height": 1080})
                for op in metadata["operations"]:
                    operation(page, op["path"], op["method"])
                    check(f"form_{width}_{op['id']}", page.evaluate(
                        "document.documentElement.scrollWidth <= innerWidth + 1"))
            page.set_viewport_size({"width": 1440, "height": 1080})
            operation(page, "/detections/context/baselines")
            check("baseline_start_leaves_review_time", page.locator("#op-body-valid_from").evaluate(
                "e => Date.parse(e.value) > Date.now() + 240000"))
            fill(page, {"capture_ids": ["capture-a", "capture-b", "capture-c"],
                        "note": "Synthetic baseline time validation", "valid_from": "2020-01-01T00:00:00Z"})
            page.locator("#operationPrepare").click()
            expect(page.locator("#operationMessage")).to_contain_text("소급 등록은 허용되지 않습니다")
            check("backdated_baseline_not_submitted")
            operation(page, "/analysis")
            page.locator("#operationScenario").select_option("ZT-S01")
            page.get_by_role("button", name="합성 예제 불러오기").click()
            expect(page.locator("#operationMessage")).to_contain_text("정답 라벨을 제거")
            result = execute(page, "/analysis")
            check("hybrid_model_review_saved", result["hybrid_routing"]["state"] == "model_reviewed")
            expect(page.locator("#operationResult")).to_contain_text("규칙 + 모델 검토 완료")
            page.locator("#operationResult").get_by_role("button", name="감사 기록 열기").click()
            expect(page.locator("#detailBody")).to_contain_text(result["analysis_id"])
            expect(page.locator("#detailBody")).to_contain_text("규칙 + 모델 검토 완료")
            check("analysis_result_opens_the_same_audit_record")
            page.locator("#closeDetail").click()
            audit_route = "**/results/" + result["event_id"]
            page.route(audit_route, lambda route: route.fulfill(json={**result, "analysis_id": "0" * 32}))
            try:
                page.locator("#operationResult").get_by_role("button", name="감사 기록 열기").click()
                expect(page.locator("#detailBody")).to_contain_text("이벤트에 새 분석이 기록됐습니다")
                check("audit_link_refuses_a_replaced_analysis")
            finally:
                page.unroute(audit_route)
                page.locator("#closeDetail").click()
            role_changed = False

            def fetch_audit_with_role_change(route):
                nonlocal role_changed
                response = route.fetch()
                role_changed = True
                route.fulfill(response=response)

            def fetch_current_identity(route):
                response = route.fetch()
                if role_changed:
                    route.fulfill(response=response, json={**response.json(), "roles": ["metrics"]})
                else:
                    route.fulfill(response=response)

            page.route(audit_route, fetch_audit_with_role_change)
            page.route("**/auth/me", fetch_current_identity)
            try:
                page.locator("#operationResult").get_by_role("button", name="감사 기록 열기").click()
                expect(page.locator("#detailBody")).to_contain_text("조회 중 신원이 변경됐습니다")
                expect(page.locator("#detailBody").get_by_role("heading", name="분석 판정 출처")).to_have_count(0)
                check("audit_link_refuses_a_role_change_during_lookup")
            finally:
                page.unroute("**/auth/me")
                page.unroute(audit_route)
                page.locator("#closeDetail").click()
            page.screenshot(path=str(args.output_dir / "analysis-operation.png"), full_page=True)

            # Preview only: these signed-body placeholders are never submitted.
            # The explicit LLM endpoints require a cost acknowledgement even when
            # the generic server health currently reports the rule analyzer.
            sample = page.request.post(
                base + "/events/simulate",
                headers=headers | {"Content-Type": "application/json"},
                data=json.dumps({"scenario_id": "NORMAL-01", "count": 1}),
            ).json()[0]
            for case_id, cause, label in (
                ("demo-model-timeout", "timeout", "모델 응답 시간 초과"),
                ("demo-model-invalid", "invalid_response", "응답 형식 또는 인용 근거 검사 실패"),
            ):
                submitted = page.request.post(base + "/analysis", headers=headers, data={
                    **sample, "event_id": case_id,
                })
                check(f"{case_id}_response", submitted.status == 200)
                analysis = submitted.json()
                audit = page.request.get(base + "/results/" + case_id, headers=headers).json()
                check(f"{case_id}_audit_matches", audit["analysis_id"] == analysis["analysis_id"]
                      and audit["hybrid_routing"] == analysis["hybrid_routing"]
                      == {"state": "rule_fallback", "fallback_reason": cause})
                check(f"{case_id}_requires_review_in_api_and_audit", all(
                    record["policy_decision"]["action"] == "HOLD_FOR_REVIEW"
                    and record["policy_decision"]["requires_human_review"] is True
                    for record in (analysis, audit)
                ))
                page.get_by_role("link", name="로그 탐색").click()
                page.locator("#refresh").click()
                event_row = page.locator("#logRows tr").filter(has_text=case_id)
                expect(event_row).to_contain_text("규칙 전환")
                expect(event_row).to_contain_text("검토 후 결정")
                detail_requests = []
                detail_url = f"**/results/{case_id}"
                page.route(detail_url, require_one_audit_retry(detail_requests))
                try:
                    event_row.get_by_role("button", name=f"{case_id} 상세").click()
                    expect(page.locator("#detailBody")).to_contain_text("모델 검토 실패 · 규칙 판정")
                    check(f"{case_id}_audit_detail_retries_same_get_once",
                          detail_requests == [("GET", base + f"/results/{case_id}")] * 2)
                finally:
                    page.unroute(detail_url)
                expect(page.locator("#detailBody")).to_contain_text(label)
                expect(page.locator("#detailBody")).to_contain_text(analysis["analysis_id"])
                check(f"{case_id}_operator_sees_reason_and_matching_analysis")
                page.screenshot(path=str(args.output_dir / (case_id + ".png")), full_page=True)
                page.locator("#closeDetail").click()

            closed_detail_reads = []
            closed_detail_url = base + "/results/demo-model-invalid"
            page.route(closed_detail_url, require_one_audit_retry(closed_detail_reads))
            try:
                with page.expect_response(lambda response: response.url == closed_detail_url
                                          and response.status == 503):
                    page.get_by_role("button", name="demo-model-invalid 상세").click()
                page.locator("#closeDetail").click()
                expect(page.locator("#detailDialog")).not_to_be_visible()
                page.wait_for_timeout(1200)
                check("closing_audit_detail_cancels_the_waiting_get_retry",
                      closed_detail_reads == [("GET", closed_detail_url)])
            finally:
                page.unroute(closed_detail_url)

            attempted_reviews = []
            page.on(
                "request",
                lambda req: (
                    attempted_reviews.append(req.url)
                    if req.method == "POST" and "/analysis/" in req.url
                    else None
                ),
            )
            for review_path in ("/analysis/verified-session", "/analysis/evidence-review"):
                operation(page, review_path)
                fill(
                    page,
                    {
                        "session_id": "preview-session",
                        "expected_version": 0,
                        "tenant_id": "tenant-a",
                        "source_id": "preview-collector",
                        "key_id": "preview-key",
                        "event": sample,
                        "signature": "A" * 86,
                    },
                )
                page.locator("#operationPrepare").click()
                expect(page.locator("#operationConfirmation")).to_contain_text(
                    "실제 모델 호출로 비용"
                )
                expect(page.locator("#operationExecute")).to_be_disabled()
                check("explicit_llm_review_cost_acknowledgement_" + review_path)
            check("llm_review_preview_does_not_submit_or_call_provider", not attempted_reviews)

            page.get_by_role("link", name="관제 개요", exact=True).click()
            page.locator("#refresh").click()
            expect(page.locator("#hybridRoutingCounts > div").filter(
                has_text="실패 후 규칙 전환").locator("dd")).to_have_text("2건")
            page.locator("#hybridRoutingDetails summary").click()
            expect(page.locator("#hybridRoutingReasons")).to_contain_text("모델 응답 시간 초과 1건")
            expect(page.locator("#hybridRoutingReasons")).to_contain_text("응답 형식 또는 인용 근거 검사 실패 1건")
            check("fallback_summary_uses_persisted_audit_and_shows_each_reason")
            page.locator("#hybridLatencyDetails summary").click()
            fallback_latency = page.locator("#hybridLatencyByRoute li").filter(has_text="실패 후 규칙 전환")
            current_metrics = page.request.get(base + "/metrics", headers=headers).json()["hybrid_routing"]
            timing = current_metrics["latency_by_route"]["rule_fallback"]
            expect(fallback_latency).to_have_text(
                f"실패 후 규칙 전환 2건 · 평균 {timing['average_ms']:.2f} ms · P95 {timing['p95_ms']:.2f} ms"
            )
            expect(page.locator("#hybridRoutingReasons li").filter(has_text="모델 응답 시간 초과")).to_contain_text("P95")
            check("hybrid_overview_shows_recorded_latency_by_route_and_fallback_reason")
            page.screenshot(path=str(args.output_dir / "hybrid-routing-overview.png"), full_page=True)
            page.locator("#hybridRoutingWindow").select_option("recent")
            expect(page.locator("#hybridRoutingScope")).to_contain_text("~")
            with page.expect_request(lambda request: "/audit/results?" in request.url
                                     and "analyzed_from=" in request.url) as recent_query:
                page.get_by_role("button", name="모델 응답 시간 초과 1건 로그 보기").click()
            limits = parse_qs(urlsplit(recent_query.value.url).query)
            check("recent_hybrid_dashboard_opens_logs_with_the_server_time_window",
                  datetime.fromisoformat(limits["analyzed_before"][0]) -
                  datetime.fromisoformat(limits["analyzed_from"][0]) == timedelta(hours=1)
                  and limits["hybrid_fallback_reason"] == ["timeout"])
            expect(page.locator("#auditHybridRoute")).to_have_value("timeout")
            expect(page.locator("#logRows")).to_contain_text("demo-model-timeout")
            expect(page.locator("#logRows")).not_to_contain_text("demo-model-invalid")
            page.locator("#auditHybridRoute").select_option("invalid_response")
            expect(page.locator("#logRows")).to_contain_text("demo-model-invalid")
            expect(page.locator("#logRows")).not_to_contain_text("demo-model-timeout")
            check("fallback_summary_links_to_the_exact_reason_across_the_audit_page")
            list_requests = []
            list_route = "**/audit/results?**"
            page.route(list_route, require_one_audit_retry(list_requests))
            try:
                page.get_by_role("button", name="전체 기록 검색", exact=True).click()
                expect(page.locator("#logRows")).to_contain_text("demo-model-invalid")
                check("audit_list_retries_same_get_once",
                      len(list_requests) == 2 and list_requests[0] == list_requests[1]
                      and list_requests[0][0] == "GET")
            finally:
                page.unroute(list_route)

            unverified_requests = []

            def audit_verification_unavailable(route):
                unverified_requests.append(route.request.url)
                route.fulfill(status=503, headers={"Retry-After": "1"},
                              json={"detail": "Audit records temporarily unavailable"})

            page.route(list_route, audit_verification_unavailable)
            try:
                page.get_by_role("button", name="전체 기록 검색", exact=True).click()
                expect(page.locator("#logSnapshot")).to_contain_text("HTTP 503")
                check("audit_store_503_does_not_retry", len(unverified_requests) == 1)
            finally:
                page.unroute(list_route)

            cancelled_requests = []
            page.route(list_route, require_one_audit_retry(cancelled_requests))
            try:
                with page.expect_response(lambda response: "/audit/results?" in response.url
                                          and response.status == 503):
                    page.get_by_role("button", name="전체 기록 검색", exact=True).click()
                page.locator("#auditQuery").fill("replacement search")
                page.wait_for_timeout(1200)
                check("changing_search_cancels_a_waiting_audit_retry", len(cancelled_requests) == 1)
            finally:
                page.unroute(list_route)
                page.locator("#auditQuery").fill("")

            page.locator("#auditFrom").fill("2000-01-01T00:00")
            with page.expect_request(lambda request: "/audit/results?" in request.url) as changed_query:
                page.get_by_role("button", name="전체 기록 검색", exact=True).click()
            changed_bounds = parse_qs(urlsplit(changed_query.value.url).query)
            check("editing_audit_start_keeps_the_exact_server_end",
                  changed_bounds["analyzed_before"] == limits["analyzed_before"]
                  and changed_bounds["analyzed_from"] != limits["analyzed_from"])
            expect(page.locator("#logRows")).to_contain_text("demo-model-invalid")
            page.locator("#auditQuery").fill("private-fixture-note-share-must-omit")
            page.get_by_role("button", name="전체 기록 검색", exact=True).click()
            expect(page.locator("#logCount")).to_contain_text("일치 0건")
            page.get_by_role("button", name="시간·경로 공유").click()
            share_dialog = page.get_by_role("dialog", name="감사 조회 링크")
            address = page.locator("#auditShareLink").input_value()
            uri = urlsplit(address)
            share_parameters = parse_qs(uri.fragment.removeprefix("logs?"))
            check("audit_share_contains_only_the_selected_scope",
                  not uri.query and uri.netloc == urlsplit(base).netloc
                  and set(share_parameters) == {"analyzed_from", "analyzed_before", "analyzer", "route"}
                  and share_parameters["route"] == ["invalid_response"]
                  and share_parameters["analyzer"] == ["hybrid"]
                  and datetime.fromisoformat(share_parameters["analyzed_before"][0]) ==
                  datetime.fromisoformat(limits["analyzed_before"][0])
                  and "private-fixture-note" not in address and "synthetic-requester-key" not in address)
            page.evaluate('''() => Object.defineProperty(navigator, "clipboard", {
                configurable: true, value: {writeText: () => Promise.reject(new Error("Denied"))}
            })''')
            share_dialog.get_by_role("button", name="복사", exact=True).click()
            expect(page.locator("#auditShareStatus")).to_have_text("선택한 주소를 복사해 주세요.")
            page.evaluate('''() => Object.defineProperty(navigator, "clipboard", {
                configurable: true, value: {writeText: async value => {window.copiedAudit = value}}
            })''')
            share_dialog.get_by_role("button", name="복사", exact=True).click()
            expect(share_dialog).not_to_be_visible()
            check("audit_share_copies_or_offers_manual_selection", page.evaluate("window.copiedAudit") == address)

            linked_viewer = login("requester", address, "UTC")
            expect(linked_viewer.locator("#logRows")).to_contain_text("demo-model-invalid")
            expect(linked_viewer.locator("#logRows")).not_to_contain_text("demo-model-timeout")
            expect(linked_viewer.locator("#auditHybridRoute")).to_have_value("invalid_response")
            expect(linked_viewer.locator("#auditQuery")).to_have_value("")
            check("audit_share_restores_the_same_scope_in_a_new_browser_timezone")
            linked_viewer.locator("#auditQuery").fill("fixture-private-search-from-first-account")
            linked_viewer.locator("#logSearch").fill("fixture-private-page-filter")
            linked_viewer.locator("#connectionButton").click()
            linked_viewer.locator("#credentialType").select_option("api_key")
            linked_viewer.locator("#credential").fill("synthetic-foreign-key")
            with linked_viewer.expect_request(lambda request: "/audit/results?" in request.url) as recipient_query:
                linked_viewer.get_by_role("button", name="적용하고 조회").click()
            expect(linked_viewer.locator("#logCount")).to_contain_text("일치 0건")
            expect(linked_viewer.locator("#auditQuery")).to_have_value("")
            expect(linked_viewer.locator("#logSearch")).to_have_value("")
            recipient_parameters = parse_qs(urlsplit(recipient_query.value.url).query)
            check("audit_identity_switch_clears_free_text_and_keeps_the_shared_scope",
                  "q" not in recipient_parameters
                  and recipient_parameters["hybrid_fallback_reason"] == ["invalid_response"]
                  and recipient_parameters["analyzed_before"] == share_parameters["analyzed_before"])
            linked_viewer.context.close()
            other_tenant = login("foreign", address, "Asia/Seoul")
            expect(other_tenant.locator("#logCount")).to_contain_text("일치 0건")
            check("audit_share_uses_the_recipient_tenant", "demo-model-invalid" not in other_tenant.locator("#logRows").inner_text())
            requests = []
            other_tenant.on("request", lambda request: requests.append(request.url) if "/audit/results?" in request.url else None)
            other_tenant.evaluate("value => location.hash = value", uri.fragment + "&route=timeout")
            expect(other_tenant.locator("#pageTitle")).to_have_text("관제 개요")
            check("malformed_audit_share_does_not_fall_back_to_an_unfiltered_query", not requests)
            other_tenant.context.close()
            page.locator("#auditQuery").fill("")

            operation(page, "/results/{event_id}/review", "PATCH")
            page.locator("#op-path-event_id").fill(result["event_id"])
            fill(page, {"status": "RESOLVED", "note": "Checked synthetic event evidence"})
            prepare_reads = []
            prepare_path = base + "/results/" + result["event_id"]
            page.route(prepare_path, require_one_audit_retry(prepare_reads))
            try:
                with page.expect_response(lambda response: response.url == prepare_path and response.status == 503):
                    page.locator("#operationPrepare").click()
                fill(page, {"note": "Updated synthetic evidence note while waiting"})
                expect(page.locator("#operationPrepare")).to_be_enabled()
                expect(page.locator("#operationConfirmation")).not_to_be_visible()
                check("editing_review_input_cancels_waiting_audit_get", prepare_reads == [("GET", prepare_path)])
            finally:
                page.unroute(prepare_path)
            reviewed = execute(page, "/results/" + result["event_id"] + "/review")
            check("operator_review_preserves_original_analysis_route",
                  reviewed["hybrid_routing"] == result["hybrid_routing"])

            operation(page, "/zero-trust/sessions/evaluate")
            page.get_by_role("button", name="합성 예제 불러오기").click()
            expect(page.locator("#operationMessage")).to_contain_text("정답 라벨을 제거")
            event = json.loads(page.locator("#op-body-event").input_value())
            event["user"]["role"] = "employee"
            event["resource"] = {"resource_id": "zt-demo-documents", "resource_type": "document", "sensitivity": "internal"}
            event["auth_context"].update(authentication_result="success", mfa="success")
            fill(page, {"event": event})
            session = execute(page, "/zero-trust/sessions/evaluate")
            session_id = session["session"]["session_id"]
            check("allow_and_private_grant", session["session"]["decision"] == "ALLOW"
                  and session["grant_token"] not in page.locator("#operationResult").inner_text())
            policy_history_path = "/zero-trust/sessions/" + session_id
            history_before = page.request.get(base + policy_history_path, headers=headers).json()
            operation(page, "/zero-trust/policies/compare")
            page.get_by_role("button", name="합성 예제 불러오기").click()
            expect(page.locator("#operationMessage")).to_contain_text("현재 정책을 후보에 복사")
            policy = json.loads(page.locator("#op-body-candidate_policy").input_value())
            for resource in policy["resources"]:
                if resource["resource_id"] == event["resource"]["resource_id"]:
                    resource["roles"] = ["security-review"]
                    policy["resources"].append({**resource, "resource_id": "zt-unused-preview"})
                    break
            vault = next(resource for resource in policy["resources"] if resource["resource_id"] == "zt-demo-vault")
            vault["require_mfa"] = False
            fill(page, {"candidate_policy": policy, "events": [event], "evaluated_at": event["timestamp"]})
            preview = execute(page, "/zero-trust/policies/compare")
            expect(page.locator("#operationResult")).to_contain_text("판정 변경 1건")
            expect(page.locator("#operationResult")).to_contain_text("허용 → 접근 거부")
            expect(page.locator("#operationResult")).to_contain_text("증표 재발급이 필요")
            with page.expect_response(lambda response: "/zero-trust/policies/active-grants?" in response.url) as grant_read:
                page.get_by_role("button", name="현재 사용 대기 증표 확인").click()
            expect(page.locator("#operationResult")).to_contain_text("서명 증거 0개 · 모의 신호 1개")
            observed = grant_read.value.json()
            check("policy_change_shows_read_only_grant_impact",
                  grant_read.value.status == 200 and observed["policy_digest_sha256"] == preview["current_policy_sha256"]
                  and observed["demo_grants"] == 1 and session["grant_token"] not in grant_read.value.text()
                  and page.request.get(base + policy_history_path, headers=headers).json() == history_before)
            no_coverage = page.locator("#operationResult summary").filter(has_text="zt-unused-preview")
            no_coverage.click()
            expect(no_coverage.locator("..")).to_contain_text("이 자원을 검증할 요청이 없습니다.")
            vault_changes = page.locator("#operationResult summary").filter(has_text="zt-demo-vault")
            expect(vault_changes).to_contain_text("비교 요청 0건 · 완화 항목 1개")
            vault_changes.click()
            expect(vault_changes.locator("..")).to_contain_text("MFA 요건 해제")
            check("policy_comparison_shows_reason_and_preserves_session",
                  preview["entries"][0]["candidate"]["reason_codes"] == ["RESOURCE_SCOPE_DENIED"]
                  and page.locator("#op-body-expected_current_policy_sha256").input_value()
                  == preview["current_policy_sha256"]
                  and page.request.get(base + policy_history_path, headers=headers).json() == history_before)
            with page.expect_download() as downloaded:
                page.get_by_role("button", name="비교 결과 JSON 저장").click()
            check("policy_comparison_exports_the_exact_result",
                  json.loads(downloaded.value.path().read_text(encoding="utf-8")) == preview)
            page.set_viewport_size({"width": 390, "height": 1080})
            page.locator("#operationResult summary").filter(has_text="허용 → 접근 거부").click()
            check("policy_comparison_result_fits_mobile", page.evaluate(
                "document.documentElement.scrollWidth <= innerWidth + 1"))
            page.set_viewport_size({"width": 1440, "height": 1080})
            fill(page, {"expected_current_policy_sha256": "0" * 64})
            expect(page.locator("#operationResult")).to_be_empty()
            page.locator("#operationPrepare").click()
            page.locator("#operationAcknowledge").check()
            page.locator("#operationExecute").click()
            expect(page.locator("#operationMessage")).to_contain_text("현재 정책이 바뀌었습니다")
            expect(page.locator("#operationResult")).to_be_empty()
            check("policy_comparison_rejects_stale_baseline_and_clears_old_result")

            from cryptography.hazmat.primitives.serialization import load_pem_private_key

            from tests.test_trusted_signals import signal

            operation(page, "/zero-trust/policies/compare-signed")
            signed_key = load_pem_private_key(
                (directory / "data" / "signed-inputs" / "private.pem").read_bytes(), password=None,
            )
            signed = signal(
                signed_key, when=datetime.now(UTC), user={"user_id": "collector-demo-user"},
                device={"device_id": "collector-demo-device"},
            )
            fill(page, {"candidate_policy": policy, "signed_events": [signed.model_dump(mode="json")]})
            signed_preview = execute(page, "/zero-trust/policies/compare-signed")
            expect(page.locator("#operationResult")).to_contain_text("검증된 서명 · 신규 세션")
            expect(page.locator("#operationResult")).to_contain_text("허용 → 접근 거부")
            check("signed_comparison_does_not_publish_signature_or_change_session",
                  signed.signature not in page.locator("#operationResult").inner_text()
                  and page.request.get(base + policy_history_path, headers=headers).json() == history_before
                  and signed_preview["scope"] == "standalone_signed_session"
                  and signed_preview["entries"][0]["candidate"]["decision"] == "DENY")

            operation(page, "/response/requests")
            fill(page, {"session_id": session_id, "action": "reduce_privilege", "reason": "Review synthetic least privilege proposal"})
            response = execute(page, "/response/requests", 201)
            identifier = response["request_id"]
            request_url = "/response/requests/" + identifier
            operation(page, "/response/requests/{identifier}/approvals")
            page.locator("#op-path-identifier").fill(identifier)
            fill(page, {"reason": "Self approval must fail"})
            page.locator("#operationPrepare").click()
            expect(page.locator("#operationMessage")).to_contain_text("자기 요청을 승인할 수 없습니다")
            check("requester_cannot_self_approve")

            review_pages = []
            for reviewer in ("reviewer-a", "reviewer-b"):
                review_page = login(reviewer)
                operation(review_page, "/response/requests/{identifier}/approvals")
                review_page.locator("#op-path-identifier").fill(identifier)
                fill(review_page, {"reason": "Independent target and evidence review"})
                review_page.locator("#operationPrepare").click()
                expect(review_page.locator("#operationConfirmation")).to_be_visible()
                review_page.locator("#operationAcknowledge").check()
                review_pages.append(review_page)
            for index, review_page in enumerate(review_pages):
                with review_page.expect_response(lambda r: r.url == base + request_url + "/approvals") as received:
                    review_page.locator("#operationExecute").click()
                if index == 0:
                    check("first_approval_uses_reviewed_version", received.value.status == 200)
                else:
                    check("stale_review_rejected", received.value.status == 409)
                    expect(review_page.locator("#operationMessage")).to_contain_text("기록이 변경")
                    expect(review_page.locator("#operationConfirmation")).not_to_be_visible()
                    response = execute(review_page, request_url + "/approvals")
                review_page.context.close()
            check("two_distinct_reviews", response["status"] == "APPROVED"
                  and set(response["approved_by"]) == {"reviewer-a", "reviewer-b"})
            operation(page, "/response/requests/{identifier}/execute")
            page.locator("#op-path-identifier").fill(identifier)
            executed = execute(page, request_url + "/execute")
            check("simulated_response_no_external_effect", executed["status"] == "EXECUTED"
                  and executed["simulation_only"] and not executed["result"]["effect_applied"])
            page.screenshot(path=str(args.output_dir / "response-operation.png"), full_page=True)

            operation(page, "/zero-trust/sessions/{session_id}/revoke")
            page.locator("#op-path-session_id").fill(session_id)
            fill(page, {"note": "Manual revocation acceptance"})
            execute(page, "/zero-trust/sessions/" + session_id + "/revoke")
            operation(page, "/zero-trust/protected-access")
            fill(page, {"session_id": session_id, "resource_id": "zt-demo-documents", "action": "READ",
                        "grant_token": session["grant_token"]})
            denied = execute(page, "/zero-trust/protected-access", 403)
            check("manual_revoke_denies_unused_token", not denied["allowed"])

            viewer = login("viewer")
            operation(viewer, "/response/requests")
            expect(viewer.locator("#operationPrepare")).to_be_disabled()
            check("viewer_write_controls_disabled")
            viewer.context.close()
            foreign = login("foreign")
            operation(foreign, "/response/requests/{identifier}", "GET")
            foreign.locator("#op-path-identifier").fill(identifier)
            foreign.locator("#operationPrepare").click()
            expect(foreign.locator("#operationMessage")).not_to_have_text("조회 완료")
            check("foreign_request_hidden", foreign.request.get(base + request_url,
                  headers={"X-API-Key": "synthetic-foreign-key"}).status == 404)
            foreign.context.close()

            registry = directory / "data" / "accounts.json"
            original_registry = registry.read_text(encoding="utf-8")
            refresh_key = "synthetic-refresh-identity-key"

            def refresh_account(subject, tenant, roles):
                payload = json.loads(original_registry)
                if subject is not None:
                    payload["accounts"].append(account(subject, refresh_key, tenant_id=tenant, roles=roles))
                pending = registry.with_suffix(".pending")
                pending.write_text(json.dumps(payload), encoding="utf-8")
                pending.replace(registry)

            refresh_account("refresh-first", "tenant-a", ["admin"])
            account_page = login("refresh-identity")
            try:
                operation(account_page, "/analysis")
                account_page.get_by_role("button", name="합성 예제 불러오기").click()
                execute(account_page, "/analysis")
                expect(account_page.locator("#operationResult")).to_contain_text("감사 기록 열기")

                def replace_account_after_metrics_read(route):
                    response = route.fetch()
                    assert response.ok and response.json()["total_analyses"] > 0
                    refresh_account("refresh-second", "tenant-b", ["admin"])
                    route.fulfill(response=response)

                account_page.route("**/metrics", replace_account_after_metrics_read, times=1)
                account_page.locator("#refresh").click()
                expect(account_page.locator("#refresh")).to_be_enabled()
                expect(account_page.locator("#notice")).to_contain_text("조회 중 신원이 변경")
                expect(account_page.locator("#operationsWorkspace")).to_be_empty()
                expect(account_page.locator("#authLabel")).to_have_text("조회 신원 확인 필요")
                check("server_side_identity_change_discards_the_in_flight_dashboard_and_operation")

                account_page.locator("#refresh").click()
                expect(account_page.locator("#refresh")).to_be_enabled()
                expect(account_page.locator("#authLabel")).to_have_text("refresh-second")
                expect(account_page.locator("#workspaceTenant")).to_have_text("테넌트: tenant-b")
                expect(account_page.locator("#metricTotal")).to_have_text("0")
                check("dashboard_refresh_reloads_only_the_new_server_tenant")

                operation(account_page, "/analysis")
                account_page.get_by_role("button", name="합성 예제 불러오기").click()
                account_page.locator("#operationPrepare").click()
                expect(account_page.locator("#operationConfirmation")).to_be_visible()
                refresh_account("refresh-second", "tenant-b", ["viewer"])
                account_page.locator("#refresh").click()
                expect(account_page.locator("#refresh")).to_be_enabled()
                expect(account_page.locator("#operationConfirmation")).not_to_be_visible()
                operation(account_page, "/analysis")
                expect(account_page.locator("#operationPrepare")).to_be_disabled()
                check("server_side_role_change_discards_the_previous_operation_confirmation")

                refresh_account(None, None, [])
                account_page.locator("#refresh").click()
                expect(account_page.locator("#refresh")).to_be_enabled()
                expect(account_page.locator("#authLabel")).to_have_text("조회 신원 확인 필요")
                expect(account_page.locator("#operationsWorkspace")).to_be_empty()
                expect(account_page.locator("#notice")).to_contain_text("인증이 필요")
                check("server_side_revocation_clears_authenticated_views")
            finally:
                refresh_account(None, None, [])
                account_page.context.close()

            page.locator('a[href="#operations"]').click()
            capabilities = page.request.get(base + "/dashboard/jobs/capabilities", headers=headers).json()
            if not capabilities["enabled"]:
                expect(page.locator("#operationMessage")).to_contain_text("호스트 작업을 사용할 수 없습니다")
                report["excluded"] = [{"name": "POSIX host jobs", "reason": "Host job capability unavailable on this platform"}]
                check("unsupported_host_jobs_fail_closed", page.locator("#jobRun").count() == 0)
                check("no_credential_persistence", page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
                      and "synthetic-requester-key" not in page.content())
                check("no_javascript_errors", not errors)
                check("no_external_network_calls", not external)
                browser.close()
                return
            expect(page.locator("#jobAction")).to_be_visible()
            page.locator("#jobAction").select_option("m6-mock")
            page.locator("#jobReason").fill("Browser acceptance mock evaluation")
            page.locator("#jobConfirm").check()
            with page.expect_response(lambda r: r.url == base + "/dashboard/jobs" and r.request.method == "POST") as received:
                page.locator("#jobRun").click()
            check("durable_job_accepted", received.value.status == 202)
            expect(page.locator("#operationJobs")).to_contain_text("SUCCEEDED", timeout=45000)
            page.screenshot(path=str(args.output_dir / "operations-job.png"), full_page=True)
            check("real_m6_mock_job_completed")
            jobs_before = page.request.get(base + "/dashboard/jobs", headers=headers).json()
            page.locator("#jobConfirm").check()
            page.locator("#jobRun").click()
            expect(page.locator("#jobRun")).to_be_enabled()
            check("same_job_retry_is_not_reexecuted", len(page.request.get(base + "/dashboard/jobs", headers=headers).json()) == len(jobs_before))
            lost_ids = []

            def drop_accepted_response(route):
                if route.request.method != "POST":
                    route.continue_()
                    return
                lost_ids.append(route.request.post_data_json["request_id"])
                route.fetch()
                route.abort("failed")

            page.route("**/dashboard/jobs", drop_accepted_response)
            page.locator("#jobReason").fill("Recover an accepted job with a lost response")
            page.locator("#jobConfirm").check()
            page.locator("#jobRun").click()
            expect(page.locator("#operationMessage")).to_contain_text("처리 결과를 확인하지 못했습니다")
            page.unroute("**/dashboard/jobs", drop_accepted_response)
            page.locator("#jobRun").click()
            expect(page.locator("#operationMessage")).to_contain_text("접수됨")
            after = page.request.get(base + "/dashboard/jobs", headers=headers).json()
            check("lost_response_retry_recovers_original_job", len(after) == len(jobs_before) + 1
                  and sum(row["id"] == lost_ids[0] for row in after) == 1)
            expect(page.locator("#operationJobs")).not_to_contain_text("RUNNING", timeout=45000)
            expect(page.locator("#operationJobs")).not_to_contain_text("QUEUED", timeout=45000)

            for event_id, expected in [
                ("demo-model-http408", "timeout"),
                ("demo-model-timeout-cooldown-2", "timeout"),
                ("demo-provider-not-called", "provider_cooldown"),
            ]:
                response = page.request.post(base + "/analysis", headers=headers, data={
                    **sample, "event_id": event_id,
                })
                check(f"{event_id}_persisted_fallback",
                      response.status == 200 and response.json()["hybrid_routing"] == {
                          "state": "rule_fallback", "fallback_reason": expected,
                      })
            page.get_by_role("link", name="로그 탐색").click()
            page.locator("#auditHybridRoute").select_option("provider_cooldown")
            expect(page.locator("#logCount")).to_contain_text("전체 조건 일치 0건")
            page.locator("#auditFrom").fill("")
            page.locator("#auditBefore").fill("")
            page.get_by_role("button", name="전체 기록 검색", exact=True).click()
            row = page.locator("#logRows tr").filter(has_text="demo-provider-not-called")
            expect(row).to_contain_text("규칙 전환")
            row.get_by_role("button", name="demo-provider-not-called 상세").click()
            expect(page.locator("#detailBody")).to_contain_text("모델 호출 대기 · 규칙 판정")
            expect(page.locator("#detailBody")).to_contain_text("연속 오류 뒤 모델 호출 대기")
            check("audit_distinguishes_cooldown_from_attempted_model_failures")
            page.screenshot(path=str(args.output_dir / "hybrid-provider-cooldown.png"), full_page=True)
            page.locator("#closeDetail").click()
            page.locator("#auditBefore").fill("2000-01-01T00:00")
            page.get_by_role("button", name="전체 기록 검색", exact=True).click()
            expect(page.locator("#logCount")).to_contain_text("0건")
            expect(page.locator("#logRows")).not_to_contain_text("demo-provider-not-called")
            page.get_by_role("button", name="최근 1시간", exact=True).click()
            expect(page.locator("#logRows")).to_contain_text("demo-provider-not-called")
            with page.expect_download() as exported:
                page.locator("#exportLogs").click()
            ranged_export = json.loads(exported.value.path().read_text(encoding="utf-8"))
            bounds = ranged_export["filters"]
            check("ranged_audit_export_preserves_the_time_window_and_routing_reason",
                  bounds["hybrid_fallback_reason"] == "provider_cooldown"
                  and datetime.fromisoformat(bounds["analyzed_before"]) -
                  datetime.fromisoformat(bounds["analyzed_from"]) == timedelta(hours=1)
                  and [record["event_id"] for record in ranged_export["records"]] == ["demo-provider-not-called"])
            check("no_credential_persistence", page.evaluate("localStorage.length === 0 && sessionStorage.length === 0")
                  and "synthetic-requester-key" not in page.content())
            check("no_javascript_errors", not errors)
            check("no_external_network_calls", not external)
            browser.close()
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        log.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app-python", default=sys.executable)
    parser.add_argument("--browser-channel", default=None)
    parser.add_argument("--output-dir", type=Path, default=Path("runtime/dashboard-operations-browser"))
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    report = {"schema": "dashboard-operations-browser-1", "synthetic": True, "checks": [], "passed": False}
    try:
        with tempfile.TemporaryDirectory(prefix="secops-operations-") as temp:
            run(args, Path(temp).resolve(), report)
        report["passed"] = True
    finally:
        (args.output_dir / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"passed": report["passed"], "checks": len(report["checks"])}))


if __name__ == "__main__":
    main()
