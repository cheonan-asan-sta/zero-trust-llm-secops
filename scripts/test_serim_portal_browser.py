"""Check the Serim portal in a disposable local environment using a real browser.

Run the portal with a separate --state and --ready before invoking this module.
"""
import argparse
import json
from pathlib import Path
from time import monotonic, sleep
from urllib.parse import urlencode
from uuid import uuid4

from playwright.sync_api import expect, sync_playwright

RESTRICTED = "배송 예외 처리 기준"
SHARED = "야간 운영 인수인계"


def wait_ready(path: Path):
    until = monotonic() + 75
    while monotonic() < until:
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                pass
        sleep(0.25)
    raise TimeoutError("The isolated portal was not ready within 75 seconds")


def login(page, origin, name, password, *, accepted=True):
    page.goto(origin)
    page.get_by_label("사내 계정").fill(name)
    page.get_by_label("비밀번호").fill(password)
    with page.expect_response(lambda response: response.url.endswith("/wp-login.php")) as result:
        page.get_by_role("button", name="로그인", exact=True).click()
    expect(page.get_by_role("heading", name="운영 문서함") if accepted else
           page.get_by_role("alert")).to_be_visible()
    return result.value.headers["x-request-id"]


def find_document(page, origin, title):
    page.goto(origin + "/?" + urlencode({"q": title}))
    expect(page.get_by_role("region", name="운영 자료").get_by_text(title, exact=True)).to_be_visible()


def request_access(page, origin, purpose):
    find_document(page, origin, RESTRICTED)
    page.get_by_role("link", name=f"{RESTRICTED} 승인 요청").click()
    page.get_by_label("업무 사유").fill(purpose)
    page.get_by_role("button", name="승인 요청 보내기").click()


def operator_queue(page, origin):
    page.goto(f"{origin}/?view=access")
    return page.get_by_role("region", name="검토 대기 요청")


def document_cookie(page):
    return next(
        item["value"] for item in page.context.cookies()
        if item["name"].startswith("wordpress_logged_in_")
    )


def verify(options):
    ready = wait_ready(options.ready)
    origin = ready["portal"]
    accounts = json.loads((options.state / "accounts.json").read_text(encoding="utf-8"))
    results = {}
    sample = uuid4().hex[:6]
    external = set()
    with sync_playwright() as engine:
        browser = engine.chromium.launch(channel=options.browser)

        def new_page(width=1440):
            context = browser.new_context(
                viewport={"width": width, "height": 900}, locale="ko-KR", reduced_motion="reduce",
            )
            page = context.new_page()
            page.on("request", lambda req: (
                external.add(req.url) if not req.url.startswith("http://127.0.0.1:") else None
            ))
            return page

        staff, dispatch, operator = new_page(), new_page(), new_page()
        login(operator, origin, "security_desk", accounts["operator"])
        operator.get_by_role("link", name="직원 계정 관리").click()
        restore = operator.get_by_role("button", name="배송팀 직원 계정 복구")
        if restore.count():
            restore.click()
        queue = operator_queue(operator, origin)
        old_request = queue.locator("article").filter(has_text=RESTRICTED)
        if old_request.count():
            old_request.get_by_label("검토 의견").fill("이전 검증에서 남은 요청 정리")
            old_request.get_by_role("button", name="요청 반려").click()
        approvals = operator.get_by_role("region", name="현재 승인")
        active_sample = approvals.locator("li").filter(has_text=RESTRICTED)
        while active_sample.get_by_role("button", name="승인 회수").count():
            active_sample.get_by_role("button", name="승인 회수").first.click()
        login(staff, origin, "operations", accounts["employee"])
        login(dispatch, origin, "dispatch", accounts["dispatch"])

        find_document(staff, origin, RESTRICTED)
        restricted_path = staff.get_by_role("link", name=f"{RESTRICTED} 다운로드")
        restricted_url = origin + restricted_path.get_attribute("href")
        visitor = new_page()
        assert visitor.request.get(restricted_url).status == 401
        assert staff.request.get(f"{origin}/?view=access").status == 403
        assert staff.request.get(f"{origin}/?view=download&id=999999").status == 404
        assert staff.request.get(restricted_url).status == 403
        results["anonymous_missing_and_operator_access"] = True

        find_document(staff, origin, SHARED)
        shared = staff.get_by_role("link", name=f"{SHARED} 다운로드")
        with staff.expect_download() as saved:
            shared.click()
        assert "가상 주문" in saved.value.path().read_text(encoding="utf-8")
        # Include full-length Korean text on upgrades from byte-counted XAMPP tables.
        label = ("교대 합동 점검 문서 " + sample).ljust(120, "가")
        content = "교대 검증용 정상 업무 문서\n".encode()
        staff.get_by_label("문서 제목").fill(label)
        staff.locator("#document").set_input_files({
            "name": "serim-test.txt", "mimeType": "text/plain", "buffer": content,
        })
        staff.get_by_role("button", name="문서 등록", exact=True).click()
        expect(staff.get_by_role("status")).to_contain_text("새 문서를")
        uploaded = staff.get_by_role("link", name=f"{label} 다운로드").first
        assert staff.request.get(origin + uploaded.get_attribute("href")).body() == content
        results["real_upload_and_download"] = True

        staff.get_by_label("문서 제목").fill("지원하지 않는 파일 검사 " + sample)
        staff.locator("#document").set_input_files({
            "name": "sample.csv", "mimeType": "text/csv", "buffer": b"item,quantity\nbox,1\n",
        })
        with staff.expect_response(lambda response: response.request.method == "POST") as rejection:
            staff.get_by_role("button", name="문서 등록", exact=True).click()
        assert rejection.value.status == 422
        expect(staff.get_by_role("heading", name="지원하지 않는 파일입니다")).to_be_visible()
        staff.goto(origin)
        results["unsupported_upload_rejected"] = True

        staff.get_by_label("문서 검색").fill(label[:32])
        staff.get_by_label("문서 종류").select_option("team")
        staff.get_by_role("button", name="문서 조회").click()
        expect(staff.get_by_role("region", name="운영 자료").locator("ul li")).to_have_count(1)
        expect(staff.get_by_role("link", name=f"{label} 다운로드")).to_be_visible()
        results["document_search_uses_current_scope"] = True

        purpose = ("배송 예외 업무 검토를 위한 첫 요청 " + sample).ljust(250, "나")
        request_access(staff, origin, purpose)
        expect(staff.get_by_role("status")).to_contain_text("요청을 보냈습니다")
        request_access(staff, origin, "같은 문서에 대한 중복 신청")
        expect(staff.get_by_role("status")).to_contain_text("이미 검토 중")
        queue = operator_queue(operator, origin)
        expect(queue.get_by_text(purpose, exact=True)).to_have_count(1)
        expect(queue.get_by_text("같은 문서에 대한 중복 신청", exact=True)).to_have_count(0)
        expect(dispatch.get_by_text(purpose, exact=True)).to_have_count(0)
        results["request_deduplicated_and_private"] = True

        queue.get_by_role("button", name="요청 반려").click()
        expect(operator.get_by_role("heading", name="검토 의견을 확인하세요")).to_be_visible()
        queue = operator_queue(operator, origin)
        decision = ("업무 범위를 먼저 확인해 주세요. " + sample).ljust(250, "다")
        queue.get_by_label("검토 의견").fill(decision)
        queue.get_by_role("button", name="요청 반려").click()
        staff.goto(origin)
        entry = staff.locator(".documents li").filter(has_text=decision)
        expect(entry.get_by_text("반려", exact=True)).to_be_visible()
        assert staff.request.get(restricted_url).status == 403
        results["decline_keeps_download_denied"] = True

        new_purpose = "범위를 확인한 교대 점검 요청 " + sample
        request_access(staff, origin, new_purpose)
        queue = operator_queue(operator, origin)
        stale = operator.context.new_page()
        stale_queue = operator_queue(stale, origin)
        expect(queue.get_by_text(new_purpose, exact=True)).to_be_visible()
        queue.get_by_label("검토 의견").fill("교대 점검 범위 내 승인")
        queue.get_by_role("button", name="요청 승인").click()
        expect(operator.get_by_role("status")).to_contain_text("30분 승인")
        stale_queue.get_by_role("button", name="요청 승인").click()
        expect(stale.get_by_role("heading", name="이미 처리된 요청입니다")).to_be_visible()
        results["outdated_review_cannot_replace_decision"] = True

        granted = staff.request.get(restricted_url)
        assert granted.status == 200 and "주소 변경" in granted.text()
        assert dispatch.request.get(restricted_url).status == 403
        cookie = document_cookie(staff)
        grant = operator.get_by_role("region", name="현재 승인").get_by_role("listitem").filter(
            has_text=RESTRICTED,
        ).filter(has_text="운영팀 직원")
        operator_queue(stale, origin)
        stale_grant = stale.get_by_role("region", name="현재 승인").get_by_role("listitem").filter(
            has_text=RESTRICTED,
        ).filter(has_text="운영팀 직원")
        expect(stale_grant.get_by_role("button", name="승인 회수")).to_be_visible()
        grant.get_by_role("button", name="승인 회수").click()
        expect(grant.get_by_text("회수됨", exact=True)).to_be_visible()
        expect(operator.get_by_role("status")).to_contain_text("승인을 회수했습니다")
        stale_grant.get_by_role("button", name="승인 회수").click()
        expect(stale.get_by_role("status")).to_contain_text("회수할 유효한 승인이 없습니다")
        results["stale_revocation_shows_no_active_approval"] = True
        revoked = staff.request.get(restricted_url)
        assert revoked.status == 403 and "주소 변경" not in revoked.text()
        assert "승인을 회수했습니다" in revoked.text()
        assert revoked.headers["x-request-id"] in revoked.text()
        assert "content-disposition" not in revoked.headers
        assert document_cookie(staff) == cookie
        results["approval_bound_to_employee_and_revocation_enforced"] = True

        operator.get_by_role("link", name="문서 활동 기록").click()
        expect(operator.get_by_text(revoked.headers["x-request-id"], exact=True)).to_be_visible()
        expect(operator.get_by_text("대상 운영팀 직원", exact=False).first).to_be_visible()
        operator.get_by_label("요청 ID").fill(revoked.headers["x-request-id"])
        operator.get_by_role("button", name="기록 조회").click()
        expect(operator.locator("ul.audit li")).to_have_count(1)
        expect(operator.get_by_text("승인 회수", exact=True)).to_be_visible()
        results["audited_request_and_review"] = True

        stopped = new_page()
        blocked = login(stopped, origin, "fixture_restricted", accounts["restricted"], accepted=False)
        dashboard = new_page()
        dashboard.goto(ready["dashboard"] + "/#logs")
        dashboard.get_by_role("button", name="연결 및 인증").click()
        dashboard.locator("#credentialType").select_option("api_key")
        dashboard.locator("#credential").fill(ready["dashboard_key"])
        dashboard.get_by_role("button", name="적용하고 조회").click()
        log_row = dashboard.locator("#logRows tr").filter(has_text=f"wp-login-{blocked}")
        expect(log_row.get_by_text("검토 대기")).to_be_visible(timeout=30_000)
        results["actual_login_denial_visible_in_secops"] = True
        expect(log_row.locator(".login-result")).to_contain_text("로그인 거부")
        log_row.get_by_role("button").first.click()
        expect(dashboard.locator("#detailBody .decision-source")).to_have_text("규칙 분석")
        login_result = dashboard.locator("#detailBody .observed-login")
        expect(login_result).to_contain_text("로그인 거부")
        expect(login_result).to_contain_text(blocked)
        dashboard.locator("#closeDetail").click()
        results["verified_login_result_separate_from_analysis"] = True

        activity = ready["dashboard"] + "/dashboard/portal-activity"
        assert dashboard.request.get(activity).status == 401
        dashboard.get_by_role("link", name="업무 포털 기록").click()
        dashboard.locator("#autoRefresh").uncheck()
        activity_rows = dashboard.locator("#portalActivityRows tr")
        expect(activity_rows.filter(has_text=revoked.headers["x-request-id"])).to_be_visible()
        highlights = dashboard.locator("#portalActivityRows tr.recent-arrival")
        expect(highlights).to_have_count(0)
        repeated = staff.request.get(restricted_url)
        assert repeated.status == 403
        dashboard.locator("#refresh").click()
        expect(highlights).to_contain_text(repeated.headers["x-request-id"])
        expect(highlights).to_have_count(0, timeout=5500)
        dashboard.locator("#refresh").click()
        expect(activity_rows.filter(has_text=repeated.headers["x-request-id"])).to_be_visible()
        expect(highlights).to_have_count(0)
        results["new_activity_highlight_expires_once"] = True
        dashboard.get_by_label("요청 ID").fill(revoked.headers["x-request-id"])
        dashboard.get_by_role("button", name="포털 기록 조회").click()
        row = dashboard.locator("#portalActivityRows tr")
        expect(row).to_have_count(1)
        expect(row).to_contain_text(revoked.headers["x-request-id"])
        expect(row).to_contain_text("승인 회수")
        expect(row).to_contain_text("접근 거부")
        if options.output:
            dashboard.screenshot(path=options.output.parent / "workflow-secops.png")
        results["same_document_denial_in_audit_and_secops"] = True

        operator.goto(origin)
        private_title = "배송팀 제한 자료 " + sample
        operator.get_by_label("문서 제목").fill(private_title)
        operator.locator("#document").set_input_files({
            "name": "restricted-note.txt", "mimeType": "text/plain", "buffer": content,
        })
        operator.get_by_label("공개 범위").select_option("restricted")
        operator.get_by_role("button", name="문서 등록", exact=True).click()
        private = operator.get_by_role("link", name=f"{private_title} 다운로드")
        private_url = origin + private.get_attribute("href")
        assert operator.request.get(private_url).body() == content
        missing = staff.request.get(private_url)
        assert missing.status == 403 and "승인이 필요합니다" in missing.text()
        assert missing.headers["x-request-id"] in missing.text()
        assert dispatch.request.get(private_url).status == 403
        results["new_restricted_upload_respects_approval"] = True

        operator_queue(operator, origin)
        operator.locator("#employee").select_option(label="배송팀 직원")
        operator.get_by_label("제한 문서").select_option(label=RESTRICTED)
        operator.get_by_role("button", name="30분 승인", exact=True).click()
        expect(operator.get_by_role("status")).to_contain_text("30분")
        assert dispatch.request.get(restricted_url).status == 200
        assert staff.request.get(origin + "/?view=accounts").status == 403
        operator.get_by_role("link", name="직원 계정 관리").click()
        operator.get_by_role("button", name="배송팀 직원 계정 정지").click()
        expect(operator.get_by_role("status")).to_contain_text("계정을 정지했습니다")
        assert dispatch.request.get(restricted_url).status == 401
        denied_login = login(dispatch, origin, "dispatch", accounts["dispatch"], accepted=False)
        dashboard.evaluate("location.hash='logs'")
        suspended_row = dashboard.locator("#logRows tr").filter(has_text=f"wp-login-{denied_login}")
        expect(suspended_row.get_by_text("검토 대기")).to_be_visible(timeout=30_000)
        operator.get_by_role("button", name="배송팀 직원 계정 복구").click()
        expect(operator.get_by_role("status")).to_contain_text("계정을 복구했습니다")
        login(dispatch, origin, "dispatch", accounts["dispatch"])
        assert dispatch.request.get(restricted_url).status == 403
        operator.get_by_role("link", name="문서 활동 기록").click()
        expect(operator.get_by_text("계정 복구", exact=True).first).to_be_visible()
        results["account_suspension_ends_sessions_and_grants"] = True

        audit_ids = set(operator.locator("ul.audit li code").all_text_contents())
        older = operator.get_by_role("link", name="이전 기록 더 보기")
        expect(older).to_be_visible()
        older.click()
        older_ids = set(operator.locator("ul.audit li code").all_text_contents())
        assert older_ids and not (audit_ids & older_ids)
        results["audit_pages_do_not_duplicate_decisions"] = True

        for width in (390, 768, 1024):
            mobile = new_page(width)
            login(mobile, origin, "operations", accounts["employee"])
            assert mobile.evaluate("document.documentElement.scrollWidth === innerWidth")
            find_document(mobile, origin, RESTRICTED)
            mobile.get_by_role("link", name=f"{RESTRICTED} 승인 요청").click()
            assert mobile.evaluate("document.documentElement.scrollWidth === innerWidth")
            if width == 390 and options.output:
                mobile.screenshot(path=options.output.parent / "workflow-mobile.png")
            mobile.context.close()
        results["mobile_and_tablet_approval_flow"] = True
        staff.get_by_role("button", name="로그아웃").click()
        expect(staff.get_by_role("heading", name="임직원 로그인")).to_be_visible()
        assert staff.request.get(restricted_url).status == 401
        results["logout_closes_document_session"] = True
        assert not external
        results["only_loopback_requests"] = True
        browser.close()
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--browser", default="msedge")
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    if options.state.resolve() == Path("runtime/serim-portal").resolve():
        parser.error("Use a dedicated validation state")
    results = verify(options)
    payload = json.dumps({"checks": results}, ensure_ascii=False, indent=2)
    if options.output:
        options.output.write_text(payload + "\n", encoding="utf-8")
    print(payload)


if __name__ == "__main__":
    main()
