"""Exercise the opt-in local studio in a dedicated QA state, without paid APIs."""
import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import expect, sync_playwright

from scripts.test_serim_portal_browser import (
    RESTRICTED,
    document_cookie,
    find_document,
    login,
    operator_queue,
    request_access,
    wait_ready,
)


def verify(state: Path, output: Path, browser_name: str):
    if state.resolve() == Path("runtime/serim-portal").resolve():
        raise ValueError("Use a dedicated QA state")
    ready = wait_ready(state / "ready.json")
    origin, dashboard = ready["portal"], ready["dashboard"]
    for url in (origin, dashboard):
        parsed = urlsplit(url)
        if parsed.hostname != "127.0.0.1" or parsed.scheme != "http":
            raise ValueError("Loopback fixtures only")
    accounts = json.loads((state / "accounts.json").read_text(encoding="utf-8"))
    output.mkdir(parents=True, exist_ok=True)
    errors = []
    with sync_playwright() as engine:
        browser = engine.chromium.launch(channel=browser_name)

        def page():
            tab = browser.new_page(viewport={"width": 1440, "height": 940}, locale="ko-KR", reduced_motion="reduce")
            tab.on("pageerror", lambda error: errors.append(type(error).__name__))
            return tab

        employee, operator, monitor = page(), page(), page()
        api = dashboard + "/dashboard/portal-activity"
        headers = {"X-API-Key": ready["dashboard_key"], "Origin": dashboard, "X-Dashboard-Action": "1"}

        def read():
            response = monitor.request.get(api, headers=headers)
            assert response.ok
            return response.json()["studio"]["current"]

        def signal(ref, **extra):
            return monitor.request.post(api + "/device-risk", headers=headers, data={"grant_ref": ref, **extra})

        prior = read()
        login(operator, origin, "security_desk", accounts["operator"])
        queue = operator_queue(operator, origin)
        pending = queue.locator("article").filter(has_text=RESTRICTED)
        if pending.count():
            pending.first.get_by_label("검토 의견").fill("이전 시험 요청 종료")
            pending.first.get_by_role("button", name="요청 반려").click()
        grants = operator.get_by_role("region", name="현재 승인").locator("li").filter(
            has_text=RESTRICTED).filter(has_text="운영팀 직원")
        if grants.get_by_role("button", name="승인 회수").count():
            grants.get_by_role("button", name="승인 회수").first.click()
        login(employee, origin, "operations", accounts["employee"])
        request_access(employee, origin, "배송 예외 처리 절차 확인")
        queue = operator_queue(operator, origin).locator("article").filter(has_text=RESTRICTED)
        queue.get_by_label("검토 의견").fill("이번 교대 업무에 한해 열람 승인")
        queue.get_by_role("button", name="요청 승인").click()
        expect(operator.get_by_role("status")).to_contain_text("30분 승인")
        ref = read()["grant_ref"]
        assert signal(ref).status == 409
        if prior:
            assert signal(prior["grant_ref"]).status == 409
        monitor.goto(dashboard + "/#portal-activity")
        monitor.get_by_role("button", name="연결 및 인증").click()
        monitor.locator("#credentialType").select_option("api_key")
        monitor.locator("#credential").fill(ready["dashboard_key"])
        monitor.get_by_role("button", name="적용하고 조회").click()
        expect(monitor.locator("#studioVerdict")).to_have_text("문서 열람 승인", timeout=18000)
        find_document(employee, origin, RESTRICTED)
        download = employee.get_by_role("link", name=f"{RESTRICTED} 다운로드")
        before = document_cookie(employee)
        with employee.expect_download() as received:
            download.click()
        assert "주소 변경" in received.value.path().read_text(encoding="utf-8-sig")
        expect(monitor.locator("#studioVerdict")).to_have_text("첫 다운로드 허용", timeout=16000)
        monitor.screenshot(path=output / "01-approved.png")
        assert signal(ref, document_id=5).status == 422
        button = monitor.locator("#studioTrigger")
        button.click()
        with monitor.expect_response(api + "/device-risk") as result:
            button.click()
        assert result.value.ok, result.value.status
        expect(monitor.locator("#studioVerdict")).to_have_text("열람 권한 자동 회수", timeout=16000)
        monitor.screenshot(path=output / "02-revoked.png")
        transition = read()
        assert transition["policy"]["previous_grant_denied"] and not transition["denied_ref"]
        assert signal(ref).json()["risk_ref"] == transition["risk_ref"]
        with employee.expect_response(lambda r: "view=download" in r.url) as blocked:
            download.click()
        assert blocked.value.status == 403 and "content-disposition" not in blocked.value.headers
        expect(employee.get_by_role("alert")).to_contain_text("시연 기기")
        assert "주소 변경" not in employee.content()
        assert before == document_cookie(employee)
        employee.screenshot(path=output / "03-denied.png")
        expect(monitor.locator("#studioVerdict")).to_have_text("재요청 거부 · 파일 미전송", timeout=16000)
        denial = blocked.value.headers["x-request-id"]
        assert read()["denied_ref"] == denial
        expect(monitor.locator("#portalActivityRows tr").filter(has_text=denial)).to_contain_text("접근 거부")
        expect(monitor.locator("#portalActivityRows tr").filter(has_text=transition["risk_ref"])).to_have_count(1)
        monitor.screenshot(path=output / "04-confirmed.png")
        monitor.set_viewport_size({"width": 390, "height": 844})
        assert monitor.evaluate("document.documentElement.scrollWidth <= innerWidth")
        monitor.screenshot(path=output / "05-mobile.png", full_page=True)
        assert not errors, errors
        browser.close()
    return {"download_received": True, "previous_grant_denied": True, "same_login": True,
            "repeated_signal_deduplicated": True, "next_request_denied": True, "matching_receipt": True,
            "old_approval_conflict": prior is not None, "mobile_overflow": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--browser", default="msedge")
    args = parser.parse_args()
    results = verify(args.state, args.output, args.browser)
    (args.output / "checks.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(results)


if __name__ == "__main__":
    main()
