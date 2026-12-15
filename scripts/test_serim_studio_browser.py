"""Exercise the opt-in local studio in a dedicated QA state, without paid APIs."""
import argparse
import json
from itertools import pairwise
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
            context = browser.new_context(
                viewport={"width": 1440, "height": 940}, locale="ko-KR", reduced_motion="reduce",
            )
            tab = context.new_page()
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
        stale = employee.context.new_page()
        stale.on("pageerror", lambda error: errors.append(type(error).__name__))
        stale.set_viewport_size({"width": 390, "height": 844})
        find_document(stale, origin, RESTRICTED)
        expect(stale.locator("a[data-receipt]")).to_have_count(1)
        before = document_cookie(employee)
        with employee.expect_download() as received:
            download.click()
        raw = received.value.path().read_bytes()
        assert "주소 변경" in raw.decode("utf-8-sig")
        expect(employee.locator("#receiptText")).to_have_text(raw.decode("utf-8-sig").strip())
        expect(employee.locator("#receiptSize")).to_have_text(f"{len(raw)} 바이트")
        first_id = employee.locator("#receiptId").inner_text()
        assert read()["allowed_ref"] == first_id
        employee.screenshot(path=output / "00-received.png")
        employee.get_by_role("button", name="문서함으로 돌아가기").click()
        expect(employee.locator("#receiptText")).to_be_empty()
        expect(monitor.locator("#studioVerdict")).to_have_text("첫 다운로드 허용", timeout=16000)
        monitor.locator("#studioFocus").click()
        expect(monitor.locator(".sidebar")).to_be_hidden()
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
        reference = monitor.locator("#studioReference")
        submit = monitor.get_by_role("button", name="기록 대조")
        reference.fill(first_id)
        submit.click()
        expect(monitor.locator("#studioMatch")).to_contain_text("불일치")
        reference.fill(denial)
        expect(monitor.locator("#studioMatch")).to_be_empty()
        submit.click()
        expect(monitor.locator("#studioMatch")).to_contain_text("32자리 일치")
        steps = monitor.locator("#studioSteps li")
        expect(steps).to_have_count(4)
        expect(steps.last).to_have_attribute("aria-current", "step")
        expect(monitor.locator("#studioSteps [aria-current]")).to_have_count(1)
        monitor.screenshot(path=output / "04-confirmed.png")
        monitor.locator("#studioEvidence summary").click()
        expect(monitor.locator("#studioCause")).to_contain_text("효력을 잃었습니다")
        expect(monitor.locator("#studioScope")).to_contain_text(ref[:8])
        monitor.locator("#studioEvidence").screenshot(path=output / "08-policy.png")
        monitor.locator("#studioEvidence summary").click()
        channel = monitor.request.get(api, headers=headers).json()["studio"].get("channel")
        if channel:
            monitor.locator("#studioChannel summary").click()
            assert channel["client"] != channel["server"]
            expect(monitor.locator("#studioClientCert")).to_contain_text(channel["client"])
            expect(monitor.locator("#studioServerCert")).to_contain_text(channel["server"])
            monitor.locator("#studioChannel").screenshot(path=output / "09-channel.png")
            monitor.locator("#studioChannel summary").click()
        else:
            expect(monitor.locator("#studioChannel")).to_be_hidden()
        monitor.locator("#studioExamples summary").click()
        expect(monitor.locator("#studioExamples .studio-samples")).to_contain_text("보류 후 검토")
        expect(monitor.locator("#studioExamples .studio-samples meter")).to_have_count(2)
        monitor.locator("#studioExamples").screenshot(path=output / "06-llm.png")
        monitor.locator("#studioExamples summary").click()
        monitor.keyboard.press("Escape")
        expect(monitor.locator(".sidebar")).to_be_visible()
        expect(monitor.locator("#portalActivityRows tr").filter(has_text=denial)).to_contain_text("접근 거부")
        expect(monitor.locator("#portalActivityRows tr").filter(has_text=transition["risk_ref"])).to_have_count(1)
        monitor.set_viewport_size({"width": 390, "height": 844})
        assert monitor.evaluate("document.documentElement.scrollWidth <= innerWidth")
        monitor.locator("#studioFocus").click()
        assert monitor.evaluate("document.documentElement.scrollWidth <= innerWidth")
        monitor.screenshot(path=output / "05-mobile.png", full_page=True)
        for width in (320, 390, 768, 820, 1024, 1440):
            monitor.set_viewport_size({"width": width, "height": 844})
            assert monitor.evaluate("document.documentElement.scrollWidth <= innerWidth"), width
            positions = steps.evaluate_all(
                "steps => steps.map(el => { const r = el.getBoundingClientRect(); return [r.x, r.y]; })"
            )
            assert len(positions) == 4
            axis = 1 if width <= 740 else 0
            assert all(a[axis] < b[axis] for a, b in pairwise(positions)), (width, positions)
        # This second tab was opened while the grant was valid but never
        # downloaded the file. The stale interface must not supply any bytes.
        downloads = []
        stale.on("download", lambda _: downloads.append(True))
        with stale.expect_response(lambda r: "view=download" in r.url) as late:
            stale.locator("a[data-receipt]").click()
        assert late.value.status == 403
        expect(stale.locator("#receiptVerdict")).to_have_text("문서 접근이 거부됐습니다")
        expect(stale.locator("#receiptSize")).to_be_empty()
        expect(stale.locator("#receiptId")).to_have_text(late.value.headers["x-request-id"])
        assert not downloads and "주소 변경" not in stale.content()
        assert stale.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert read()["denied_ref"] == denial
        stale.screenshot(path=output / "07-stale-tab.png")
        assert not errors, errors
        browser.close()
    return {"stale_tab_denied": True, "first_denial_preserved": True,
            "receipt_matches_file": True, "request_mismatch_rejected": True, "request_match": True,
            "focus_and_exit": True, "historical_examples": True, "download_received": True, "previous_grant_denied": True, "same_login": True,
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
