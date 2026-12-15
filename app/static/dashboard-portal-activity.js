(() => {
  "use strict";
  const context = window.dashboardContext;
  const form = document.getElementById("portalActivityForm");
  const input = document.getElementById("portalActivityRequest");
  const tbody = document.getElementById("portalActivityRows");
  const notice = document.getElementById("portalActivityNotice");
  const link = document.getElementById("portalActivityNav");
  const studio = window.serimStudio;
  const actions = {
    device_risk: "기기 위험 감지",
    download: "다운로드", upload: "문서 등록", grant: "승인", revoke: "회수",
    request_access: "승인 요청", review_access: "승인 검토",
    approve_request: "승인 시도", decline_request: "반려 시도",
    suspend_account: "계정 정지", restore_account: "계정 복구"
  };
  const outcomes = {
    device_revoked: "기기 위험 · 권한 회수",
    allowed: "완료", approved: "승인", declined: "반려", pending: "검토 대기",
    approval_missing: "승인 없음", approval_expired: "승인 만료", approval_revoked: "승인 회수",
    session_required: "로그인 필요", file_rejected: "파일 거부", operator_required: "운영자 권한 필요",
    document_missing: "문서 없음", already_pending: "기존 요청 유지", no_active_approval: "유효 승인 없음",
    account_suspended: "계정 정지", account_restored: "계정 복구", account_unchanged: "상태 유지"
  };
  const refusals = new Set([
    "device_revoked", "declined", "approval_missing", "approval_expired", "approval_revoked",
    "session_required", "file_rejected", "operator_required", "document_missing", "account_suspended"
  ]);
  const arrivals = context.arrivalTracker("request_id", "recorded_at");
  let running;
  let applied = "";
  let checkedEpoch;

  function reset() {
    studio.reset();
    arrivals.reset();
    if (running) running.abort();
    running = null;
    input.value = "";
    applied = "";
    checkedEpoch = undefined;
    tbody.replaceChildren();
    link.hidden = true;
    notice.textContent = "연결 및 인증에서 로컬 관제 API 키를 입력하세요.";
  }

  async function load() {
    const identity = context.state.data.identity;
    if (context.state.page !== "portal-activity") return;
    if (!identity) {
      studio.reset();
      tbody.replaceChildren();
      notice.textContent = "연결 및 인증에서 로컬 관제 API 키를 입력하세요.";
      return;
    }
    if (running) running.abort();
    const marker = new AbortController();
    running = marker;
    const epoch = context.state.epoch;
    const search = applied ? "?" + new URLSearchParams({request_id: applied}) : "";
    if (!tbody.children.length) notice.textContent = "업무 포털 기록을 조회하고 있습니다.";
    try {
      const data = await context.request("/dashboard/portal-activity" + search, {
        signal: marker.signal, timeoutMs: 5000
      });
      if (marker.signal.aborted || context.state.epoch !== epoch || context.state.page !== "portal-activity") return;
      if (!Array.isArray(data.records)) throw new Error("Invalid portal activity response");
      link.hidden = false;
      checkedEpoch = epoch;
      if (!applied) arrivals.observe(data.records);
      if (!applied) studio.show(data.studio);
      tbody.replaceChildren();
      for (const item of data.records) {
        const row = document.createElement("tr");
        const condition = context.node("span", outcomes[item.outcome] || item.outcome,
          refusals.has(item.outcome) ? "badge red" :
            ["pending", "already_pending"].includes(item.outcome) ? "badge amber" :
            ["allowed", "approved", "account_restored"].includes(item.outcome) ? "badge teal" : "badge neutral");
        const cell = document.createElement("td");
        cell.append(condition);
        if (item.action === "download" && refusals.has(item.outcome)) {
          cell.append(context.node("span", "접근 거부", "access-refusal"));
        }
        const target = item.document_id ? "문서 #" + item.document_id
          : item.subject_id ? "계정 #" + item.subject_id : "—";
        row.append(context.node("td", actions[item.action] || item.action),
          context.node("td", target),
          cell,
          context.node("td", item.request_id, "mono"),
          context.node("td", item.recorded_at));
        if (!applied) arrivals.mark(row, item);
        tbody.append(row);
      }
      notice.textContent = data.records.length
        ? data.records.length + "건의 포털 집행 기록"
        : "조회 조건과 일치하는 포털 기록이 없습니다.";
    } catch (error) {
      if (marker.signal.aborted || context.state.epoch !== epoch || context.state.page !== "portal-activity") return;
      tbody.replaceChildren();
      studio.reset();
      if (error.status === 401 || error.status === 403) {
        link.hidden = true;
        notice.textContent = "업무 포털 기록을 읽을 수 있는 운영자 인증이 필요합니다.";
      } else if (error.status === 404) {
        link.hidden = true;
        notice.textContent = "이 관제 환경에는 업무 포털이 연결되어 있지 않습니다.";
      } else {
        notice.textContent = "업무 포털 기록을 확인할 수 없습니다. 서비스 상태를 확인하고 다시 조회하세요.";
      }
    } finally {
      if (running === marker) running = null;
    }
  }

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    applied = input.value.trim().toLowerCase();
    if (applied) studio.reset();
    tbody.replaceChildren();
    load();
  });

  async function sync() {
    if (running) return;
    if (context.state.page === "portal-activity") {
      await load();
      return;
    }
    const epoch = context.state.epoch;
    if (!context.state.data.identity || checkedEpoch === epoch) return;
    checkedEpoch = epoch;
    try {
      const data = await context.request("/dashboard/portal-activity?request_id=" + "0".repeat(32), {
        timeoutMs: 5000
      });
      if (context.state.epoch === epoch && Array.isArray(data.records)) link.hidden = false;
    } catch (error) {
      if (context.state.epoch === epoch && ![401, 403, 404].includes(error.status)) {
        checkedEpoch = undefined;
      }
    }
  }

  studio.connect(load);
  setInterval(() => {
    if (!running && !applied && !document.hidden && document.getElementById("autoRefresh").checked &&
        context.state.page === "portal-activity" && studio.visible()) sync();
  }, 2000);

  window.dashboardPortalActivity = {sync, reset};
  sync();
})();
