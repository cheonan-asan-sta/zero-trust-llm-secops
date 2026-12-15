(() => {
  "use strict";
  const context = window.dashboardContext;
  const el = name => document.getElementById("studio" + name);
  const panel = el("");
  const trigger = el("Trigger");
  const ask = el("Ask");
  const words = (tag, text) => context.node(tag, text);
  let refresh, selection, busy, reviewed, previous, armed, denied;
  // Only the four confirmed journal entries drive the event rail.
  const symbols = [
    "M6 4H4v17h16V4h-2M8 3h8v4H8zM8 14l3 3 5-6",
    "M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5",
    "M3 18 11 4q1-2 2 0l8 14q1 2-1 2H4q-2 0-1-2zM12 10v4m0 2.7v.3",
    "M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 4v3"
  ];
  function stepIcon(index) {
    const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    icon.setAttribute("viewBox", "0 0 24 24");
    icon.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(icon.namespaceURI, "path");
    path.setAttribute("d", symbols[index]);
    icon.append(path);
    return icon;
  }

  const compare = el("Compare");
  const match = el("Match");
  const focus = el("Focus");

  function toggleFocus(on) {
    document.body.classList.toggle("studio-only", on);
    focus.setAttribute("aria-pressed", String(on));
    focus.textContent = on ? "전체 관제로 돌아가기" : "집중 보기";
  }

  focus.addEventListener("click", () => {
    toggleFocus(focus.getAttribute("aria-pressed") !== "true");
    panel.scrollIntoView({block: "start"});
  });
  window.addEventListener("hashchange", () => toggleFocus(false));
  document.addEventListener("keydown", event => {
    if (event.key === "Escape") toggleFocus(false);
  });

  function clearMatch() {
    match.textContent = "";
    delete match.dataset.result;
  }

  function clearComparison() {
    denied = null;
    compare.hidden = true;
    compare.reset();
    clearMatch();
  }

  el("Reference").addEventListener("input", clearMatch);
  compare.addEventListener("submit", event => {
    event.preventDefault();
    if (!denied || compare.hidden || !selection) return;
    const same = el("Reference").value.toLowerCase() === denied;
    match.dataset.result = same ? "same" : "other";
    match.textContent = same
      ? "32자리 일치 · 직원이 받은 거부 응답과 관제에 기록된 첫 거부 요청이 같습니다."
      : "불일치 · 이번 승인에서 처음 거부된 요청의 ID를 확인하세요.";
  });

  function reset() {
    toggleFocus(false);
    clearComparison();
    for (const details of panel.querySelectorAll("details")) details.open = false;
    panel.hidden = true;
    delete panel.dataset.phase;
    selection = busy = reviewed = previous = armed = null;
    for (const id of ["Steps", "Title", "Hint", "Message", "Review", "Policy", "Verdict", "Sync"]) {
      el(id).replaceChildren();
    }
    trigger.hidden = ask.hidden = true;
  }

  function show(data) {
    if (!data) return reset();
    const item = data.current;
    panel.hidden = false;
    el("Sync").textContent = "최근 확인 " + new Date().toLocaleTimeString("ko-KR", {hour12: false});
    const snapshot = JSON.stringify(data);
    if (snapshot === previous) return;
    previous = snapshot;
    if (selection !== item?.grant_ref) {
      clearComparison();
      for (const detail of panel.querySelectorAll("details")) detail.open = false;
      selection = item?.grant_ref;
      busy = reviewed = armed = null;
      el("Message").textContent = el("Review").textContent = "";
      el("Review").hidden = true;
    }
    if (denied !== item?.denied_ref) {
      clearComparison();
      denied = item?.denied_ref;
      compare.hidden = !denied;
    }
    const policy = item?.policy;
    const phase = !item ? 0 : item.denied_ref ? 4 : item.risk_ref ? 3 : item.allowed_ref ? 2 : 1;
    const ended = item && !item.active && !item.risk_ref;
    const titles = ["승인 대기", "문서 열람 승인", "첫 다운로드 허용", "열람 권한 자동 회수", "재요청 거부 · 파일 미전송"];
    const hints = [
      "업무 포털에서 직원이 제한 문서 열람을 신청하고 운영자가 승인하면 추적을 시작합니다.",
      "승인받은 직원이 포털에서 이 문서를 다운로드하세요.",
      "승인된 직원이 문서를 받았습니다. 이후 기기 상태가 바뀌면 열람 권한을 다시 판단합니다.",
      "기기 침해 신호가 들어와 기존 허가를 무효화했습니다. 다음 문서 요청을 기다립니다.",
      "포털이 다음 요청에서 회수된 권한을 확인했습니다. 다시 열람하려면 새 승인이 필요합니다."
    ];
    const next = ended ? "ended" : String(phase);
    const changed = panel.dataset.phase !== next;
    panel.dataset.phase = next;
    if (changed && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      panel.querySelector(".studio-case").animate(
        [{opacity: 0.65, transform: "translateY(4px)"}, {opacity: 1, transform: "none"}],
        {duration: 250, easing: "ease-out"}
      );
    }
    el("Title").replaceChildren(words("span", item ? item.title : "최근 승인 기록"));
    if (item) el("Title").append(words("small", item.employee + "  ·  문서 #" + item.document_id));
    el("Verdict").textContent = ended ? "승인 종료" : titles[phase];
    el("Hint").textContent = ended ? "새 승인을 받아 시연을 다시 시작하세요." : hints[phase];
    trigger.hidden = phase !== 2 || ended;
    if (trigger.hidden) armed = null;
    trigger.disabled = Boolean(busy);
    trigger.textContent = armed ? "확인 · 모의 신호 전송" : "기기 위험 신호 보내기";
    const steps = [
      ["운영자 승인", item?.approved_at, item?.grant_ref],
      ["다운로드 허용", item?.allowed_at, item?.allowed_ref],
      ["위험 감지 · 회수", item?.risk_at, item?.risk_ref],
      ["재요청 거부", item?.denied_at, item?.denied_ref]
    ];
    el("Steps").replaceChildren(...steps.map(([label, time, ref], index) => {
      const row = document.createElement("li");
      if (ref) row.className = index < 2 ? "done" : "blocked";
      const copy = document.createElement("div");
      const marker = document.createElement("b");
      marker.append(stepIcon(index));
      copy.append(words("strong", label), words("span", ref ? time.slice(11) + "  ·  " + ref.slice(0, 8)
        : ended ? "종료" : "기록 대기"));
      if (ref && index === phase - 1) row.setAttribute("aria-current", "step");
      row.append(marker, copy);
      if (ref) row.title = ref;
      return row;
    }));
    const channel = data.channel;
    el("Channel").hidden = !channel;
    if (channel) {
      el("Protocol").textContent = channel.protocol.replace("TLSv", "TLS ") + "로 포털의 감사 기록을 조회했습니다.";
      el("ClientCert").textContent = "SHA-256   " + channel.client;
      el("ServerCert").textContent = "SHA-256   " + channel.server;
    }
    el("Evidence").hidden = !policy;
    el("Policy").hidden = !policy;
    if (policy) {
      el("Person").textContent = item.employee + " · " + item.title;
      el("Scope").textContent = "승인 번호 " + item.grant_ref.slice(0, 8) + "  ·  문서 #" + item.document_id + "  ·  읽기 권한";
      el("Before").textContent = "정책 위험 점수 " + policy.initial_score + " / 100";
      el("After").textContent = "정책 위험 점수 " + policy.risk_score + " / 100";
      el("Cause").textContent = policy.reasons.includes("DEVICE_COMPROMISED")
        ? "기기 상태가 바뀌어 같은 직원의 기존 열람 허가가 효력을 잃었습니다."
        : policy.reasons.join(", ");
      el("Policy").replaceChildren(...[
        ["접근 범위", "승인 문서 한 건"],
        ["기기 상태", policy.reasons.includes("DEVICE_COMPROMISED") ? "정상 → 침해 신호" : policy.reasons.join(", ")],
        ["정책 판단", policy.before === "ALLOW" && policy.after === "DENY" ? "허용 → 거부" : policy.after],
        ["기존 허가", policy.previous_grant_denied ? "회수 · 사용 불가" : "확인 필요"]
      ].map(([name, value]) => {
        const line = document.createElement("div");
        line.append(words("span", name), words("strong", value));
        return line;
      }));
      el("Policy").title = policy.version + " · " + policy.reasons.join(" / ");
    }
    ask.hidden = !policy || !data.advisory || reviewed === selection;
    ask.disabled = Boolean(busy);
  }

  async function submit(mode) {
    if (busy || !selection || context.state.page !== "portal-activity") return;
    const operation = {};
    busy = operation;
    const ref = selection;
    const active = () => busy === operation && selection === ref;
    const ai = mode === "advisory";
    if (ai) reviewed = ref;
    ask.disabled = trigger.disabled = true;
    el("Message").textContent = ai ? "OpenAI가 모의 기기 신호를 분석하고 있습니다." : "정책과 기존 허가를 다시 확인하고 있습니다.";
    try {
      const result = await context.request("/dashboard/portal-activity/" + mode, {
        body: {grant_ref: ref}, operation: true, timeoutMs: ai ? 26000 : 9000
      });
      if (!active()) return;
      el("Message").textContent = "";
      if (ai) {
        const review = result.assessment;
        el("Review").hidden = false;
        el("Review").replaceChildren(
          words("h3", result.model + " · 실시간 분석 의견 · 모의 기기 신호 " + result.risk_ref.slice(0, 8)),
          words("strong", "위험도 " + review.risk_score + " / 100  ·  " + review.risk_level),
          words("p", review.rationale),
          words("p", "권고 조치  " + review.recommended_action + " · 권한 회수는 정책 엔진이 처리했습니다.")
        );
      }
    } catch (error) {
      if (active()) el("Message").textContent = ai ? "분석 결과를 받지 못했습니다. 권한 상태는 유지됩니다."
        : error.status === 409 ? "승인 상태가 바뀌었습니다. 최신 기록을 확인하세요."
        : "처리 결과를 확인할 수 없습니다. 포털 기록을 다시 확인하세요.";
    } finally {
      if (active()) {
        armed = busy = previous = null;
        await refresh();
      }
    }
  }

  trigger.addEventListener("click", () => {
    if (armed === selection) return submit("device-risk");
    armed = selection;
    trigger.textContent = "확인 · 모의 신호 전송";
    el("Message").textContent = "이 기기의 상태를 정상에서 침해로 바꿉니다. 정책에 따라 문서 권한이 회수될 수 있습니다.";
  });
  ask.addEventListener("click", () => submit("advisory"));
  window.serimStudio = {connect: fn => { refresh = fn; }, reset, show, visible: () => !panel.hidden};
})();
