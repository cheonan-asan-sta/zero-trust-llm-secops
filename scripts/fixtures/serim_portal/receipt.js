// The preview comes from the same attachment response as the saved file.
(() => {
  "use strict";
  const dialog = document.getElementById("receipt");
  if (!dialog || !dialog.showModal) return;
  const get = id => document.getElementById("receipt" + id);
  function clear() {
    for (const id of ["Text", "Id", "Verdict", "Size", "Doc"]) get(id).textContent = "";
  }
  dialog.addEventListener("close", clear);
  window.addEventListener("pagehide", () => { dialog.close(); clear(); });
  let reading = false;

  async function receive(event) {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (reading) return;
    const link = event.currentTarget;
    const url = new URL(link.href);
    const name = link.closest("li").querySelector(".doc-copy strong").textContent;
    reading = true;
    link.setAttribute("aria-busy", "true");
    clear();
    get("Doc").textContent = name + "  ·  문서 #" + url.searchParams.get("id");
    try {
      const reply = await fetch(url, {cache: "no-store", mode: "same-origin", redirect: "error"});
      get("Id").textContent = reply.headers.get("X-Request-ID") || "확인 불가";
      if (!reply.ok) {
        const page = new DOMParser().parseFromString(await reply.text(), "text/html");
        const reason = page.querySelector(".denial-reason");
        if (reply.status === 403 && reason) {
          dialog.dataset.state = "failed";
          get("Verdict").textContent = "문서 접근이 거부됐습니다";
          get("Text").textContent = reason.textContent + " 파일은 전송되지 않았습니다.";
          dialog.showModal();
          return;
        }
        throw new Error("Unavailable");
      }
      const disposition = reply.headers.get("Content-Disposition") || "";
      if (!disposition.startsWith("attachment;") || !disposition.endsWith("''dispatch-policy.txt")
          || !reply.headers.get("Content-Type")?.startsWith("text/plain")) throw new Error("Unexpected file");
      const data = await reply.blob();
      if (!data.size || data.size !== Number(reply.headers.get("Content-Length"))) throw new Error("Incomplete file");
      const text = await data.text();
      const save = document.createElement("a");
      save.download = "dispatch-policy.txt";
      save.href = URL.createObjectURL(data);
      save.click();
      setTimeout(() => URL.revokeObjectURL(save.href), 10000);
      dialog.dataset.state = "received";
      get("Verdict").textContent = "문서 수신 완료";
      get("Size").textContent = data.size + " 바이트";
      get("Text").textContent = text.trim();
      // Subsequent clicks go through the original server navigation.
      link.removeEventListener("click", receive);
      dialog.showModal();
    } catch {
      dialog.dataset.state = "failed";
      get("Verdict").textContent = "수신 결과를 확인할 수 없습니다";
      get("Text").textContent = "연결 상태와 로그인 상태를 확인한 뒤 다시 시도하세요.";
      dialog.showModal();
    } finally {
      link.removeAttribute("aria-busy");
      reading = false;
    }
  }

  document.querySelectorAll("a[data-receipt]").forEach(link => link.addEventListener("click", receive));
})();
