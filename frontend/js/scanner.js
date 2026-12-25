/* Scanner page logic. Owner: Member 4. */
(function () {
  "use strict";
  const { api, el, RISK, REPUTATION_TEXT, formatDate, riskBadge } = window.ScamShield;
  const MAX_URL = 2048, MAX_MESSAGE = 5000;
  const $ = (id) => document.getElementById(id);
 
  const tabs = { url: $("tab-url"), message: $("tab-message") };
  const panels = { url: $("panel-url"), message: $("panel-message") };
  const errorBox = $("error-box"), loading = $("loading"), resultBox = $("result");
  let busy = false;
 
  function selectTab(name) {
    Object.keys(tabs).forEach((key) => {
      const active = key === name;
      tabs[key].setAttribute("aria-selected", String(active));
      tabs[key].tabIndex = active ? 0 : -1;
      panels[key].classList.toggle("hidden", !active);
    });
    showError("");
  }
  Object.keys(tabs).forEach((key) => tabs[key].addEventListener("click", () => selectTab(key)));
  [tabs.url, tabs.message].forEach((tab) => tab.addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      const next = tab === tabs.url ? "message" : "url";
      selectTab(next); tabs[next].focus();
    }
  }));
 
  function showError(text) {
    errorBox.textContent = text;
    errorBox.classList.toggle("hidden", !text);
  }
  function setBusy(state) {
    busy = state;
    document.querySelectorAll("button[data-scan]").forEach((b) => { b.disabled = state; });
    loading.classList.toggle("hidden", !state);
  }
  function friendlyError(error) {
    if (error.status === 422 && error.details.length) return error.details.map((d) => d.message).join(" ");
    if (error.status === 429) {
      return "You are scanning too fast. Please wait " + (error.retryAfter || 30) + " seconds and try again.";
    }
    return error.message;
  }
 
  async function submit(path, body) {
    if (busy) return;
    showError(""); resultBox.classList.add("hidden"); setBusy(true);
    try {
      const data = await api.post(path, body);
      renderResult(data);
      loadRecent();
    } catch (error) {
      showError(friendlyError(error));
    } finally {
      setBusy(false);
    }
  }
 
  // ----- URL form
  $("url-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const value = $("url-input").value.trim();
    if (!value) return showError("Please paste a link to check.");
    if (/\s/.test(value)) return showError("A link cannot contain spaces. Paste only the link itself.");
    if (value.length > MAX_URL) return showError("That link is too long (maximum " + MAX_URL + " characters).");
    submit("/api/scan/url", { url: value });
  });
 
  // ----- Message form
  const messageInput = $("message-input"), counter = $("message-counter");
  function updateCounter() {
    const n = messageInput.value.length;
    counter.textContent = n + " / " + MAX_MESSAGE;
    counter.classList.toggle("over", n > MAX_MESSAGE);
  }
  messageInput.addEventListener("input", updateCounter);
  updateCounter();
  $("message-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const value = messageInput.value.trim();
    if (!value) return showError("Please paste the message you want to check.");
    if (value.length > MAX_MESSAGE) return showError("That message is too long (maximum " + MAX_MESSAGE + " characters).");
    submit("/api/scan/message", { content: value, language: $("language").value });
  });
 
  // ----- Results
  function renderResult(data) {
    const info = RISK[data.risk_level] || RISK.INCONCLUSIVE;
    resultBox.replaceChildren();
 
    const gauge = el("div", { class: "gauge", role: "img",
      "aria-label": "Risk score " + data.risk_score + " out of 100",
      style: "--pct:" + Number(data.risk_score) + ";--col:var(--" + (info.cls === "suspicious" ? "susp" :
        info.cls === "inconclusive" ? "inc" : info.cls) + ")" },
      el("div", { class: "gauge-inner" }, el("div", {},
        el("div", { class: "gauge-score", text: String(data.risk_score) }),
        el("div", { class: "gauge-sub", text: "out of 100" }))));
 
    const head = el("div", { class: "result-head" }, gauge, el("div", {},
      el("h2", { id: "result-title", tabindex: "-1", text: "Scan result" }),
      riskBadge(data.risk_level),
      el("p", { text: info.note }),
      data.status === "partial" ? el("p", { class: "meta",
        text: "Some checks could not run, so this result is incomplete." }) : null,
      el("p", { class: "meta", text: (data.scan_type === "url" ? "Link: " : "Scanned: ") + data.input_summary })));
 
    const indicators = el("div", { class: "card" }, el("h3", { text: "Warning signs found" }),
      data.indicators.length
        ? el("div", { class: "stack" }, data.indicators.map((i) => el("div", { class: "indicator sev-" + i.severity },
          el("div", { class: "indicator-top" }, el("span", { class: "sev " + i.severity, text: i.severity }),
            el("span", { text: i.name })),
          el("div", { class: "muted", text: i.description }))))
        : el("p", { class: "muted", text: "No specific warning signs were detected." }));
 
    const rep = data.reputation || {};
    const reputation = el("div", { class: "card" }, el("h3", { text: "Reputation check" }),
      el("div", { class: "kv" },
        el("strong", { text: "Source" }), el("span", { text: rep.provider || "none" }),
        el("strong", { text: "Result" }), el("span", { text: REPUTATION_TEXT[rep.status] || "Unknown" }),
        rep.malicious_count !== null && rep.malicious_count !== undefined ? el("strong", { text: "Engines flagging" }) : null,
        rep.malicious_count !== null && rep.malicious_count !== undefined ? el("span", { text: String(rep.malicious_count) }) : null),
      rep.detail ? el("p", { class: "meta", text: rep.detail }) : null);
 
    const explanation = el("div", { class: "card" }, el("h3", { text: "What this means" }),
      el("p", { text: data.explanation }),
      el("p", { class: "meta", text: data.ai_used ? "Explanation written with AI help from the findings above."
        : "Standard explanation based on the findings above." }));
 
    const recs = el("div", { class: "card" }, el("h3", { text: "What you should do" }),
      el("ul", { class: "recs" }, data.recommendations.map((r) => el("li", { text: r }))));
 
    const actions = el("div", { class: "btn-row" },
      el("button", { class: "btn secondary", type: "button", text: "Copy summary", id: "copy-btn" }),
      el("button", { class: "btn secondary", type: "button", text: "Scan something else", id: "again-btn" }));
 
    resultBox.append(el("div", { class: "card" }, head), el("div", { class: "grid", style: "margin-top:1rem" },
      indicators, reputation, explanation, recs),
      el("p", { class: "disclaimer", style: "margin-top:1rem",
        text: "ScamShield AI gives a risk estimate, not a guarantee. A low score does not prove that a link or message is safe." }),
      actions,
      el("p", { class: "meta", text: "Scan #" + data.scan_id + " \u2022 " + formatDate(data.created_at) }));
    resultBox.classList.remove("hidden");
    $("result-title").focus();
 
    $("copy-btn").addEventListener("click", async () => {
      const text = "ScamShield AI: " + info.label + " (" + data.risk_score + "/100). " + data.explanation;
      try { await navigator.clipboard.writeText(text); $("copy-btn").textContent = "Copied"; }
      catch (e) { $("copy-btn").textContent = "Copy not available"; }
    });
    $("again-btn").addEventListener("click", () => {
      resultBox.classList.add("hidden");
      window.scrollTo({ top: 0, behavior: "smooth" });
      ($("panel-url").classList.contains("hidden") ? messageInput : $("url-input")).focus();
    });
  }
 
  // ----- Recent scans
  async function loadRecent() {
    const holder = $("recent-body");
    try {
      const data = await api.get("/api/history?limit=5");
      holder.replaceChildren();
      if (!data.items.length) {
        holder.append(el("tr", {}, el("td", { colspan: "4", class: "empty", text: "No scans yet." })));
        return;
      }
      data.items.forEach((item) => holder.append(el("tr", {},
        el("td", { text: item.scan_type === "url" ? "Link" : "Message" }),
        el("td", { class: "summary", text: item.input_summary }),
        el("td", {}, riskBadge(item.risk_level)),
        el("td", { text: formatDate(item.created_at) }))));
    } catch (error) {
      holder.replaceChildren(el("tr", {}, el("td", { colspan: "4", class: "empty",
        text: "Recent scans could not be loaded." })));
    }
  }
  loadRecent();
})();
