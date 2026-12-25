/* Shared helpers for every page. Owner: Member 4. No frameworks, no innerHTML with data. */
(function () {
  "use strict";
 
  // When the page is opened with VS Code Live Server (port 5500) the API is on port 8000.
  const devPorts = ["5500", "5501"];
  const API_BASE = window.SCAMSHIELD_API_BASE ||
    (devPorts.includes(location.port) ? "http://127.0.0.1:8000" : "");
 
  class ApiError extends Error {
    constructor(message, status, details, retryAfter) {
      super(message);
      this.status = status || 0;
      this.details = details || [];
      this.retryAfter = retryAfter || null;
    }
  }
 
  async function request(path, options) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 45000);
    try {
      const response = await fetch(API_BASE + path, { ...options, signal: controller.signal });
      let data = null;
      try { data = await response.json(); } catch (e) { /* non-JSON body */ }
      if (!response.ok) {
        const err = data && data.error ? data.error : {};
        const retry = response.headers.get("Retry-After");
        throw new ApiError(err.message || "The server returned an error (" + response.status + ").",
          response.status, err.details, retry ? Number(retry) : null);
      }
      return data;
    } catch (error) {
      if (error instanceof ApiError) throw error;
      if (error.name === "AbortError") {
        throw new ApiError("The scan took too long. Please try again.", 0);
      }
      throw new ApiError("Cannot reach the ScamShield server. Check your connection and try again.", 0);
    } finally {
      clearTimeout(timer);
    }
  }
 
  const api = {
    get: (path) => request(path),
    post: (path, body) => request(path, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    }),
  };
 
  /* Tiny DOM builder: text always goes through textContent, so user data cannot inject HTML. */
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    Object.entries(props || {}).forEach(([key, value]) => {
      if (value === null || value === undefined) return;
      if (key === "text") node.textContent = value;
      else if (key === "class") node.className = value;
      else if (key === "style") node.setAttribute("style", value);
      else node.setAttribute(key, value);
    });
    children.flat().forEach((child) => {
      if (child === null || child === undefined || child === false) return;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    });
    return node;
  }
 
  const RISK = {
    LOW: { label: "Low risk", cls: "low",
      note: "No strong warning signs were found. This is not a guarantee of safety." },
    SUSPICIOUS: { label: "Suspicious", cls: "suspicious",
      note: "Several warning signs were found. Do not trust it until you verify it." },
    HIGH: { label: "High risk", cls: "high",
      note: "Strong warning signs were found. Do not click, reply or share any details." },
    INCONCLUSIVE: { label: "Inconclusive", cls: "inconclusive",
      note: "The analysis could not be completed, so no reliable conclusion is possible. Be careful." },
  };
  const REPUTATION_TEXT = {
    malicious: "Reported as malicious",
    suspicious: "Flagged by some security engines",
    no_threat_found: "No matching threat record (this is not proof of safety)",
    unavailable: "Check unavailable",
    not_checked: "No link to check",
  };
 
  function formatDate(iso) {
    const date = new Date(iso);
    return isNaN(date) ? "" : date.toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  }
 
  function riskBadge(level) {
    const info = RISK[level] || RISK.INCONCLUSIVE;
    return el("span", { class: "badge " + info.cls, text: info.label });
  }
 
  function markActiveNav() {
    const page = location.pathname.split("/").pop() || "index.html";
    document.querySelectorAll(".nav-links a").forEach((link) => {
      const target = link.getAttribute("href");
      if (target === page || (page === "" && target === "index.html")) {
        link.setAttribute("aria-current", "page");
      }
    });
  }
  document.addEventListener("DOMContentLoaded", markActiveNav);
 
  window.ScamShield = { api, el, RISK, REPUTATION_TEXT, formatDate, riskBadge, ApiError };
})();
