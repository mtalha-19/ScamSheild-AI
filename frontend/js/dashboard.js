/* Dashboard page logic. Owner: Member 4. */
(function () {
  "use strict";
  const { api, el, formatDate, riskBadge } = window.ScamShield;
  const $ = (id) => document.getElementById(id);
  const COLORS = { high: "#ff5c6c", suspicious: "#ffb84d", low: "#3ddc97", inconclusive: "#8fa3c8" };
  let levelChart = null, typeChart = null;
 
  function setStats(d) {
    $("stat-total").textContent = d.total_scans;
    $("stat-high").textContent = d.high_risk;
    $("stat-suspicious").textContent = d.suspicious;
    $("stat-low").textContent = d.low_risk;
    $("stat-inconclusive").textContent = d.inconclusive;
  }
 
  function drawCharts(d) {
    const note = $("chart-note");
    if (typeof Chart === "undefined") {
      note.textContent = "Charts could not be loaded (check your internet connection). The numbers above are still correct.";
      note.classList.remove("hidden");
      return;
    }
    note.classList.add("hidden");
    const text = getComputedStyle(document.body).color;
    Chart.defaults.color = text;
    if (levelChart) levelChart.destroy();
    if (typeChart) typeChart.destroy();
    levelChart = new Chart($("chart-levels"), {
      type: "doughnut",
      data: { labels: ["High risk", "Suspicious", "Low risk", "Inconclusive"],
        datasets: [{ data: [d.high_risk, d.suspicious, d.low_risk, d.inconclusive],
          backgroundColor: [COLORS.high, COLORS.suspicious, COLORS.low, COLORS.inconclusive], borderWidth: 0 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom" } } },
    });
    typeChart = new Chart($("chart-types"), {
      type: "bar",
      data: { labels: ["Links", "Messages"],
        datasets: [{ label: "Scans", data: [d.url_scans, d.message_scans], backgroundColor: ["#35d4e6", "#7c8cff"] }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } },
    });
  }
 
  function drawTable(history) {
    const body = $("history-body");
    body.replaceChildren();
    $("history-count").textContent = history.total + " scan" + (history.total === 1 ? "" : "s") + " in total";
    if (!history.items.length) {
      body.append(el("tr", {}, el("td", { colspan: "5", class: "empty",
        text: "No scans yet. Go to the Scanner and check a link or message." })));
      return;
    }
    history.items.forEach((item) => body.append(el("tr", {},
      el("td", { text: "#" + item.scan_id }),
      el("td", { text: item.scan_type === "url" ? "Link" : "Message" }),
      el("td", { class: "summary", text: item.input_summary }),
      el("td", {}, riskBadge(item.risk_level), item.status === "partial" ? el("div", { class: "meta", text: "partial" }) : null),
      el("td", { text: formatDate(item.created_at) }))));
  }
 
  async function load() {
    $("dash-error").classList.add("hidden");
    $("dash-loading").classList.remove("hidden");
    try {
      const limit = $("limit").value;
      const [stats, history] = await Promise.all([
        api.get("/api/dashboard"), api.get("/api/history?limit=" + encodeURIComponent(limit))]);
      setStats(stats); drawCharts(stats); drawTable(history);
    } catch (error) {
      $("dash-error-text").textContent = error.message;
      $("dash-error").classList.remove("hidden");
    } finally {
      $("dash-loading").classList.add("hidden");
    }
  }
 
  $("refresh").addEventListener("click", load);
  $("retry").addEventListener("click", load);
  $("limit").addEventListener("change", load);
  load();
})();
