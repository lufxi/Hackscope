(async function () {
  const box = document.getElementById("charts");
  if (!box) return;
  let d;
  try {
    const r = await fetch(box.dataset.url, { headers: { Accept: "application/json" } });
    d = await r.json();
  } catch (e) {
    box.insertAdjacentHTML("afterbegin", '<div class="alert alert-warning">Charts could not be loaded.</div>');
    return;
  }
  const colors = { Critical: "#dc3545", High: "#e8590c", Medium: "#f0b429", Low: "#1098ad" };
  const keys = Object.keys(d.severity);
  new Chart(document.getElementById("sevChart"), {
    type: "doughnut",
    data: { labels: keys, datasets: [{ data: keys.map(k => d.severity[k]), backgroundColor: keys.map(k => colors[k]) }] },
    options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom" } } }
  });
  new Chart(document.getElementById("trendChart"), {
    type: "line",
    data: { labels: d.trend.labels, datasets: [{ label: "Risk score", data: d.trend.scores, borderColor: "#0b7285",
      backgroundColor: "rgba(11,114,133,.12)", fill: true, tension: .25 }] },
    options: { maintainAspectRatio: false, scales: { y: { min: 0, max: 100 } }, plugins: { legend: { display: false } } }
  });
  new Chart(document.getElementById("modChart"), {
    type: "bar",
    data: { labels: d.modules.labels, datasets: [{ label: "Findings", data: d.modules.values, backgroundColor: "#14213d" }] },
    options: { maintainAspectRatio: false, indexAxis: "y", plugins: { legend: { display: false } },
              scales: { x: { beginAtZero: true, ticks: { precision: 0 } } } }
  });
})();
