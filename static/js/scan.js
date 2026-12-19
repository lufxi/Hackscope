(function () {
  const el = document.getElementById("progress");
  if (!el) return;
  const bar = el.querySelector(".progress-bar");
  async function tick() {
    try {
      const r = await fetch(el.dataset.url, { headers: { Accept: "application/json" } });
      const d = await r.json();
      bar.style.width = Math.max(d.progress, 5) + "%";
      bar.textContent = d.progress + "%";
      if (d.status !== "running") return location.reload();
    } catch (e) { /* retry */ }
    setTimeout(tick, 2000);
  }
  tick();
})();
