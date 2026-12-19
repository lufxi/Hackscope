(function () {
  const boxes = document.querySelectorAll(".cmp");
  const btn = document.getElementById("cmpBtn");
  if (!btn) return;
  function update() {
    const n = [...boxes].filter(b => b.checked).length;
    btn.disabled = n !== 2;
    boxes.forEach(b => { if (!b.checked) b.disabled = n >= 2; });
  }
  boxes.forEach(b => b.addEventListener("change", update));
  update();
})();
