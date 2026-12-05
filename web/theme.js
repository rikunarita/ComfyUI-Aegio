(() => {
  const root = document.documentElement;
  let saved = null;
  try {
    saved = localStorage.getItem("aegio-theme");
  } catch (_) {
    // Storage can be unavailable in hardened browser contexts.
  }
  const preferred = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  root.dataset.theme = saved === "light" || saved === "dark" ? saved : preferred;
})();
