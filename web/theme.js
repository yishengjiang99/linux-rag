// Apply the saved theme before first paint to avoid a flash.
try {
  var t = localStorage.getItem("rag_theme");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
} catch (e) {}
