// Apply the saved theme before first paint to avoid a flash. Kept as a file so the CSP can forbid inline scripts.
(function () {
  var t = localStorage.getItem("theme");
  if (t === "dark" || (!t && window.matchMedia("(prefers-color-scheme: dark)").matches)) document.documentElement.classList.add("dark");
})();
