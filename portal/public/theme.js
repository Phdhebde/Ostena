// Applies the theme and the language chosen by the user before the first
// paint; without a choice, prefers-color-scheme and the browser decide
// (ADR-0020, § 5). External and blocking: the CSP allows no inline script.
(function () {
  var theme = null;
  var lang = null;
  try {
    theme = window.localStorage.getItem("ostena.theme");
    lang = window.localStorage.getItem("ostena.lang");
  } catch (e) {
    theme = null;
    lang = null;
  }
  if (theme === "light" || theme === "dark") {
    document.documentElement.setAttribute("data-theme", theme);
  }
  if (lang === "fr" || lang === "en") {
    document.documentElement.setAttribute("lang", lang);
  }
})();
