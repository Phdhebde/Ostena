// Where the sign-in to Entra ID comes back (ADR-0049, section 3): what the
// provider wrote after the # goes to the pages of the portal open in this
// browser, and is taken out of the address. External: the CSP allows no
// inline script.
(function () {
  var answer = window.location.hash.slice(1);
  window.history.replaceState(null, "", window.location.pathname);
  var root = document.documentElement;
  var chosen = null;
  try {
    chosen = window.localStorage.getItem("ostena.lang");
  } catch (e) {
    chosen = null;
  }
  if (chosen !== "fr" && chosen !== "en") {
    root.lang = /^fr/i.test(navigator.language) ? "fr" : "en";
  }
  var fields = new URLSearchParams(answer);
  var texts =
    fields.has("state") && fields.has("code")
      ? ["Vous êtes connecté. Vous pouvez fermer cette fenêtre.", "You are signed in. You can close this window."]
      : ["La connexion n'a pas abouti. Revenez au portail.", "The sign-in did not succeed. Go back to the portal."];
  var text = texts[root.lang === "fr" ? 0 : 1];
  document.title = text + " · Ostena";
  document.getElementById("message").textContent = text;
  if (!fields.has("state")) {
    return;
  }
  var channel = new BroadcastChannel("ostena.signin");
  channel.postMessage(answer);
  if (fields.has("code")) {
    // Refused by some browsers: the text says what to do.
    window.setTimeout(function () {
      window.close();
    }, 500);
  }
})();
