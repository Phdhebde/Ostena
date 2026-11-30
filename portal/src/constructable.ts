// xterm.js under the CSP (ADR-0020, § 5). Its DOM renderer creates <style>
// elements and fills them through textContent, which `style-src 'self'`
// refuses. While `run` executes (term.open() only), document.createElement
// ("style") returns an inert <template> whose textContent feeds a
// constructed style sheet, adopted by the document, which the CSP allows.
// The template keeps feeding its sheet afterwards (theme or size changes),
// and removing it drops the sheet. No inline <style> reaches the DOM.

type Create = Document["createElement"];

/** Runs `run` with the constructed-style shim in place. */
export function withConstructableStyles<T>(run: () => T): T {
  const doc = document;
  const own = Object.prototype.hasOwnProperty.call(doc, "createElement");
  const original: Create = doc.createElement;
  const shim = function (this: Document, tag: string, options?: ElementCreationOptions) {
    if (tag.toLowerCase() !== "style") {
      return original.call(this, tag, options);
    }
    const holder = original.call(this, "template");
    const sheet = new CSSStyleSheet();
    let text = "";
    Object.defineProperty(holder, "textContent", {
      configurable: true,
      get: () => text,
      set: (value: string | null) => {
        text = value ?? "";
        sheet.replaceSync(text);
      },
    });
    const remove = holder.remove.bind(holder);
    holder.remove = () => {
      doc.adoptedStyleSheets = doc.adoptedStyleSheets.filter((s) => s !== sheet);
      remove();
    };
    doc.adoptedStyleSheets = [...doc.adoptedStyleSheets, sheet];
    return holder;
  };
  doc.createElement = shim as unknown as Create;
  try {
    return run();
  } finally {
    if (own) {
      doc.createElement = original;
    } else {
      Reflect.deleteProperty(doc, "createElement");
    }
  }
}
