// The scripts of the pages exist once, with their few words in both languages.
export const english = document.documentElement.lang === "en";
export const tr = (fr, en) => (english ? en : fr);
