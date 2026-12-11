// Bill splitter, written in JavaScript. Same contract as the Python apps:
// handle({ viewer, form: { field: [values] } }) returns HTML.

const escape = (text) =>
  String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function handle({ viewer, form }) {
  const total = form.total?.[0] ?? "";
  const names = form.names?.[0] ?? "";
  const people = names.split(",").map((n) => n.trim()).filter(Boolean);
  const cents = Math.round(Number(total) * 100);

  let result = "";
  if (cents > 0 && people.length) {
    // Split in whole cents and give the leftover cents to the first few people, so it adds up.
    const share = Math.floor(cents / people.length);
    const extra = cents % people.length;
    result =
      "<h2>Each person pays</h2>" +
      people.map((p, i) => `<p>${escape(p)}: $${((share + (i < extra ? 1 : 0)) / 100).toFixed(2)}</p>`).join("");
  }

  return `<h1>Split the bill</h1><p>Shared with ${escape(viewer)}.</p>
<form method=post>
<p><label>Total $ <input name=total inputmode=decimal value="${escape(total)}"></label></p>
<p><label>Names, separated by commas <input name=names value="${escape(names)}"></label></p>
<button>Split</button></form>${result}`;
}
