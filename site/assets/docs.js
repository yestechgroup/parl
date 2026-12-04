import { marked } from "./vendor/marked.esm.js";
import { REPO, initTheme, esc } from "./common.js";

const DOCS = {
  findings: "Findings",
  methodology: "Methodology",
  "cedar-pg": "cedar-pg",
  "capability-matrix": "Capabilities",
  "security-model": "Security model",
  architecture: "Architecture",
};

initTheme();
const name = new URLSearchParams(location.search).get("d") || "findings";
const nav = document.getElementById("docnav");
nav.innerHTML = Object.entries(DOCS)
  .map(([k, v]) => `<a href="docs.html?d=${k}"${k === name ? ' class="active" aria-current="page"' : ""}>${esc(v)}</a>`)
  .join("");

const el = document.getElementById("doc");
if (!(name in DOCS)) {
  el.innerHTML = `<h1>Not found</h1><p>No document named <code>${esc(name)}</code>.</p>`;
} else {
  fetch(`docs/${name}.md`)
    .then(r => (r.ok ? r.text() : Promise.reject(new Error(r.status))))
    .then(md => {
      el.innerHTML = marked.parse(md, { gfm: true });
      document.title = `${el.querySelector("h1")?.textContent || DOCS[name]} — PostgreSQL Authorization Lab`;
      // Links between docs stay on the site; links into the repository go to GitHub.
      for (const a of el.querySelectorAll("a[href]")) {
        const href = a.getAttribute("href");
        if (/^[a-z]+:|^#/.test(href)) continue;
        const [path, hash] = href.split("#");
        const doc = path.match(/^(?:\.\/)?([\w-]+)\.md$/);
        if (doc && doc[1] in DOCS) {
          a.href = `docs.html?d=${doc[1]}${hash ? "#" + hash : ""}`;
        } else {
          const resolved = new URL(path, `${REPO}/blob/main/docs/`).href;
          a.href = resolved + (hash ? "#" + hash : "");
        }
      }
      for (const h of el.querySelectorAll("h2, h3")) {
        h.id ||= h.textContent.toLowerCase().trim().replace(/[^\w]+/g, "-").replace(/^-|-$/g, "");
      }
      if (location.hash) document.getElementById(location.hash.slice(1))?.scrollIntoView();
    })
    .catch(() => {
      el.innerHTML = `<h1>${esc(DOCS[name])}</h1><p class="muted">Could not load this document. Read it on <a href="${REPO}/blob/main/docs/${esc(name)}.md">GitHub</a>.</p>`;
    });
}
