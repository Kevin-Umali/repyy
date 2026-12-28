import { defineConfig } from "astro/config";
import { decodeHTMLStrict } from "entities";
import { promises as fs } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

async function htmlFiles(directory) {
  const entries = await fs.readdir(directory, { withFileTypes: true });
  const nested = await Promise.all(
    entries.map((entry) => {
      const item = path.join(directory, entry.name);
      return entry.isDirectory() ? htmlFiles(item) : entry.name.endsWith(".html") ? [item] : [];
    }),
  );
  return nested.flat();
}

function textContent(markup) {
  const text = markup
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&(?:ldquo|rdquo);/g, '"')
    .replace(/&rsquo;/g, "'");
  return decodeHTMLStrict(text).replace(/\s+/g, " ").trim();
}

function searchIndex() {
  return {
    name: "repyy-search-index",
    hooks: {
      "astro:build:done": async ({ dir }) => {
        const output = new URL(dir);
        const outputPath = fileURLToPath(output);
        const files = await htmlFiles(outputPath);
        const index = [];
        for (const file of files) {
          if (file.includes(`${path.sep}demo${path.sep}sample${path.sep}`)) continue;
          const html = await fs.readFile(file, "utf8");
          if (!html.includes("docs-searchable")) continue;
          const route = `/${path.relative(outputPath, path.dirname(file)).split(path.sep).filter(Boolean).join("/")}/`;
          const pageTitle = textContent(html.match(/<title>([\s\S]*?)<\/title>/i)?.[1] || route);
          const sections = html.matchAll(/<section\b([^>]*\bdocs-searchable\b[^>]*)>([\s\S]*?)<\/section>/gi);
          for (const section of sections) {
            const id = section[1].match(/\bid="([^"]+)"/)?.[1];
            if (!id) continue;
            const title = textContent(section[2].match(/<h[12][^>]*>([\s\S]*?)<\/h[12]>/i)?.[1] || id);
            const terms = textContent(section[1].match(/\bdata-search="([^"]*)"/)?.[1] ?? "");
            const body = textContent(section[2]);
            // Keep exact flags searchable even when the reference extends past the excerpt.
            const flags = new Set(body.match(/--[a-z][a-z0-9-]*/g));
            const keywords = [terms, ...flags].join(" ").trim();
            index.push({ route, pageTitle, id, title, keywords, text: body.slice(0, 1200) });
          }
        }
        index.sort((a, b) => a.route.localeCompare(b.route) || a.id.localeCompare(b.id));
        await fs.writeFile(new URL("search-index.json", output), `${JSON.stringify(index)}\n`);
      },
    },
  };
}

export default defineConfig({
  output: "static",
  trailingSlash: "always",
  build: { format: "directory" },
  // Astro 7 defaults to JSX whitespace rules, which drop the space in prose wrapped before a link
  // ("See the\n<a>" renders "See the<a>"). Lossless compression keeps that space.
  compressHTML: true,
  markdown: { syntaxHighlight: false },
  security: {
    csp: {
      directives: ["default-src 'self'", "object-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-src 'none'"],
      styleDirective: {
        resources: [
          { resource: "'self'", kind: "element" },
          { resource: "'unsafe-inline'", kind: "attribute" },
        ],
      },
    },
  },
  integrations: [searchIndex()],
});
