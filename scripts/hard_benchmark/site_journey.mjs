import { spawn } from "node:child_process";
import zlib from "node:zlib";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
const roots = process.argv.slice(2, 4);
const output = process.argv[4];
const warm = process.env.WARM === "1";
const trace = process.env.TRACE === "1";
const profile = fs.mkdtempSync(path.join(os.tmpdir(), "repyy-sitebench-"));
for (let i = 0; i < 2; i++)
  http
    .createServer((req, res) => {
      let p = decodeURIComponent(new URL(req.url, "http://x").pathname);
      if (p.endsWith("/")) p += "index.html";
      let file = path.join(roots[i], p);
      try {
        let b = fs.readFileSync(file);
        let ext = path.extname(file);
        res.setHeader(
          "Content-Type",
          { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml" }[ext] ||
            "application/octet-stream",
        );
        res.setHeader("Cache-Control", warm ? "public, max-age=3600" : "no-store");
        if (/gzip/.test(req.headers["accept-encoding"] || "") && /\.(html|css|js|json)$/.test(file)) {
          res.setHeader("Content-Encoding", "gzip");
          b = zlib.gzipSync(b);
        }
        res.end(b);
      } catch {
        res.statusCode = 404;
        res.end();
      }
    })
    .listen(9510 + i, "127.0.0.1");
let chrome = spawn(
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--remote-debugging-port=9512",
    "--user-data-dir=" + profile,
    "about:blank",
  ],
  { stdio: "ignore" },
);
async function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}
let info;
for (let i = 0; i < 100; i++) {
  try {
    info = await (await fetch("http://localhost:9512/json")).json();
    break;
  } catch {
    await wait(100);
  }
}
const ws = new WebSocket(info[0].webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let next = 0,
  pending = new Map(),
  events = new Map();
ws.addEventListener("message", (e) => {
  let m = JSON.parse(e.data);
  if (m.id) {
    let p = pending.get(m.id);
    pending.delete(m.id);
    m.error ? p.reject(m.error) : p.resolve(m.result);
  } else for (let f of events.get(m.method) || []) f(m.params);
});
function send(method, params = {}) {
  let id = ++next;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
}
function once(name) {
  return new Promise((r) => {
    let f = (v) => {
      events.set(
        name,
        (events.get(name) || []).filter((x) => x !== f),
      );
      r(v);
    };
    events.set(name, [...(events.get(name) || []), f]);
  });
}
await send("Page.enable");
await send("Runtime.enable");
await send("Network.enable");
await send("Network.setCacheDisabled", { cacheDisabled: !warm });
await send("Page.addScriptToEvaluateOnNewDocument", {
  source: `window.__lcp=0;new PerformanceObserver(l=>{for(const e of l.getEntries())window.__lcp=e.startTime}).observe({type:'largest-contentful-paint',buffered:true});`,
});
// Evaluated in each page. A comparison may include a build with the older inline search.
function watchSearch(docs) {
  const palette = docs && document.querySelector("[data-palette]");
  if (palette) document.querySelector("[data-palette-open]").click();
  const input = document.querySelector(palette ? "[data-palette-input]" : docs ? "#docs-search" : "#rule-filter");
  if (!input) return { error: "Missing search input" };
  input.focus();
  return new Promise((resolve) => {
    let start;
    const timeout = setTimeout(() => {
      observer.disconnect();
      resolve({ timeout: true });
    }, 5000);
    const observer = new MutationObserver(() => {
      if (start === undefined) return;
      const status = document.querySelector(
        palette ? "[data-palette-status]" : docs ? "#docs-search-results .docs-search-count, #docs-search-results .docs-search-empty" : "#rule-status",
      );
      const links = [...document.querySelectorAll(palette ? "[data-palette-list] a" : "#docs-search-results a")].map((a) => a.getAttribute("href"));
      if (!status || (docs && !links.length)) return;
      observer.disconnect();
      clearTimeout(timeout);
      requestAnimationFrame(() =>
        requestAnimationFrame(() =>
          resolve({
            ms: performance.now() - start,
            text: status.textContent,
            links,
            visible: [...document.querySelectorAll(".rule-entry:not([hidden])")].map((entry) => entry.id),
          }),
        ),
      );
    });
    observer.observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["hidden"] });
    input.addEventListener("input", () => (start = performance.now()), { capture: true, once: true });
  });
}

let results = [];
let routes = ["/", "/docs/", "/rules/"];
let samples = Number(process.env.SAMPLES || 20);
for (let mobile of [false, true]) {
  await send("Network.emulateNetworkConditions", {
    offline: false,
    latency: mobile ? 40 : 20,
    downloadThroughput: (mobile ? 1600000 : 10000000) / 8,
    uploadThroughput: (mobile ? 750000 : 5000000) / 8,
    connectionType: mobile ? "cellular4g" : "ethernet",
  });
  await send("Emulation.setCPUThrottlingRate", { rate: mobile ? 4 : 1 });
  await send("Emulation.setDeviceMetricsOverride", { width: mobile ? 390 : 1440, height: mobile ? 844 : 900, deviceScaleFactor: 1, mobile });
  for (let n = 0; n < samples; n++) {
    for (let j = 0; j < 2; j++) {
      let variant = (n + j) % 2;
      for (let route of routes) {
        if (trace && n === 0) {
          await send("Tracing.start", {
            categories: "devtools.timeline,loading,blink.user_timing",
            transferMode: "ReturnAsStream",
          });
        }
        let loaded = once("Page.loadEventFired");
        await send("Page.navigate", { url: `http://localhost:${9510 + variant}${route}` });
        await loaded;
        await wait(300);
        let data = (
          await send("Runtime.evaluate", {
            expression: `({lcp:window.__lcp, nav:performance.getEntriesByType('navigation')[0].toJSON()})`,
            returnByValue: true,
          })
        ).result.value;
        let interaction = null;
        if (route != "/") {
          const expr = `window.__journey = (${watchSearch})(${route === "/docs/"})`;
          await send("Runtime.evaluate", { expression: expr, returnByValue: true });
          await send("Input.dispatchKeyEvent", { type: "keyDown", key: "d", code: "KeyD", text: "d" });
          await send("Input.dispatchKeyEvent", { type: "keyUp", key: "d", code: "KeyD" });
          interaction = (await send("Runtime.evaluate", { expression: "window.__journey", awaitPromise: true, returnByValue: true })).result.value;
          if (!Number.isFinite(interaction?.ms)) {
            console.error("Search measurement failed", { route, mobile, variant, interaction });
            process.exitCode = 1;
          }
        }
        results.push({ mobile, n, variant, route, lcp: data.lcp, interaction });
        if (trace && n === 0) {
          const complete = once("Tracing.tracingComplete");
          await send("Tracing.end");
          const { stream } = await complete;
          let contents = "";
          for (;;) {
            const chunk = await send("IO.read", { handle: stream });
            contents += chunk.data;
            if (chunk.eof) break;
          }
          await send("IO.close", { handle: stream });
          const label = route.replaceAll("/", "") || "home";
          fs.writeFileSync(`${output}.${mobile ? "mobile" : "desktop"}.${variant}.${label}.trace.json`, contents);
        }
      }
    }
  }
  fs.writeFileSync(output, JSON.stringify(results, null, 2));
  console.log(mobile ? "mobile done" : "desktop done");
}
chrome.kill();
await new Promise((resolve) => chrome.once("exit", resolve));
fs.rmSync(profile, { recursive: true, force: true });
process.exit();
