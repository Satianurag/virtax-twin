#!/usr/bin/env node
// Headless-Chrome smoke test for the self-contained case viewer HTML.
// Usage: node viewer/tests/browser_smoke.mjs <html-path>:<expected-state> [...]
// Uses the Chrome DevTools Protocol over a localhost port; no npm packages.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const CHROME = process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const targets = process.argv.slice(2).map(arg => {
  const idx = arg.lastIndexOf(':');
  return { file: arg.slice(0, idx), state: arg.slice(idx + 1) };
});
if (!targets.length) { console.error('no targets'); process.exit(2); }

const sleep = ms => new Promise(r => setTimeout(r, ms));
let failures = 0;
function check(cond, msg) {
  if (!cond) { failures++; console.error('  FAIL:', msg); }
}

async function runPage(target, port) {
  const chrome = spawn(CHROME, [
    '--headless=new', '--disable-gpu', '--no-sandbox', '--hide-scrollbars',
    '--window-size=1440,1100', `--remote-debugging-port=${port}`,
    `--user-data-dir=/tmp/viewer-browser-smoke-${port}-${Date.now()}`,
    'about:blank',
  ], { stdio: 'ignore' });
  let ws;
  try {
    let wsUrl = null;
    for (let i = 0; i < 80 && !wsUrl; i++) {
      try {
        const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
        const page = list.find(t => t.type === 'page');
        if (page) wsUrl = page.webSocketDebuggerUrl;
      } catch (e) { /* not ready */ }
      if (!wsUrl) await sleep(100);
    }
    if (!wsUrl) throw new Error('Chrome did not expose a page target');
    ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('ws error')); });
    let id = 0;
    const pending = new Map();
    const exceptions = [];
    ws.onmessage = ev => {
      const m = JSON.parse(ev.data);
      if (m.id && pending.has(m.id)) {
        const { resolve, reject } = pending.get(m.id);
        pending.delete(m.id);
        m.error ? reject(new Error(JSON.stringify(m.error))) : resolve(m.result);
      } else if (m.method === 'Runtime.exceptionThrown') {
        exceptions.push(m.params.exceptionDetails.text + ' ' + (m.params.exceptionDetails.exception?.description || ''));
      }
    };
    const send = (method, params = {}) => new Promise((resolve, reject) => {
      const mid = ++id;
      pending.set(mid, { resolve, reject });
      ws.send(JSON.stringify({ id: mid, method, params }));
    });
    const ev = async expr => {
      const r = await send('Runtime.evaluate', { expression: expr, returnByValue: true, awaitPromise: true });
      if (r.exceptionDetails) throw new Error('eval exception: ' + JSON.stringify(r.exceptionDetails));
      return r.result.value;
    };
    await send('Runtime.enable');
    await send('Page.enable');
    await send('Page.navigate', { url: 'file://' + path.resolve(target.file) });
    await sleep(1200);

    const name = path.basename(target.file);
    console.log(`- ${name} (expect ${target.state})`);
    const isHostile = target.file.includes('hostile-XSS');
    check(await ev('document.getElementById("main").textContent.length') > 500, 'overview did not render');
    check(!(await ev('document.getElementById("main").textContent.includes("Cannot parse embedded bundle")')), 'bundle parse error in page');
    const header = await ev('document.getElementById("state-chip").textContent');
    check(header.toLowerCase().includes(target.state), `header state ${JSON.stringify(header)} missing ${target.state}`);

    const tabs = ['dag', 'timeline', 'evidence', 'records', 'outcomes', 'verify'];
    for (const tab of tabs) {
      await ev(`document.querySelector('[data-tab="${tab}"]').click()`);
      await sleep(180);
      const len = await ev(`document.getElementById('panel-${tab}').textContent.length`);
      check(len > 80, `tab ${tab} rendered empty (${len})`);
    }
    check(await ev('document.querySelectorAll(".dag-node").length') >= 10, 'DAG nodes not rendered');
    check(await ev('document.querySelectorAll("#evidence-table tr.ev-row").length') >= 10, 'evidence rows not rendered');
    await ev('document.querySelector(\'[data-tab="verify"]\').click()');
    await sleep(250);
    const banner = await ev('document.getElementById("verify-banner").innerText');
    check(banner.toLowerCase().includes(target.state), `verify banner does not show ${target.state}: ${banner.slice(0, 80)}`);
    const agreement = await ev('Array.from(document.querySelectorAll(".agreement")).map(e=>e.textContent).join("|")');
    check(agreement.includes('AGREE') && !agreement.includes('DISAGREE'), `verifier agreement: ${agreement}`);
    const rows = await ev('document.querySelectorAll("#panel-verify table.data-table tbody tr").length');
    check(rows >= 10, `verify checks table rows=${rows}`);
    await ev('document.getElementById("btn-verify").click()');
    await sleep(250);
    const banner2 = await ev('document.getElementById("verify-banner").innerText');
    check(banner2.toLowerCase().includes(target.state), 'verify re-run changed state unexpectedly');
    if (target.state === 'valid') {
      const ovText = await ev('document.getElementById("panel-overview").textContent');
      check(ovText.includes('externally anchored'), 'anchored overview missing "externally anchored"');
      const vfText = await ev('document.getElementById("panel-verify").textContent');
      check(vfText.includes('Externally anchored') && vfText.includes('yes — RFC 3161'), 'verify panel missing anchored fact');
      if (target.file.includes('1798618788') || target.file.includes('1798619110')) {
        for (const phrase of ['Memory coverage manifest', 'Cold-boot clean-memory proof', 'Isolation probes on acquisition fork', 'YARA-X']) {
          check(ovText.includes(phrase), `hardening overview missing ${phrase}`);
        }
        check(ovText.includes('every_byte_of_system_ram_including_zero_pages'), 'coverage detail missing from overview');
      }
    }

    await ev('document.getElementById("btn-tour").click()');
    await sleep(300);
    check(await ev('!document.getElementById("tour-overlay").hidden'), 'tour did not open');
    const titles = [await ev('document.getElementById("tour-title").textContent')];
    for (let i = 0; i < 4; i++) {
      await ev('document.getElementById("tour-next").click()');
      await sleep(150);
      titles.push(await ev('document.getElementById("tour-title").textContent'));
    }
    check(titles.length === 5 && titles[0].startsWith('1') && titles[4].startsWith('5'), `tour steps: ${JSON.stringify(titles)}`);
    await ev('document.getElementById("tour-next").click()');
    await sleep(150);
    check(await ev('document.getElementById("tour-overlay").hidden'), 'tour did not close on Done');

    if (isHostile) {
      check((await ev('window.__xss')) === undefined, 'XSS payload executed (window.__xss set)');
      check((await ev('document.querySelectorAll("script").length')) === 3, 'unexpected script element count');
      check((await ev('document.querySelectorAll("img, iframe, object, embed").length')) === 0, 'injected element present');
      check((await ev('document.querySelectorAll("[onerror], [onload]").length')) === 0, 'inline event attribute present');
      check((await ev('document.querySelectorAll("svg script, svg[onload]").length')) === 0, 'SVG injection present');
      check(await ev('document.getElementById("panel-overview").textContent.includes("<script>window.__xss=1</script>")'), 'hostile payload not rendered as literal text');
      await ev('document.querySelector(\'[data-tab="dag"]\').click()');
      await sleep(250);
      check((await ev('window.__xss')) === undefined, 'XSS fired after DAG render');
    }
    check(exceptions.length === 0, `page exceptions: ${exceptions.slice(0, 2).join(' | ')}`);
  } finally {
    try { if (ws) ws.close(); } catch (e) { /* ignore */ }
    try { chrome.kill(); } catch (e) { /* ignore */ }
  }
}

let port = 9500 + Math.floor(Math.random() * 400);
for (const target of targets) {
  await runPage(target, port++);
  await sleep(200);
}
console.log(failures === 0 ? `browser smoke OK (${targets.length} pages)` : `browser smoke FAILED (${failures} failures)`);
process.exit(failures === 0 ? 0 : 1);
