(function () {
  'use strict';

  var bundle;
  try {
    bundle = JSON.parse(document.getElementById('bundle-data').textContent);
  } catch (err) {
    document.getElementById('main').textContent = 'Cannot parse embedded bundle: ' + err.message;
    return;
  }
  var V = window.VirtaxVerify;

  // -------------------------------------------------------------------------
  // Safe DOM helpers — all untrusted data goes through textContent / setAttribute
  // -------------------------------------------------------------------------
  function h(tag, attrs) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = String(v);
        else if (k === 'dataset') Object.keys(v).forEach(function (dk) { node.dataset[dk] = String(v[dk]); });
        else if (k.indexOf('on') === 0 && typeof v === 'function') node.addEventListener(k.slice(2), v);
        else if (k === 'tabindex') node.setAttribute('tabindex', String(v));
        else if (k === 'hidden') { if (v) node.hidden = true; }
        else if (v === true) node.setAttribute(k, '');
        else node.setAttribute(k, String(v));
      });
    }
    for (var i = 2; i < arguments.length; i++) appendChild(node, arguments[i]);
    return node;
  }
  function svgEl(tag, attrs) {
    var node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined) return;
        if (k === 'text') node.textContent = String(v);
        else node.setAttribute(k, String(v));
      });
    }
    for (var i = 2; i < arguments.length; i++) appendChild(node, arguments[i]);
    return node;
  }
  function appendChild(node, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) { child.forEach(function (c) { appendChild(node, c); }); return; }
    if (child instanceof Node) node.appendChild(child);
    else node.appendChild(document.createTextNode(String(child)));
  }
  function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); }
  function byId(id) { return document.getElementById(id); }
  function truncate(s, n) {
    s = String(s === null || s === undefined ? '' : s);
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }
  function fmtNum(v) {
    if (v === null || v === undefined) return 'missing / not recorded';
    if (typeof v === 'number' && isFinite(v)) return v.toLocaleString('en-US');
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    return String(v);
  }
  function fmtBytes(v) {
    if (typeof v !== 'number' || !isFinite(v)) return fmtNum(v);
    if (v >= 1073741824) return (v / 1073741824).toFixed(2) + ' GiB (' + v.toLocaleString('en-US') + ' B)';
    if (v >= 1048576) return (v / 1048576).toFixed(1) + ' MiB (' + v.toLocaleString('en-US') + ' B)';
    if (v >= 1024) return (v / 1024).toFixed(1) + ' KiB (' + v.toLocaleString('en-US') + ' B)';
    return v + ' B';
  }
  function shortHash(hash, n) {
    if (!hash) return 'missing / not recorded';
    var s = String(hash);
    n = n || 16;
    return s.length > n ? s.slice(0, n) + '…' : s;
  }
  function stateBadge(state) {
    var raw = String(state || 'RECORDED');
    var cls = raw.toLowerCase().replace(/[^a-z]+/g, '');
    if (cls === 'notrun') cls = 'notrun';
    return h('span', { class: 'state-badge state-' + cls, text: raw });
  }
  function statusChip(status) {
    var raw = String(status || 'inconclusive').toLowerCase();
    var label = raw === 'not-run' ? 'NOT RUN' : raw.toUpperCase();
    return h('span', { class: 'status-chip status-' + raw, text: label });
  }
  function chip(text, cls) { return h('span', { class: 'chip ' + (cls || ''), text: text }); }
  function mono(text, cls) { return h('span', { class: 'mono ' + (cls || ''), text: text }); }
  function hashSpan(hash, cls) {
    return h('span', { class: 'hash ' + (cls || ''), title: hash || '', text: hash || 'missing / not recorded' });
  }

  var toastTimer = null;
  function toast(msg) {
    var t = byId('toast');
    t.textContent = msg;
    t.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 2600);
  }
  function copyText(text, label) {
    function done() { toast('Copied ' + (label || 'value') + ' to clipboard'); }
    function fallback() {
      try {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        done();
      } catch (e) { toast('Copy not available in this browser'); }
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else fallback();
  }
  function copyBtn(text, label) {
    return h('button', { class: 'btn btn-small', type: 'button', title: 'Copy ' + (label || 'value'), text: 'Copy', onclick: function (e) { e.stopPropagation(); copyText(text, label); } });
  }

  var state = {
    tab: 'overview',
    selectedNode: null,
    timelineFilter: 'all',
    evidenceQuery: '',
    expandedEvidence: {},
    tourStep: -1,
    tourTimer: null,
    tourPlaying: false,
    liveResult: null,
    buildResult: bundle.verification && bundle.verification.result ? bundle.verification.result : null,
    dagPositions: {},
  };

  function runInPageVerifier() {
    try {
      state.liveResult = V.verifyBundle(bundle, window.__VIRTAX_PINS__ || {});
    } catch (err) {
      state.liveResult = {
        verifier: 'viewer/verify.js', state: 'unknown', reason_code: 'internal_error',
        reason: 'in-page verifier threw: ' + (err && err.message ? err.message : String(err)),
        checks: [], ledger: {}, checkpoint: {}, pubkey: {}, anchor: {},
      };
    }
    return state.liveResult;
  }
  function currentResult() { return state.liveResult || state.buildResult || { state: 'unknown', reason_code: 'not_run', reason: 'verification has not run', checks: [] }; }

  function evChip(eid) {
    return h('button', {
      class: 'ev-chip', type: 'button', title: 'Show evidence ' + eid,
      text: eid,
      onclick: function (e) { e.stopPropagation(); focusEvidence(eid); },
    });
  }
  function evChips(ids) {
    if (!ids || !ids.length) return h('span', { class: 'muted small', text: 'no evidence IDs' });
    return h('span', { class: 'pill-list' }, ids.map(evChip));
  }
  function stageById(sid) {
    for (var i = 0; i < (bundle.stages || []).length; i++) if (bundle.stages[i].id === sid) return bundle.stages[i];
    return null;
  }
  function nodeById(nid) {
    var nodes = (bundle.dag && bundle.dag.nodes) || [];
    for (var i = 0; i < nodes.length; i++) if (nodes[i].id === nid) return nodes[i];
    return null;
  }
  function stageForNode(n) {
    if (n && n.stage_ids && n.stage_ids.length) return stageById(n.stage_ids[0]);
    return null;
  }

  // -------------------------------------------------------------------------
  // Header
  // -------------------------------------------------------------------------
  function renderHeader() {
    var c = bundle.case || {};
    byId('case-id').textContent = c.id || bundle.bundle_id || 'case';
    var chipEl = byId('scenario-chip');
    chipEl.textContent = c.scenario && c.scenario.controlled ? 'CONTROLLED SCENARIO · SIMULATED' : 'RECORDED SCENARIO';
    chipEl.className = 'chip ' + (c.scenario && c.scenario.controlled ? 'chip-sim' : '');
    var res = currentResult();
    var chipWrap = byId('state-chip');
    clear(chipWrap);
    var st = String(res.state || 'unknown').toLowerCase();
    chipWrap.className = 'verify-chip verify-state-' + st;
    chipWrap.appendChild(h('span', { class: 'chip ' + (st === 'valid' ? 'chip-pass' : st === 'invalid' ? 'chip-fail' : 'chip-warn'), text: (V.STATE_LABEL && V.STATE_LABEL[st]) || st.toUpperCase() }));
    chipWrap.appendChild(h('span', { class: 'muted small', text: ' ' + (res.reason_code || '') }));
    chipWrap.title = res.reason || '';
  }

  // -------------------------------------------------------------------------
  // Overview
  // -------------------------------------------------------------------------
  function renderOverview() {
    var panel = byId('panel-overview');
    clear(panel);
    var c = bundle.case || {};
    var stages = bundle.stages || [];
    var cap = stageById('capture');
    var fork = stageById('fork-acquisition');
    var acq = stageById('acquisition');
    var ana = stageById('analysis');
    var rep = stageById('replay');
    var con = stageById('containment');
    var rem = stageById('remediation');
    var ver = bundle.verification || {};
    var res = currentResult();

    var head = h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' },
        h('h2', { text: 'Case ' + (c.id || '') + ' — 30-second read' }),
        stateBadge('RECORDED')
      ),
      h('div', { class: 'panel-head-left' },
        h('span', { class: 'status-chip status-' + (c.verdict ? c.verdict.overall : 'unknown'), text: 'VERDICT: ' + String(c.verdict ? c.verdict.overall : 'unknown').toUpperCase() })
      )
    );
    panel.appendChild(head);
    panel.appendChild(h('p', { class: 'panel-desc', text: 'Every value below is reconstructed from recorded case artifacts. LIVE labels the in-page verifier run in this browser; SIMULATED labels the controlled mock-C2 scenario; NOT RUN marks stages absent from this case.' }));

    // Hero strip
    var hero = h('div', { class: 'hero-strip', id: 'overview-hero' });
    function heroStep(num, title, value, stageOrNode, badges, onclick, notRun) {
      var btn = h('button', { class: 'hero-step' + (notRun ? ' is-notrun' : ''), type: 'button', onclick: onclick },
        h('div', { class: 'hero-step-top' },
          h('span', { class: 'hero-step-num', text: '0' + num }),
          stageOrNode ? statusChip(stageOrNode.status) : null
        ),
        h('div', { class: 'hero-step-title', text: title }),
        h('div', { class: 'hero-step-value', text: value }),
        h('div', { class: 'hero-step-badges' }, badges)
      );
      hero.appendChild(btn);
    }
    var origNode = nodeById('node:original');
    heroStep(1, 'Controlled incident', (c.victim && c.victim.name ? c.victim.name : 'original') + ' · ' + (c.host && c.host.name ? c.host.name : 'host n/a') + ' · ' + (c.scenario && c.scenario.label ? truncate(c.scenario.label, 70) : 'scenario n/a'),
      origNode ? { status: origNode.status } : null, [stateBadge('RECORDED'), stateBadge('SIMULATED')],
      function () { showTab('dag'); selectNode('node:original'); }, false);
    heroStep(2, 'Original capture', cap ? cap.status_detail : 'capture not recorded',
      cap, [stateBadge('RECORDED')],
      function () { showTab('dag'); selectNode('node:point'); }, !cap || cap.status === 'not-run');
    heroStep(3, 'Isolated forensic copy', fork && acq ? (fork.status_detail + ' · ' + acq.status_detail) : (fork ? fork.status_detail : 'fork not recorded'),
      fork, [stateBadge('RECORDED')],
      function () { showTab('dag'); selectNode('node:fork-acquisition'); }, !fork || fork.status === 'not-run');
    heroStep(4, 'Evidence & analysis', ana ? ana.status_detail : 'analysis not recorded',
      ana, [stateBadge('RECORDED')],
      function () { showTab('evidence'); }, !ana || ana.status === 'not-run');
    var causalStatus = rep && rep.status !== 'not-run' ? rep : (rem && rem.status !== 'not-run' ? rem : null);
    var causalText = [];
    if (rep && rep.status !== 'not-run') causalText.push('replay: ' + rep.status_detail);
    if (con && con.status !== 'not-run') causalText.push('containment: flip ' + fmtNum(con.timings.flip_ms) + ' ms');
    if (rem && rem.status !== 'not-run') causalText.push('remediation: ' + (rem.status_detail || 'recorded'));
    heroStep(5, 'Causal replay · containment · remediation', causalText.length ? causalText.join(' · ') : 'NOT RUN in this case (capture → fork → acquire → analyse only)',
      causalStatus, [causalStatus ? stateBadge('RECORDED') : stateBadge('NOT RUN'), stateBadge('SIMULATED')],
      function () { showTab('records'); }, !causalStatus);
    var heroEntries = res.entries || (ver.ledger && ver.ledger.entries) || (bundle.verification && bundle.verification.result && bundle.verification.result.entries) || '?';
    var heroVerifyValue = String(res.state || 'unknown').toUpperCase() + ' · ' + (res.reason_code || '') + ' · ' + heroEntries + ' entries';
    if (res.state === 'valid' && res.anchor && res.anchor.signature_verified) {
      heroVerifyValue += ' · externally anchored · TSA ' + (res.anchor.tsa_signer_cn || 'TSA') + ' · genTime ' + (res.anchor.gen_time || 'n/a') + ' · token sha256 ' + shortHash(res.anchor.token_sha256 || res.anchor.tsr_sha256, 16);
    }
    heroStep(6, 'Independent verification', heroVerifyValue,
      { status: res.state === 'valid' ? 'pass' : res.state === 'invalid' ? 'fail' : (res.state || 'unknown') }, [stateBadge('LIVE'), stateBadge('RECORDED')],
      function () { showTab('verify'); }, false);
    panel.appendChild(hero);

    // Verdict + caveats + metadata
    var metaCard = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Case metadata & verdict' }), stateBadge('RECORDED')),
      h('div', { class: 'meta-grid' },
        metaItem('Case id', c.id),
        metaItem('Scenario', c.scenario ? c.scenario.label : null),
        metaItem('Scenario id', c.scenario ? c.scenario.id : null),
        metaItem('Created', c.created_at),
        metaItem('Completed', c.completed_at),
        metaItem('Host', c.host && c.host.name ? c.host.name + (c.host.size ? ' · ' + c.host.size : '') : null),
        metaItem('virtax version', c.virtax_version),
        metaItem('Twin version', c.twin_version),
        metaItem('Pinned key fingerprint', bundle.verification && bundle.verification.pubkey ? bundle.verification.pubkey.fingerprint : null),
        metaItem('Ledger entries', ver.ledger && ver.ledger.entries !== undefined ? ver.ledger.entries : (ver.result ? ver.result.entries : null)),
        metaItem('Checkpoint tree size', ver.checkpoint && ver.checkpoint.content ? ver.checkpoint.content.tree_size : null),
        metaItem('External anchor', (function () {
          var av = ver.anchor || {};
          var ar = (ver.result && ver.result.anchor) || {};
          if (av.present && (av.state === 'valid' || ar.state === 'valid')) {
            return 'externally anchored · TSA ' + (av.tsa_signer_cn || ar.tsa_signer_cn || (av.manifest && av.manifest.tsa_subject) || 'TSA n/a') + ' · genTime ' + (av.gen_time || ar.gen_time || (av.manifest && av.manifest.gen_time) || 'n/a');
          }
          if (av.present) return 'present but NOT externally verified (' + (ver.reason_code || 'unverified') + ')';
          return 'absent — unanchored';
        })()),
        metaItem('Bundle generated', bundle.generated_at),
        metaItem('Source commit', bundle.generator && bundle.generator.source ? bundle.generator.source.commit : null)
      ),
      h('div', { style: 'margin-top:12px' },
        h('h4', { text: 'Verdict basis' }),
        h('p', { class: 'small', text: (c.verdict && c.verdict.basis) || 'not recorded' }),
        h('h4', { style: 'margin-top:10px', text: 'Caveats (recorded, must stay attached)' }),
        h('ul', { class: 'caveat-list' }, (c.caveats || []).map(function (x) { return h('li', { text: x }); }))
      )
    );
    panel.appendChild(metaCard);

    // tools
    var toolsCard = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Tools with versions & hashes' }), stateBadge('RECORDED')),
      h('div', { class: 'table-wrap' },
        h('table', { class: 'data-table' },
          h('thead', null, h('tr', null, ['Tool', 'Version', 'SHA-256', 'Source'].map(function (t) { return h('th', { text: t }); }))),
          h('tbody', null, (c.tools || []).map(function (t) {
            return h('tr', null,
              h('td', { text: t.name || 'missing' }),
              h('td', { text: t.version || 'missing / not recorded' }),
              h('td', null, hashSpan(t.sha256)),
              h('td', { class: 'muted small', text: t.source || '' })
            );
          }))
        )
      )
    );
    panel.appendChild(toolsCard);

    // measured stages table (all stages)
    var stageCard = h('div', { class: 'card' },
      h('div', { class: 'card-head' },
        h('h3', { text: 'All measured stages (including pin wait, acquisition and analysis)' }),
        h('span', { class: 'muted small', text: stages.length + ' stages · NOT RUN stages are shown explicitly' })
      ),
      h('div', { class: 'table-wrap' },
        h('table', { class: 'data-table', id: 'overview-stages' },
          h('thead', null, h('tr', null, ['Stage', 'State', 'Status', 'Ledger seq / entry hash', 'Measured timings', 'Checks & metrics', 'Receipt artifact'].map(function (t) { return h('th', { text: t }); }))),
          h('tbody', null, stages.map(function (s) {
            var timingParts = Object.keys(s.timings || {}).filter(function (k) { return s.timings[k] !== null && s.timings[k] !== undefined; }).map(function (k) { return k + '=' + fmtNum(s.timings[k]); });
            var checkList = s.checks || [];
            var passCount = checkList.filter(function (c) { return c.status === 'pass'; }).length;
            var failIds = checkList.filter(function (c) { return c.status === 'fail' || c.status === 'missing' || c.status === 'unverified'; }).map(function (c) { return c.id; });
            var metricParts = (s.metrics || []).filter(function (m) { return m && m.value !== null && m.value !== undefined && typeof m.value !== 'object'; }).slice(0, 4).map(function (m) { return m.label + ': ' + fmtNum(m.value); });
            return h('tr', null,
              h('td', null, h('div', { class: 'strong', text: s.title }), h('div', { class: 'muted small', text: s.status_detail || '' })),
              h('td', null, stateBadge(s.state)),
              h('td', null, statusChip(s.status)),
              h('td', null, s.seq === null || s.seq === undefined ? h('span', { class: 'muted small', text: 'missing / not recorded' }) : h('div', null, h('div', { class: 'small', text: 'seq ' + s.seq + ' · ' + (s.timestamp || 'time missing') }), hashSpan(s.ledger_entry_hash))),
              h('td', null, timingParts.length ? timingParts.map(function (t) { return h('div', { class: 'mono tiny', text: t }); }) : h('span', { class: 'muted small', text: 'no timings recorded' })),
              h('td', null,
                checkList.length ? h('div', { class: 'small', text: passCount + '/' + checkList.length + ' checks pass' + (failIds.length ? ' · not pass: ' + failIds.join(', ') : '') }) : h('span', { class: 'muted small', text: 'no checks recorded' }),
                metricParts.length ? metricParts.map(function (t) { return h('div', { class: 'mono tiny', text: t }); }) : null
              ),
              h('td', null, s.artifact ? h('div', null, mono(s.artifact.path, 'small'), h('div', null, hashSpan(s.artifact.sha256, 'tiny'))) : h('span', { class: 'muted small', text: 'no receipt file' }))
            );
          }))
        )
      )
    );
    panel.appendChild(stageCard);

    // claims
    var claimsCard = h('div', { class: 'card' },
      h('div', { class: 'card-head' },
        h('h3', { text: 'Claims → evidence IDs → recorded artifacts' }),
        h('span', { class: 'muted small', text: (bundle.claims || []).length + ' claims · every claim links to its own recorded artifact and sha256' })
      ),
      (bundle.claims || []).map(function (cl) {
        return h('div', { class: 'claim' },
          h('div', { class: 'claim-head' },
            h('span', { class: 'claim-id', text: cl.claim_id }),
            statusChip(cl.status),
            stateBadge('RECORDED')
          ),
          h('div', { class: 'claim-text', text: cl.text }),
          h('div', { class: 'claim-artifacts' },
            h('div', { class: 'tiny muted', text: 'Evidence IDs:' }),
            evChips(cl.evidence_ids),
            h('div', { class: 'tiny muted', style: 'margin-top:4px', text: 'Artifacts:' }),
            (cl.artifacts || []).map(function (a) {
              return h('div', { class: 'artifact-line' },
                h('span', { class: 'artifact-path', text: a.path }),
                h('span', { class: 'artifact-hash', title: a.sha256 || '', text: 'sha256 ' + (a.sha256 || 'missing') })
              );
            })
          )
        );
      })
    );
    panel.appendChild(claimsCard);

    // missing evidence summary
    if (bundle.missing_evidence && bundle.missing_evidence.length) {
      panel.appendChild(h('div', { class: 'card card-warn' },
        h('div', { class: 'card-head' }, h('h3', { text: 'Missing evidence / NOT RUN (explicit)' }), stateBadge('NOT RUN')),
        h('ul', { class: 'caveat-list' }, bundle.missing_evidence.map(function (m) { return h('li', { text: m }); }))
      ));
    }
  }
  function metaItem(label, value) {
    return h('div', { class: 'meta-item' },
      h('div', { class: 'meta-label', text: label }),
      h('div', { class: 'meta-value', text: value === null || value === undefined || value === '' ? 'missing / not recorded' : String(value) })
    );
  }

  // -------------------------------------------------------------------------
  // DAG
  // -------------------------------------------------------------------------
  function colForNode(n) {
    if (n.kind === 'original') return 0;
    if (n.kind === 'point') return 1;
    if (n.kind === 'ledger') return 4;
    if (n.kind === 'analyst' || n.kind === 'mock_c2' || n.kind === 'control') return 3;
    if (n.kind === 'patched_twin') return n.role === 'fix' ? 2 : 3;
    if (n.kind === 'cold_boot_twin') return 3;
    if (n.kind === 'fork' || n.kind === 'branch' || n.kind === 'stage_placeholder') return 2;
    return 2;
  }
  function computeDagLayout(nodes) {
    var cols = [[], [], [], [], []];
    nodes.forEach(function (n) { cols[colForNode(n)].push(n); });
    var maxRows = Math.max.apply(null, cols.map(function (c) { return c.length; }).concat([1]));
    var nodeW = 200, nodeH = 76, rowH = 104, colW = 238, padX = 30, padY = 42;
    var positions = {};
    var totalH = Math.max(360, maxRows * rowH + padY * 2);
    cols.forEach(function (list, ci) {
      var startY = (totalH - list.length * rowH) / 2 + (rowH - nodeH) / 2;
      list.forEach(function (n, ri) {
        positions[n.id] = { x: padX + ci * colW, y: startY + ri * rowH, w: nodeW, h: nodeH, col: ci, row: ri };
      });
    });
    return { positions: positions, width: padX * 2 + 4 * colW + nodeW, height: totalH };
  }
  function edgePath(from, to) {
    var x1 = from.x + from.w, y1 = from.y + from.h / 2;
    var x2 = to.x, y2 = to.y + to.h / 2;
    if (to.col > from.col) {
      var dx = Math.max(36, (x2 - x1) * 0.45);
      return { d: 'M ' + x1 + ' ' + y1 + ' C ' + (x1 + dx) + ' ' + y1 + ', ' + (x2 - dx) + ' ' + y2 + ', ' + x2 + ' ' + y2, mx: (x1 + x2) / 2, my: (y1 + y2) / 2 - 4 };
    }
    if (to.col === from.col) {
      var sx = from.x + from.w / 2, sy1 = from.y + from.h, sy2 = to.y;
      return { d: 'M ' + sx + ' ' + sy1 + ' C ' + (sx + 46) + ' ' + (sy1 + 34) + ', ' + (sx + 46) + ' ' + (sy2 - 34) + ', ' + sx + ' ' + sy2, mx: sx + 40, my: (sy1 + sy2) / 2 };
    }
    var bx = from.x + from.w / 2, by = from.y + from.h;
    var tx = to.x + to.w / 2, ty = to.y + to.h;
    return { d: 'M ' + bx + ' ' + by + ' C ' + bx + ' ' + (by + 70) + ', ' + tx + ' ' + (ty + 70) + ', ' + tx + ' ' + ty, mx: (bx + tx) / 2, my: Math.max(by, ty) + 52 };
  }
  function renderDag() {
    var panel = byId('panel-dag');
    clear(panel);
    var dag = bundle.dag || { nodes: [], edges: [] };
    panel.appendChild(h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' }, h('h2', { text: 'Original + fork DAG' }), stateBadge('RECORDED')),
      h('span', { class: 'muted small', text: 'Tab to nodes · Enter/Space selects · arrow keys move · click for stage receipt & evidence IDs' })
    ));
    panel.appendChild(h('p', { class: 'panel-desc', text: 'Reconstructed from recorded ledger receipts. Solid = RECORDED, violet dashed = SIMULATED mock C2, grey dashed = NOT RUN. Node outline colour encodes pass/fail/inconclusive.' }));

    var layout = computeDagLayout(dag.nodes || []);
    state.dagPositions = layout.positions;
    if (!state.selectedNode || !layout.positions[state.selectedNode]) {
      state.selectedNode = (dag.nodes[0] && dag.nodes[0].id) || null;
    }
    var wrap = h('div', { class: 'dag-layout' });
    var canvas = h('div', { class: 'dag-canvas', id: 'dag-svg-wrap' });
    var svg = svgEl('svg', { viewBox: '0 0 ' + layout.width + ' ' + layout.height, role: 'img', 'aria-label': 'Case DAG: original machine, point, forks, analyst, mock C2 and ledger' });
    var defs = svgEl('defs');
    ['default', 'fail', 'inconclusive', 'notrun', 'simulated'].forEach(function (kind) {
      var marker = svgEl('marker', { id: 'arrow-' + kind, viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '7', markerHeight: '7', orient: 'auto-start-reverse' });
      var color = kind === 'fail' ? '#d05a5a' : kind === 'inconclusive' ? '#b58a28' : kind === 'notrun' ? '#56657d' : kind === 'simulated' ? '#8b5cf6' : '#46628a';
      marker.appendChild(svgEl('path', { d: 'M 0 0 L 10 5 L 0 10 z', fill: color }));
      defs.appendChild(marker);
    });
    svg.appendChild(defs);

    (dag.edges || []).forEach(function (e) {
      var a = layout.positions[e.from], b = layout.positions[e.to];
      if (!a || !b) return;
      var p = edgePath(a, b);
      var st = String(e.status || 'pass').toLowerCase();
      var stateCls = String(e.state || 'RECORDED').toLowerCase();
      var cls = 'dag-edge';
      if (st === 'fail') cls += ' edge-fail';
      else if (st === 'inconclusive') cls += ' edge-inconclusive';
      else if (st === 'not-run' || st === 'notrun') cls += ' edge-not-run';
      if (stateCls === 'simulated') cls += ' edge-simulated';
      if (e.style === 'dotted') cls += ' edge-dotted';
      var markerKind = st === 'fail' ? 'fail' : st === 'inconclusive' ? 'inconclusive' : (st === 'not-run' || st === 'notrun') ? 'notrun' : stateCls === 'simulated' ? 'simulated' : 'default';
      var g = svgEl('g', { class: 'dag-edge-group' });
      g.appendChild(svgEl('path', { d: p.d, class: cls, 'marker-end': 'url(#arrow-' + markerKind + ')' }));
      var labelText = truncate(String(e.kind || '').replace(/_/g, ' '), 14);
      if (labelText) g.appendChild(svgEl('text', { x: p.mx, y: p.my, class: 'edge-label', 'text-anchor': 'middle', text: labelText }));
      var title = svgEl('title', { text: (e.kind || '') + ': ' + (e.label || '') + ' — ' + (e.status || '') });
      g.appendChild(title);
      svg.appendChild(g);
    });

    (dag.nodes || []).forEach(function (n) {
      var pos = layout.positions[n.id];
      if (!pos) return;
      var st = String(n.status || 'inconclusive').toLowerCase();
      var stateCls = String(n.state || 'RECORDED').replace(/\s+/g, '');
      var g = svgEl('g', {
        class: 'dag-node status-' + st + ' state-' + stateCls + (state.selectedNode === n.id ? ' selected' : ''),
        tabindex: '0', role: 'button',
        'aria-label': (n.kind || 'node') + ': ' + (n.label || '') + ' — ' + (n.status || '') + ', ' + (n.state || '') + '. ' + (n.detail || ''),
        'data-node': n.id,
      });
      g.appendChild(svgEl('rect', { class: 'node-box', x: pos.x, y: pos.y, width: pos.w, height: pos.h, rx: '11' }));
      var dotColor = st === 'pass' ? '#34d399' : st === 'fail' ? '#f87171' : st === 'inconclusive' ? '#fbbf24' : '#94a3b8';
      g.appendChild(svgEl('circle', { class: 'node-status-dot', cx: pos.x + 14, cy: pos.y + 15, r: '4.2', fill: dotColor }));
      g.appendChild(svgEl('text', { class: 'node-kind', x: pos.x + 24, y: pos.y + 18, text: truncate(String(n.kind || '').replace(/_/g, ' ').toUpperCase(), 20) }));
      g.appendChild(svgEl('text', { class: 'node-label', x: pos.x + 12, y: pos.y + 39, text: truncate(n.label || n.id, 25) }));
      g.appendChild(svgEl('text', { class: 'node-sub', x: pos.x + 12, y: pos.y + 53, text: truncate(n.subtitle || '', 33) }));
      g.appendChild(svgEl('text', { class: 'node-state', x: pos.x + 12, y: pos.y + 68, text: truncate(String(n.state || 'RECORDED') + ' · ' + String(n.status || '').toUpperCase(), 30) }));
      g.appendChild(svgEl('title', { text: (n.label || n.id) + ' — ' + (n.subtitle || '') }));
      g.addEventListener('click', function () { selectNode(n.id); });
      g.addEventListener('keydown', function (ev) {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); selectNode(n.id); }
        else if (ev.key === 'ArrowRight' || ev.key === 'ArrowLeft' || ev.key === 'ArrowUp' || ev.key === 'ArrowDown') {
          ev.preventDefault();
          moveDagFocus(n.id, ev.key);
        } else if (ev.key === 'Escape') { g.blur(); }
      });
      svg.appendChild(g);
    });
    canvas.appendChild(svg);
    wrap.appendChild(canvas);
    var detail = h('div', { class: 'card dag-detail', id: 'dag-detail' });
    wrap.appendChild(detail);
    panel.appendChild(wrap);
    panel.appendChild(h('div', { class: 'node-legend' },
      h('span', null, h('span', { class: 'legend-dot', style: 'border-color:#2b8a6a;background:#142137' }), 'pass'),
      h('span', null, h('span', { class: 'legend-dot', style: 'border-color:#b64a4a;background:#142137' }), 'fail'),
      h('span', null, h('span', { class: 'legend-dot', style: 'border-color:#a07a1f;background:#142137' }), 'inconclusive'),
      h('span', null, h('span', { class: 'legend-dot', style: 'border-color:#56657d;border-style:dashed;background:#142137' }), 'NOT RUN'),
      h('span', null, h('span', { class: 'legend-dot', style: 'border-color:#8b5cf6;background:#142137' }), 'SIMULATED mock C2')
    ));
    renderNodeDetail();
  }
  function moveDagFocus(fromId, key) {
    var from = state.dagPositions[fromId];
    if (!from) return;
    var nodes = (bundle.dag && bundle.dag.nodes) || [];
    var best = null, bestScore = Infinity;
    nodes.forEach(function (n) {
      if (n.id === fromId) return;
      var p = state.dagPositions[n.id];
      if (!p) return;
      var dx = p.x - from.x, dy = p.y - from.y;
      var ok = false;
      if (key === 'ArrowRight') ok = dx > 0;
      else if (key === 'ArrowLeft') ok = dx < 0;
      else if (key === 'ArrowDown') ok = dy > 0 && Math.abs(dx) < 40;
      else if (key === 'ArrowUp') ok = dy < 0 && Math.abs(dx) < 40;
      if (!ok) return;
      var score = Math.abs(dx) + Math.abs(dy) * 2;
      if (key === 'ArrowRight' || key === 'ArrowLeft') score = Math.abs(dx) + Math.abs(dy) * 3;
      else score = Math.abs(dy) * 2 + Math.abs(dx) * 3;
      if (score < bestScore) { bestScore = score; best = n.id; }
    });
    if (best) {
      selectNode(best);
      var target = document.querySelector('.dag-node[data-node="' + cssEscape(best) + '"]');
      if (target) target.focus();
    }
  }
  function cssEscape(s) { return String(s).replace(/["\\]/g, '\\$&'); }
  function selectNode(nid) {
    state.selectedNode = nid;
    var nodes = (bundle.dag && bundle.dag.nodes) || [];
    Array.prototype.forEach.call(document.querySelectorAll('.dag-node'), function (g) {
      if (g.getAttribute('data-node') === nid) g.classList.add('selected');
      else g.classList.remove('selected');
    });
    renderNodeDetail();
    if (state.tab !== 'dag') showTab('dag');
  }
  function renderNodeDetail() {
    var box = byId('dag-detail');
    if (!box) return;
    clear(box);
    var n = nodeById(state.selectedNode);
    if (!n) { box.appendChild(h('p', { class: 'muted', text: 'Select a node in the DAG to inspect its receipt and evidence IDs.' })); return; }
    box.appendChild(h('div', { class: 'card-head' },
      h('h3', { text: n.label || n.id }),
      h('div', { class: 'panel-head-left' }, stateBadge(n.state), statusChip(n.status))
    ));
    box.appendChild(h('p', { class: 'small muted', text: (n.kind || '') + (n.role ? ' · role ' + n.role : '') + ' · ' + (n.subtitle || '') }));
    box.appendChild(h('p', { class: 'small', text: n.detail || 'no detail recorded' }));
    if (n.attrs && Object.keys(n.attrs).length) {
      var kv = h('table', { class: 'kv-table' });
      Object.keys(n.attrs).forEach(function (k) {
        var v = n.attrs[k];
        kv.appendChild(h('tr', null, h('th', { text: k }), h('td', null, typeof v === 'object' && v !== null ? mono(JSON.stringify(v)) : (v === null || v === undefined ? h('span', { class: 'missing-note', text: 'missing / not recorded' }) : String(v)))));
      });
      box.appendChild(kv);
    }
    var edges = (bundle.dag && bundle.dag.edges) || [];
    var incoming = edges.filter(function (e) { return e.to === n.id; });
    var outgoing = edges.filter(function (e) { return e.from === n.id; });
    if (incoming.length || outgoing.length) {
      var connBox = h('div', { class: 'connections' }, h('h4', { text: 'Connections' }));
      function connRow(e, dir) {
        var otherId = dir === 'in' ? e.from : e.to;
        var other = nodeById(otherId);
        return h('div', { class: 'conn-row' },
          h('span', { class: 'conn-dir', text: dir === 'in' ? 'from' : 'to' }),
          h('button', { class: 'conn-node', type: 'button', text: other ? (other.label || otherId) : otherId, onclick: function () { selectNode(otherId); } }),
          statusChip(e.status),
          stateBadge(e.state),
          h('div', { class: 'conn-label', text: (e.kind ? e.kind + ' · ' : '') + (e.label || '') })
        );
      }
      incoming.forEach(function (e) { connBox.appendChild(connRow(e, 'in')); });
      outgoing.forEach(function (e) { connBox.appendChild(connRow(e, 'out')); });
      box.appendChild(connBox);
    }
    (n.stage_ids || []).forEach(function (sid) {
      var s = stageById(sid);
      if (!s) return;
      box.appendChild(h('div', { style: 'margin-top:12px' },
        h('div', { class: 'card-head-left' }, h('h4', { text: 'Stage receipt · ' + s.id }), statusChip(s.status), stateBadge(s.state)),
        h('div', { class: 'small muted', text: s.status_detail || '' }),
        h('table', { class: 'kv-table' },
          h('tr', null, h('th', { text: 'Ledger seq' }), h('td', null, s.seq === null || s.seq === undefined ? 'missing / not recorded' : String(s.seq) + ' · ' + (s.timestamp || ''))),
          h('tr', null, h('th', { text: 'Entry hash' }), h('td', null, hashSpan(s.ledger_entry_hash))),
          h('tr', null, h('th', { text: 'Receipt file' }), h('td', null, s.artifact ? mono(s.artifact.path) + ' · ' + hashSpan(s.artifact.sha256, 'tiny') : 'no receipt file')),
          h('tr', null, h('th', { text: 'Checks' }), h('td', null, h('ul', { class: 'checks-list' }, (s.checks || []).map(function (c) {
            return h('li', null, statusChip(c.status), h('span', { class: 'strong', text: c.label }), h('span', { class: 'check-detail', text: c.detail || '' }));
          })))),
          h('tr', null, h('th', { text: 'Metrics' }), h('td', null, (s.metrics || []).length ? h('ul', { class: 'checks-list' }, s.metrics.map(function (m) {
            return h('li', null, h('span', { class: 'strong', text: m.label }), h('span', { class: 'check-detail', text: ': ' + fmtNum(m.value) + (m.unit ? ' ' + m.unit : '') + (m.note ? ' · ' + m.note : '') }));
          })) : h('span', { class: 'muted small', text: 'no metrics recorded' })))
        )
      ));
    });
    if (n.evidence_ids && n.evidence_ids.length) {
      box.appendChild(h('div', { style: 'margin-top:10px' }, h('h4', { text: 'Evidence IDs' }), evChips(n.evidence_ids)));
    }
  }

  // -------------------------------------------------------------------------
  // Timeline
  // -------------------------------------------------------------------------
  function renderTimeline() {
    var panel = byId('panel-timeline');
    clear(panel);
    var events = bundle.timeline || [];
    panel.appendChild(h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' }, h('h2', { text: 'Causal timeline' }), stateBadge('RECORDED')),
      h('span', { class: 'muted small', text: events.length + ' recorded events · sources: guest / host / mock-c2 / observer' })
    ));
    panel.appendChild(h('p', { class: 'panel-desc', text: 'Every event comes from a recorded ledger timestamp, recorded guest output or the committed mock-C2 sample. No event is invented or back-filled.' }));

    // causal chain summary from recorded data
    var chainCard = h('div', { class: 'card card-accent' }, h('div', { class: 'card-head' }, h('h3', { text: 'Recorded causal chain' }), stateBadge('RECORDED')));
    var chain = h('div', { class: 'causal-chain' });
    var bashEvents = events.filter(function (e) { return e.kind === 'guest.bash_history'; });
    function addChain(text, cls, badge) {
      if (chain.childNodes.length) chain.appendChild(h('span', { class: 'chain-arrow', text: '→' }));
      chain.appendChild(h('span', { class: 'chain-step ' + (cls || '') }, badge || null, ' ', text));
    }
    if (bashEvents.length) {
      bashEvents.forEach(function (e) { addChain(truncate(e.detail.replace('recorded command: ', ''), 78), '', stateBadge('RECORDED')); });
    }
    var ana = stageById('analysis');
    if (ana && ana.receipt && ana.receipt.findings) {
      var f = ana.receipt.findings;
      addChain('analysis: pslist rows ' + fmtNum(f.pslist_rows) + ' · sockstat rows ' + fmtNum(f.sockstat_rows) + ' · YARA ' + fmtNum(f.yara_rule_hits) + ' rule hit', '', stateBadge('RECORDED'));
    }
    var rep = stageById('replay');
    if (rep && rep.status !== 'not-run') {
      addChain('replay: ' + (rep.status_detail || ''), '', stateBadge('RECORDED'));
    } else {
      var forkStage = stageById('fork-acquisition');
      if (forkStage) addChain('isolation probe: acquisition fork blocked; control/same-network forks reached mock C2', '', stateBadge('SIMULATED'));
    }
    var con = stageById('containment');
    if (con && con.status !== 'not-run') addChain('containment: ' + (con.status_detail || ''), '', stateBadge('RECORDED'));
    var rem = stageById('remediation');
    if (rem && rem.status !== 'not-run') addChain('remediation: ' + (rem.status_detail || ''), '', stateBadge('RECORDED'));
    chainCard.appendChild(chain);
    panel.appendChild(chainCard);

    var filters = h('div', { class: 'timeline-filters', role: 'group', 'aria-label': 'Filter timeline by source' });
    ['all', 'guest', 'host', 'mock-c2', 'observer'].forEach(function (src) {
      filters.appendChild(h('button', {
        class: 'filter-btn', type: 'button', 'aria-pressed': state.timelineFilter === src ? 'true' : 'false',
        text: src === 'all' ? 'All sources (' + events.length + ')' : src + ' (' + events.filter(function (e) { return e.source === src; }).length + ')',
        onclick: function () { state.timelineFilter = src; renderTimeline(); },
      }));
    });
    panel.appendChild(filters);

    var list = h('div', { class: 'timeline-list', id: 'timeline-list', role: 'list' });
    var filtered = events.filter(function (e) { return state.timelineFilter === 'all' || e.source === state.timelineFilter; });
    if (!filtered.length) list.appendChild(h('div', { class: 'notrun-banner', text: 'No events for this source filter.' }));
    filtered.forEach(function (e, idx) {
      var item = h('div', { class: 'timeline-item', role: 'listitem', tabindex: '0', dataset: { index: idx } },
        h('div', { class: 'timeline-time', text: e.time || 'time missing / not recorded' }),
        h('div', { class: 'timeline-src' },
          h('span', { class: 'src-badge src-' + String(e.source || 'observer').replace(/[^a-z0-9-]/gi, ''), text: e.source || 'observer' }),
          stateBadge(e.state || 'RECORDED')
        ),
        h('div', null,
          h('div', { class: 'timeline-title', text: e.title || e.kind }),
          h('div', { class: 'timeline-detail', text: e.detail || '' }),
          h('div', { class: 'timeline-meta' },
            statusChip(e.status || 'pass'),
            mono(e.kind || '', 'tiny'),
            evChips(e.evidence_ids || [])
          )
        )
      );
      item.addEventListener('keydown', function (ev) {
        if (ev.key === 'ArrowDown' || ev.key === 'ArrowUp') {
          ev.preventDefault();
          var items = Array.prototype.slice.call(document.querySelectorAll('#timeline-list .timeline-item'));
          var cur = items.indexOf(item);
          var next = ev.key === 'ArrowDown' ? Math.min(items.length - 1, cur + 1) : Math.max(0, cur - 1);
          if (items[next]) items[next].focus();
        } else if ((ev.key === 'Enter' || ev.key === ' ') && e.evidence_ids && e.evidence_ids.length) {
          ev.preventDefault();
          focusEvidence(e.evidence_ids[0]);
        }
      });
      list.appendChild(item);
    });
    panel.appendChild(list);
  }

  // -------------------------------------------------------------------------
  // Evidence
  // -------------------------------------------------------------------------
  function renderEvidence() {
    var panel = byId('panel-evidence');
    clear(panel);
    var items = bundle.evidence || [];
    panel.appendChild(h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' }, h('h2', { text: 'Evidence table' }), stateBadge('RECORDED')),
      h('span', { class: 'muted small', id: 'evidence-count', text: items.length + ' evidence items' })
    ));
    panel.appendChild(h('p', { class: 'panel-desc', text: 'Evidence IDs, SHA-256 hashes and relative artifact paths. Raw memory dumps and private keys are never included — hashes and metadata only.' }));

    if (bundle.missing_evidence && bundle.missing_evidence.length) {
      panel.appendChild(h('div', { class: 'card card-warn' },
        h('div', { class: 'card-head' }, h('h3', { text: 'Missing evidence / not recorded' }), stateBadge('NOT RUN')),
        h('ul', { class: 'caveat-list' }, bundle.missing_evidence.map(function (m) { return h('li', { text: m }); }))
      ));
    }

    var toolbar = h('div', { class: 'evidence-toolbar' });
    var search = h('input', { class: 'search-input', type: 'search', placeholder: 'Filter evidence by ID, label, kind, path or hash…', 'aria-label': 'Filter evidence', value: state.evidenceQuery });
    search.addEventListener('input', function () { state.evidenceQuery = search.value; filterEvidenceRows(); });
    toolbar.appendChild(search);
    toolbar.appendChild(h('span', { class: 'muted small', text: 'Click a row to expand excerpt / full hash / note.' }));
    panel.appendChild(toolbar);

    var wrap = h('div', { class: 'table-wrap', id: 'evidence-table-wrap' });
    var table = h('table', { class: 'data-table', id: 'evidence-table' });
    table.appendChild(h('thead', null, h('tr', null, ['Evidence ID', 'Kind', 'Label', 'Artifact path', 'SHA-256', 'Bytes', 'Stage', 'Present'].map(function (t) { return h('th', { text: t }); }))));
    var tbody = h('tbody');
    items.forEach(function (it) {
      var row = h('tr', { class: 'ev-row', dataset: { eid: it.id }, tabindex: '0' },
        h('td', null, mono(it.id, 'small')),
        h('td', null, h('span', { class: 'chip', text: it.kind })),
        h('td', { text: it.label }),
        h('td', null, mono(it.path, 'small')),
        h('td', null, hashSpan(it.sha256, 'tiny'), it.match === false ? h('div', { class: 'missing-note tiny', text: 'recorded hash mismatch' }) : (it.match === true ? h('div', { class: 'tiny', style: 'color:#9ff3d2', text: 'matches recorded hash' }) : null)),
        h('td', { class: 'num', text: it.bytes === null || it.bytes === undefined ? '—' : fmtNum(it.bytes) }),
        h('td', null, it.stage_id ? mono(it.stage_id, 'tiny') : h('span', { class: 'muted', text: '—' })),
        h('td', null, it.present ? h('span', { class: 'chip chip-pass', text: 'present' }) : h('span', { class: 'chip chip-missing', text: 'not included' }))
      );
      var detailRow = h('tr', { class: 'ev-detail-row', hidden: !state.expandedEvidence[it.id] },
        h('td', { colspan: '8' },
          h('div', { class: 'small' },
            h('div', null, h('span', { class: 'muted', text: 'Full SHA-256: ' }), hashSpan(it.sha256), it.sha256 ? copyBtn(it.sha256, 'sha256') : null),
            it.file_sha256 ? h('div', { class: 'muted tiny', text: 'artifact file sha256: ' + it.file_sha256 }) : null,
            it.hash_kind && it.hash_kind !== 'file_sha256' ? h('div', { class: 'muted tiny', text: 'hash kind: ' + it.hash_kind }) : null,
            it.note ? h('div', { class: 'small muted', text: it.note }) : null,
            it.excerpt ? h('pre', { class: 'excerpt', text: it.excerpt }) : null
          )
        )
      );
      function toggle() {
        state.expandedEvidence[it.id] = !state.expandedEvidence[it.id];
        detailRow.hidden = !state.expandedEvidence[it.id];
      }
      row.addEventListener('click', toggle);
      row.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(); } });
      tbody.appendChild(row);
      tbody.appendChild(detailRow);
    });
    table.appendChild(tbody);
    wrap.appendChild(table);
    panel.appendChild(wrap);
  }
  function filterEvidenceRows() {
    var q = state.evidenceQuery.trim().toLowerCase();
    var rows = document.querySelectorAll('#evidence-table tr.ev-row');
    var shown = 0;
    Array.prototype.forEach.call(rows, function (row) {
      var text = row.textContent.toLowerCase();
      var match = !q || text.indexOf(q) >= 0;
      row.hidden = !match;
      var detail = row.nextElementSibling;
      if (detail && detail.classList.contains('ev-detail-row')) detail.hidden = !match || !state.expandedEvidence[row.dataset.eid];
      if (match) shown++;
    });
    var count = byId('evidence-count');
    if (count) count.textContent = shown + ' of ' + (bundle.evidence || []).length + ' evidence items';
  }
  function focusEvidence(eid) {
    showTab('evidence');
    state.evidenceQuery = '';
    var search = document.querySelector('.search-input');
    if (search) search.value = '';
    filterEvidenceRows();
    var row = document.querySelector('#evidence-table tr.ev-row[data-eid="' + cssEscape(eid) + '"]');
    if (!row) { toast('Evidence ' + eid + ' not found in this bundle'); return; }
    state.expandedEvidence[eid] = true;
    var detail = row.nextElementSibling;
    if (detail && detail.classList.contains('ev-detail-row')) detail.hidden = false;
    row.classList.add('is-highlight');
    if (row.scrollIntoView) row.scrollIntoView({ behavior: 'smooth', block: 'center' });
    row.focus();
    setTimeout(function () { row.classList.remove('is-highlight'); }, 2400);
  }

  // -------------------------------------------------------------------------
  // Records
  // -------------------------------------------------------------------------
  function renderRecords() {
    var panel = byId('panel-records');
    clear(panel);
    var rec = bundle.records || {};
    panel.appendChild(h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' }, h('h2', { text: 'Records, matched records & first divergence' }), stateBadge('RECORDED')),
      h('span', { class: 'muted small', text: 'reconstructed strictly from recorded data' })
    ));
    panel.appendChild(h('p', { class: 'panel-desc', text: rec.note || '' }));

    if (rec.replay_not_run) {
      panel.appendChild(h('div', { class: 'notrun-banner' },
        h('strong', { text: 'Replay stage: NOT RUN in this case. ' }),
        'No replay ledger entry exists, so there are no R1/R2/R1b attempt counts. The branch cards below show recorded isolation-probe records and remediation probe outcomes only — not a replay differential.'
      ));
    }

    var fd = rec.first_divergence || {};
    var fdCard = h('div', { class: 'divergence' },
      h('div', { class: 'card-head' },
        h('h3', { text: 'First divergence' }),
        fd.present ? h('span', { class: 'chip chip-pass', text: 'RECORDED' }) : h('span', { class: 'chip chip-notrun', text: 'NOT PRESENT' })
      ),
      h('p', { class: 'small', text: fd.detail || 'no divergence recorded' }),
      fd.fields && Object.keys(fd.fields).length ? h('div', { class: 'divergence-fields' }, Object.keys(fd.fields).map(function (k) {
        return h('div', { class: 'divergence-field' }, h('div', { class: 'meta-label', text: k }), h('div', { class: 'mono small', text: fmtNum(fd.fields[k]) }));
      })) : null,
      fd.evidence_ids && fd.evidence_ids.length ? h('div', { style: 'margin-top:8px' }, evChips(fd.evidence_ids)) : null
    );
    panel.appendChild(fdCard);

    var branches = rec.branches || [];
    panel.appendChild(h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Branch outcomes (witness / control / unmodified / patched)' }), h('span', { class: 'muted small', text: branches.length + ' branch records' })),
      h('div', { class: 'branch-grid' }, branches.map(function (b) {
        return h('div', { class: 'branch-card' },
          h('div', { class: 'branch-head' },
            h('span', { class: 'outcome-chip outcome-' + String(b.outcome || 'not-run').replace(/[^a-z-]/gi, ''), text: String(b.outcome || 'not-run') }),
            statusChip(b.status)
          ),
          h('div', { class: 'strong small', text: b.label }),
          h('div', { class: 'small muted', text: 'branch: ' + (b.branch || 'n/a') + (b.egress ? ' · egress ' + b.egress : '') + (b.network ? ' · network ' + b.network : '') }),
          h('table', { class: 'kv-table' },
            h('tr', null, h('th', { text: 'Result' }), h('td', null, b.result || 'missing / not recorded')),
            h('tr', null, h('th', { text: 'Expected' }), h('td', { text: b.expected || 'missing / not recorded' })),
            h('tr', null, h('th', { text: 'Attempts / answered' }), h('td', null, fmtNum(b.attempts) + ' / ' + fmtNum(b.answered))),
            h('tr', null, h('th', { text: 'Matched records' }), h('td', null, (b.matched_records || []).map(function (m) { return h('div', { class: 'record-mono', text: m }); }))),
            h('tr', null, h('th', { text: 'Missing records' }), h('td', null, (b.missing_records || []).length ? b.missing_records.map(function (m) { return h('div', { class: 'missing-note small', text: m }); }) : h('span', { class: 'muted', text: 'none recorded' }))),
            h('tr', null, h('th', { text: 'Duplicate records' }), h('td', null, (b.duplicate_records || []).length ? b.duplicate_records.map(function (m) { return h('div', { class: 'small', text: m }); }) : h('span', { class: 'muted', text: 'none recorded' })))
          ),
          b.note ? h('p', { class: 'small muted', text: b.note }) : null,
          b.evidence_ids && b.evidence_ids.length ? h('div', { style: 'margin-top:6px' }, evChips(b.evidence_ids)) : null
        );
      }))
    ));

    var rr = rec.request_response || [];
    panel.appendChild(h('div', { class: 'card' },
      h('div', { class: 'card-head' },
        h('h3', { text: 'Request / response records' }),
        h('span', { class: 'muted small', text: rr.length ? rr.length + ' recorded lines in bundle' + (rec.request_response_total_recorded ? ' · ' + rec.request_response_total_recorded + ' total connections recorded in controls/summary' : '') : 'none in bundle' })
      ),
      rr.length ? h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
        h('thead', null, h('tr', null, ['Record ID', 'Time', 'Source', 'Host', 'Peer', 'Request', 'Response', 'Matched'].map(function (t) { return h('th', { text: t }); }))),
        h('tbody', null, rr.map(function (r) {
          return h('tr', null,
            h('td', null, mono(r.id, 'tiny')),
            h('td', { class: 'mono tiny', text: r.time || 'missing' }),
            h('td', null, h('span', { class: 'src-badge src-' + String(r.source || '').replace(/[^a-z-]/gi, ''), text: r.source || 'mock-c2' })),
            h('td', { text: r.host || '—' }),
            h('td', { class: 'mono tiny', text: r.peer || '—' }),
            h('td', { class: 'record-mono', text: r.request || '' }),
            h('td', { text: r.response || '' }),
            h('td', null, r.matched ? h('span', { class: 'chip chip-pass', text: 'matched' }) : h('span', { class: 'chip chip-warn', text: 'unmatched' }))
          );
        }))
      )) : h('div', { class: 'notrun-banner', text: 'No raw request/response log content in this bundle (recorded hash only where applicable).' })
    ));

    panel.appendChild(h('div', { class: 'grid grid-2' },
      h('div', { class: 'card card-warn' }, h('h3', { text: 'Missing records (explicit)' }), h('ul', { class: 'caveat-list' }, (rec.missing_records || []).map(function (m) { return h('li', { text: m }); }))),
      h('div', { class: 'card' }, h('h3', { text: 'Duplicate records' }), h('ul', { class: 'caveat-list' }, (rec.duplicate_records || []).map(function (m) { return h('li', { text: m }); })))
    ));
  }

  // -------------------------------------------------------------------------
  // Outcomes
  // -------------------------------------------------------------------------
  function renderOutcomes() {
    var panel = byId('panel-outcomes');
    clear(panel);
    var c = bundle.case || {};
    panel.appendChild(h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' }, h('h2', { text: 'Outcomes & verdicts' }), stateBadge('RECORDED')),
      h('span', { class: 'status-chip status-' + String(c.verdict ? c.verdict.overall : 'unknown'), text: 'OVERALL: ' + String(c.verdict ? c.verdict.overall : 'unknown').toUpperCase() })
    ));
    panel.appendChild(h('p', { class: 'panel-desc', text: (c.verdict && c.verdict.basis) || '' }));
    panel.appendChild(h('div', { class: 'outcome-grid' }, (bundle.outcomes || []).map(function (o) {
      return h('div', { class: 'outcome-card ' + (o.status === 'fail' ? 'is-fail' : o.status === 'not-run' ? 'is-notrun' : '') },
        h('div', { class: 'outcome-card-top' },
          h('span', { class: 'strong small', text: o.label }),
          h('div', { class: 'panel-head-left' }, stateBadge(o.state), statusChip(o.status))
        ),
        h('div', { class: 'small muted', text: o.summary || '' }),
        o.evidence_ids && o.evidence_ids.length ? h('div', null, evChips(o.evidence_ids)) : null
      );
    })));
    var selfChecks = stageById('self-checks');
    if (selfChecks && selfChecks.checks && selfChecks.checks.length) {
      panel.appendChild(h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h3', { text: 'Negative-control self-checks (recorded)' }), stateBadge('RECORDED'), statusChip(selfChecks.status)),
        h('ul', { class: 'checks-list' }, selfChecks.checks.map(function (ch) {
          return h('li', null, statusChip(ch.status), h('span', { class: 'strong', text: ch.label }), h('span', { class: 'check-detail', text: ch.detail || '' }));
        }))
      ));
    }
    panel.appendChild(h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Caveats & honest limits' }), stateBadge('RECORDED')),
      h('ul', { class: 'caveat-list' }, (c.caveats || []).map(function (x) { return h('li', { text: x }); }))
    ));
  }

  // -------------------------------------------------------------------------
  // Verify
  // -------------------------------------------------------------------------
  function checkStatusChip(status) {
    var raw = String(status || 'missing').toLowerCase();
    return h('span', { class: 'status-chip status-' + raw, text: raw.toUpperCase() });
  }
  function renderVerify() {
    var panel = byId('panel-verify');
    clear(panel);
    var live = state.liveResult || runInPageVerifier();
    var build = state.buildResult;
    var ver = bundle.verification || {};
    var st = String(live.state || 'unknown').toLowerCase();

    panel.appendChild(h('div', { class: 'panel-head' },
      h('div', { class: 'panel-head-left' }, h('h2', { text: 'Independent offline verification' }), stateBadge('LIVE'), stateBadge('RECORDED')),
      h('span', { class: 'muted small', text: 'No login · no cluster credentials · no network · out-of-band key + TSA root pins from page config (not the bundle)' })
    ));

    var banner = h('div', { class: 'verify-banner verify-state-' + st, id: 'verify-banner' },
      h('div', null,
        h('div', { class: 'verify-state-label', text: (V.STATE_LABEL && V.STATE_LABEL[st]) || st.toUpperCase() }),
        h('div', { class: 'verify-reason', text: live.reason || '' }),
        h('div', { class: 'verify-reason-code', text: 'reason_code=' + (live.reason_code || 'unknown') + ' · entries=' + fmtNum(live.entries) + ' · case=' + (live.case || 'n/a') })
      ),
      h('div', { class: 'panel-head-left' },
        stateBadge('LIVE'),
        h('button', { class: 'btn btn-accent', type: 'button', text: 'Run in-page verifier again', onclick: function () { runInPageVerifier(); renderHeader(); renderVerify(); toast('In-page verifier re-ran: ' + String(currentResult().state || '').toUpperCase() + ' (' + currentResult().reason_code + ')'); } })
      )
    );
    panel.appendChild(banner);

    if (st === 'unanchored') {
      panel.appendChild(h('div', { class: 'card card-warn' },
        h('p', { class: 'small' },
          h('strong', { text: 'Why not VALID? ' }),
          'The ledger chain, Ed25519 signatures, checkpoint and Merkle root verify, but the bundle is not fully externally anchored: ',
          live.reason_code === 'anchor_absent' ? 'no RFC 3161 timestamp token (checkpoint.tsr / checkpoint.anchor.json) is present in this case. The checkpoint is signed by the case key but not externally timestamped.' : (live.reason || 'anchor signature could not be verified offline.')
        )
      ));
    }

    // Python vs JS comparison
    var agree = build && build.state === live.state && build.reason_code === live.reason_code;
    panel.appendChild(h('div', { class: 'card' },
      h('div', { class: 'card-head' },
        h('h3', { text: 'Two independent verifiers' }),
        h('span', { class: 'agreement ' + (agree ? 'agreement-agree' : 'agreement-disagree'), text: agree ? 'Python and JavaScript verifiers AGREE' : (build ? 'VERIFIERS DISAGREE — treat as unverified' : 'build-time result unavailable') })
      ),
      h('div', { class: 'verifier-compare' },
        h('div', { class: 'verifier-card' },
          h('h4', null, 'Recorded at build time · Python ', stateBadge('RECORDED')),
          h('div', null, h('span', { class: 'verify-state-label verify-state-' + String(build ? build.state : 'unknown'), text: String(build ? build.state : 'unknown').toUpperCase() })),
          h('div', { class: 'small muted', text: build ? ('reason_code=' + build.reason_code + ' · ' + build.reason) : 'no build-time result recorded' }),
          h('div', { class: 'tiny muted', style: 'margin-top:4px', text: 'viewer/verify.py · pure-Python RFC 8032 Ed25519 + SHA-256 + DER/CMS' })
        ),
        h('div', { class: 'verifier-card' },
          h('h4', null, 'Computed now in this browser · JavaScript ', stateBadge('LIVE')),
          h('div', null, h('span', { class: 'verify-state-label verify-state-' + st, text: String(live.state || 'unknown').toUpperCase() })),
          h('div', { class: 'small muted', text: 'reason_code=' + live.reason_code + ' · ' + live.reason }),
          h('div', { class: 'tiny muted', style: 'margin-top:4px', text: 'viewer/verify.js · pure-JS Ed25519 + SHA-256/384/512 + DER/CMS · zero network' })
        )
      )
    ));

    // checks table
    var pyChecks = (build && build.checks) || [];
    var jsChecks = live.checks || [];
    var order = [];
    var map = {};
    pyChecks.forEach(function (c) { if (!map[c.id]) { map[c.id] = {}; order.push(c.id); } map[c.id].py = c; });
    jsChecks.forEach(function (c) { if (!map[c.id]) { map[c.id] = {}; order.push(c.id); } map[c.id].js = c; });
    panel.appendChild(h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Verification checks' }), h('span', { class: 'muted small', text: order.length + ' checks · distinct states, not a binary green badge' })),
      h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
        h('thead', null, h('tr', null, ['Check', 'Label', 'Python (build)', 'JavaScript (live)', 'Detail'].map(function (t) { return h('th', { text: t }); }))),
        h('tbody', null, order.map(function (id) {
          var py = map[id].py, js = map[id].js;
          var label = (js && js.label) || (py && py.label) || id;
          var detail = (js && js.detail) || (py && py.detail) || '';
          return h('tr', null,
            h('td', null, mono(id, 'tiny')),
            h('td', { text: label }),
            h('td', null, py ? checkStatusChip(py.status) : h('span', { class: 'muted', text: '—' })),
            h('td', null, js ? checkStatusChip(js.status) : h('span', { class: 'muted', text: '—' })),
            h('td', { class: 'small', text: detail })
          );
        }))
      ))
    ));

    // facts
    var led = ver.ledger || {};
    var cp = ver.checkpoint || {};
    var cpContent = cp.content || {};
    var pk = ver.pubkey || {};
    var anchor = ver.anchor || {};
    var pins = window.__VIRTAX_PINS__ || {};
    var pinSource = pins.source || {};
    var factsCard = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Ledger, checkpoint, pinned key & anchor facts' }), stateBadge('RECORDED')),
      h('div', { class: 'verify-grid' },
        h('div', { class: 'anchor-box' },
          h('h4', { text: 'Ledger' }),
          factRow('Path', led.path || 'ledger.jsonl'),
          factRow('Entries', led.entries !== undefined ? led.entries : (live.entries || 'missing')),
          factRow('Case', live.case || cpContent.case || 'missing'),
          factRow('File sha256', led.sha256),
          factRow('Head hash', live.head_hash || cpContent.head_hash),
          factRow('Head seq', live.head_seq !== undefined ? live.head_seq : cpContent.head_seq),
          factRow('Merkle root (recomputed)', live.merkle_root),
          factRow('Pinned key (bundle claim)', pk.pinned),
          factRow('Key fingerprint', pk.fingerprint),
          factRow('Out-of-band key pin', pins.pubkey),
          factRow('Key pin source', pinSource.pubkey)
        ),
        h('div', { class: 'anchor-box' },
          h('h4', { text: 'Signed Merkle checkpoint' }),
          cp.present === false ? h('p', { class: 'missing-note', text: 'checkpoint missing / not recorded — tail truncation is not detectable' }) : null,
          factRow('Tree size', cpContent.tree_size),
          factRow('Head seq', cpContent.head_seq),
          factRow('Head hash', cpContent.head_hash),
          factRow('Root', cpContent.root),
          factRow('Checkpoint hash', cpContent.checkpoint_hash),
          factRow('Time', cpContent.time),
          factRow('File sha256', cp.sha256)
        ),
        h('div', { class: 'anchor-box ' + (anchor.present ? '' : 'is-absent') },
          h('h4', { text: 'RFC 3161 external anchor' }),
          anchor.present ? null : h('p', { class: 'missing-note', text: 'UNANCHORED — no checkpoint.tsr / checkpoint.anchor.json in this bundle. The checkpoint is signed but not externally timestamped.' }),
          factRow('State', live.anchor && live.anchor.state ? live.anchor.state : (anchor.present ? 'present' : 'absent')),
          factRow('Externally anchored', live.anchor && live.anchor.state === 'valid' ? 'yes — RFC 3161 token + CMS chain to pinned root' : 'no'),
          factRow('TSA URL', anchor.manifest && anchor.manifest.tsa_url),
          factRow('Token path', anchor.tsr_path || 'missing'),
          factRow('Token sha256', (live.anchor && live.anchor.token_sha256) || anchor.tsr_sha256),
          factRow('Token bytes', live.anchor && live.anchor.token_bytes),
          factRow('genTime', (live.anchor && live.anchor.gen_time) || (anchor.manifest && anchor.manifest.gen_time)),
          factRow('Policy OID', (live.anchor && live.anchor.policy_oid) || (anchor.manifest && anchor.manifest.policy_oid)),
          factRow('messageImprint', (live.anchor && live.anchor.imprint_hex) || null),
          factRow('TSA signer', (live.anchor && live.anchor.tsa_signer_cn) || (anchor.manifest && anchor.manifest.tsa_subject)),
          factRow('Pinned TSA root sha256', (live.anchor && live.anchor.tsa_root_sha256) || (anchor.manifest && anchor.manifest.tsa_root_sha256)),
          factRow('Out-of-band TSA root pins', live.pins && live.pins.tsa_roots && live.pins.tsa_roots.length ? live.pins.tsa_roots.join(', ') : null),
          factRow('TSA pin source', pinSource.tsa_roots && pinSource.tsa_roots.length ? pinSource.tsa_roots.join(', ') : null),
          factRow('TSA signature', live.anchor && live.anchor.signature_verified ? 'verified offline (CMS + chain to pinned root)' : (anchor.present ? 'NOT VERIFIED — ' + (live.reason_code || 'unverified') : 'absent')),
          factRow('Manifest checked', live.anchor && live.anchor.manifest_checked !== undefined ? String(live.anchor.manifest_checked) : null),
          (live.openssl_command || anchor.openssl_command) ? h('div', null,
            h('div', { class: 'meta-label', style: 'margin-top:6px', text: 'Independent openssl check' }),
            h('div', { class: 'cmd-block', text: live.openssl_command || anchor.openssl_command }),
            copyBtn(live.openssl_command || anchor.openssl_command, 'openssl command')
          ) : null
        )
      )
    );
    panel.appendChild(factsCard);

    // tamper self checks
    var tsc = ver.tamper_self_checks || {};
    panel.appendChild(h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Recorded tamper / truncation self-checks' }), stateBadge('RECORDED')),
      Object.keys(tsc).length ? h('table', { class: 'kv-table' }, Object.keys(tsc).map(function (k) {
        var v = tsc[k];
        return h('tr', null, h('th', { text: k }), h('td', null, typeof v === 'object' && v !== null ? mono(JSON.stringify(v)) : fmtNum(v)));
      })) : h('p', { class: 'missing-note', text: 'No tamper/truncation self-check results recorded in this bundle.' })
    ));

    // artifacts table (dedupe ledger entries)
    var arts = (ver.artifacts || []).filter(function (a) { return a.role !== 'ledger_entry'; });
    panel.appendChild(h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Bundle artifacts (roles, paths, sha256, presence)' }), stateBadge('RECORDED')),
      h('div', { class: 'table-wrap' }, h('table', { class: 'data-table' },
        h('thead', null, h('tr', null, ['Role', 'Path', 'SHA-256', 'Bytes', 'Present'].map(function (t) { return h('th', { text: t }); }))),
        h('tbody', null, arts.map(function (a) {
          return h('tr', null,
            h('td', null, h('span', { class: 'chip', text: a.role })),
            h('td', null, mono(a.path, 'small')),
            h('td', null, hashSpan(a.sha256, 'tiny')),
            h('td', { class: 'num', text: a.bytes === null || a.bytes === undefined ? '—' : fmtNum(a.bytes) }),
            h('td', null, a.present ? h('span', { class: 'chip chip-pass', text: 'present' }) : h('span', { class: 'chip chip-missing', text: 'not included' }))
          );
        }))
      ))
    ));

    // offline commands
    var bundleName = (bundle.case && bundle.case.id ? bundle.case.id : 'case') + '.bundle.json';
    panel.appendChild(h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h3', { text: 'Verify this bundle yourself offline' }), stateBadge('LIVE')),
      h('p', { class: 'small muted', text: 'No pip installs, no network, no cluster credentials. Trust anchors are out-of-band: this page pins the case public key and TSA root certificate(s) in its page config (never read from the bundle). The bundle embeds the ledger, checkpoint, sealed public key and (when present) the RFC 3161 token + manifest for verification.' }),
      h('div', { class: 'cmd-block', text: 'python3 viewer/verify.py ' + bundleName + ' --pubkey <out-of-band case.pub> --tsa-root <pinned-tsa-root.pem> --json' }),
      h('div', { class: 'cmd-block', text: 'node -e "const v=require(\'./viewer/verify.js\'); const fs=require(\'fs\'); const b=require(\'./' + bundleName + '\'); console.log(v.verifyBundle(b,{pubkey:\'<out-of-band-case-pub-hex>\',tsa_roots:[fs.readFileSync(\'<pinned-tsa-root.pem>\',\'utf8\')]}).state)"' }),
      live.openssl_command ? h('div', { class: 'cmd-block', text: live.openssl_command }) : null
    ));
  }
  function factRow(label, value) {
    return h('div', { class: 'artifact-line' },
      h('span', { class: 'meta-label', style: 'min-width:140px', text: label }),
      h('span', { class: 'artifact-hash', style: 'color:#d6e4fb', text: value === null || value === undefined || value === '' ? 'missing / not recorded' : String(value) })
    );
  }

  // -------------------------------------------------------------------------
  // Tabs
  // -------------------------------------------------------------------------
  var RENDERERS = { overview: renderOverview, dag: renderDag, timeline: renderTimeline, evidence: renderEvidence, records: renderRecords, outcomes: renderOutcomes, verify: renderVerify };
  function showTab(name) {
    if (!RENDERERS[name]) name = 'overview';
    state.tab = name;
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (tab) {
      var active = tab.dataset.tab === name;
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
      tab.tabIndex = active ? 0 : -1;
    });
    Array.prototype.forEach.call(document.querySelectorAll('.panel'), function (p) {
      p.hidden = p.id !== 'panel-' + name;
    });
    var panel = byId('panel-' + name);
    if (panel && panel.childNodes.length === 0) RENDERERS[name]();
    if (panel && name !== 'dag') panel.focus({ preventScroll: true });
  }
  function renderAll() {
    renderHeader();
    ['overview', 'dag', 'timeline', 'evidence', 'records', 'outcomes', 'verify'].forEach(function (name) {
      if (byId('panel-' + name).childNodes.length || name === 'overview') RENDERERS[name]();
    });
    filterEvidenceRows();
  }

  // -------------------------------------------------------------------------
  // 30-second guided tour
  // -------------------------------------------------------------------------
  var TOUR = [
    { tab: 'overview', target: '#overview-hero', title: 'What happened', text: 'A controlled incident on the original machine becomes a live point, an egress-isolated forensic fork, an acquired and analysed memory image, and an offline-verifiable ledger. RECORDED marks sealed artifacts; SIMULATED marks the mock C2 scenario; NOT RUN marks stages absent from this case.' },
    { tab: 'dag', target: '#dag-svg-wrap', title: 'Original + fork DAG', text: 'Original → point → acquisition fork → analyst, with replay branches, containment, patched/proof/cold-boot twins and the mock C2. Click or press Enter on any node for its exact ledger seq, entry hash, stage receipt and evidence IDs.' },
    { tab: 'timeline', target: '#timeline-list', title: 'Causal timeline', text: 'Events come from recorded ledger timestamps, recorded guest output and the committed mock-C2 sample — never invented. Filter by guest, host, mock-c2 or observer.' },
    { tab: 'evidence', target: '#evidence-table-wrap', title: 'Evidence IDs & artifacts', text: 'Every evidence ID maps to a relative artifact path and SHA-256. Raw memory dumps and private keys are never included; missing evidence is listed explicitly.' },
    { tab: 'verify', target: '#verify-banner', title: 'Independent verification', text: 'The in-page JavaScript verifier recomputes TCJ, hashes, Ed25519 signatures, Merkle root/inclusion and the RFC 3161 anchor now, and is compared against the Python build-time result. States are distinct: VALID, UNANCHORED, INVALID, INCOMPLETE or UNKNOWN — never a binary green badge.' },
  ];
  function openTour() {
    state.tourStep = 0;
    byId('tour-overlay').hidden = false;
    applyTourStep();
  }
  function closeTour() {
    stopTourTimer();
    state.tourStep = -1;
    byId('tour-overlay').hidden = true;
    clearHighlight();
  }
  function clearHighlight() {
    Array.prototype.forEach.call(document.querySelectorAll('.tour-highlight'), function (el) { el.classList.remove('tour-highlight'); });
  }
  function stopTourTimer() {
    if (state.tourTimer) { clearInterval(state.tourTimer); state.tourTimer = null; }
    state.tourPlaying = false;
    var play = byId('tour-play');
    if (play) play.textContent = 'Play auto (30 s)';
  }
  function applyTourStep() {
    var step = TOUR[state.tourStep];
    if (!step) { closeTour(); return; }
    showTab(step.tab);
    clearHighlight();
    var target = document.querySelector(step.target);
    if (target) {
      target.classList.add('tour-highlight');
      if (target.scrollIntoView) target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
    byId('tour-progress').textContent = 'Tour step ' + (state.tourStep + 1) + ' of ' + TOUR.length + ' · ' + (state.tourStep === 0 ? '~30 s total' : '');
    byId('tour-title').textContent = (state.tourStep + 1) + ' · ' + step.title;
    byId('tour-text').textContent = step.text;
    byId('tour-prev').disabled = state.tourStep === 0;
    byId('tour-next').textContent = state.tourStep === TOUR.length - 1 ? 'Done' : 'Next';
    byId('tour-bar-fill').style.width = (((state.tourStep + 1) / TOUR.length) * 100) + '%';
  }
  function tourNext() {
    if (state.tourStep >= TOUR.length - 1) { closeTour(); return; }
    state.tourStep += 1;
    applyTourStep();
    if (state.tourPlaying) restartTourTimer();
  }
  function tourPrev() {
    if (state.tourStep <= 0) return;
    state.tourStep -= 1;
    applyTourStep();
    if (state.tourPlaying) restartTourTimer();
  }
  function restartTourTimer() {
    if (state.tourTimer) clearInterval(state.tourTimer);
    state.tourTimer = setInterval(function () {
      if (state.tourStep >= TOUR.length - 1) { stopTourTimer(); return; }
      state.tourStep += 1;
      applyTourStep();
    }, 6000);
  }
  function toggleTourPlay() {
    if (state.tourPlaying) { stopTourTimer(); return; }
    state.tourPlaying = true;
    byId('tour-play').textContent = 'Pause auto';
    restartTourTimer();
  }

  // -------------------------------------------------------------------------
  // Wiring
  // -------------------------------------------------------------------------
  Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (tab) {
    tab.addEventListener('click', function () { showTab(tab.dataset.tab); });
    tab.addEventListener('keydown', function (ev) {
      if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
      ev.preventDefault();
      var tabs = Array.prototype.slice.call(document.querySelectorAll('.tab'));
      var idx = tabs.indexOf(tab);
      var next = ev.key === 'ArrowRight' ? (idx + 1) % tabs.length : (idx - 1 + tabs.length) % tabs.length;
      tabs[next].focus();
      showTab(tabs[next].dataset.tab);
    });
  });
  byId('btn-tour').addEventListener('click', openTour);
  byId('btn-verify').addEventListener('click', function () {
    runInPageVerifier();
    renderHeader();
    if (state.tab === 'verify') renderVerify();
    toast('In-page verifier re-ran: ' + String(currentResult().state || '').toUpperCase() + ' (' + currentResult().reason_code + ')');
  });
  byId('tour-close').addEventListener('click', closeTour);
  byId('tour-next').addEventListener('click', tourNext);
  byId('tour-prev').addEventListener('click', tourPrev);
  byId('tour-play').addEventListener('click', toggleTourPlay);
  document.addEventListener('keydown', function (ev) {
    if (state.tourStep < 0) return;
    if (ev.key === 'Escape') { ev.preventDefault(); closeTour(); }
    else if (ev.key === 'ArrowRight') { ev.preventDefault(); tourNext(); }
    else if (ev.key === 'ArrowLeft') { ev.preventDefault(); tourPrev(); }
  });

  // Initial render + live verification
  runInPageVerifier();
  renderAll();
  renderHeader();
})();
