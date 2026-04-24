#!/usr/bin/env python3
"""
Chain Lens Web Visualizer
Summer of Bitcoin 2026 — Week 1 Challenge

A minimal HTTP server (Python stdlib only) that:
  - GET  /api/health   → 200 {"ok": true}
  - POST /api/analyze  → analyzes a fixture JSON, returns full tx report
  - GET  /             → serves the single-page HTML visualizer app

Start with: python3 web_server.py
Port defaults to 3000 (or $PORT env var).
"""

import sys
import os
import json
import traceback
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

# Import our analyzer (same file location)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from solution import analyze_transaction, parse_block_file, xor_decode


# ============================================================
# Inline HTML — Single-page Transaction Visualizer
# ============================================================

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Chain Lens — Bitcoin Transaction Visualizer</title>
<style>
  :root {
    --bg: #0f1117;
    --surface: #1a1d2e;
    --surface2: #252840;
    --border: #2e3155;
    --accent: #f7931a;
    --accent2: #6366f1;
    --green: #22c55e;
    --red: #ef4444;
    --yellow: #eab308;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --input-bg: #0d1018;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { background: var(--bg); color: var(--text); font-family: 'Segoe UI', system-ui, monospace; min-height: 100vh; }
  a { color: var(--accent); }

  /* ── Header ── */
  header {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 12px 24px;
    display: flex; align-items: center; gap: 16px;
  }
  .logo { font-size: 1.4rem; font-weight: 700; color: var(--accent); letter-spacing: -0.5px; }
  .logo span { color: var(--text); }
  .tagline { color: var(--muted); font-size: 0.85rem; }

  /* ── Main Layout ── */
  .container { max-width: 1200px; margin: 0 auto; padding: 24px; }

  /* ── Input Panel ── */
  .input-panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
    margin-bottom: 24px;
  }
  .panel-title { font-size: 0.9rem; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 1px; margin-bottom: 16px; }

  .tabs { display: flex; gap: 4px; margin-bottom: 16px; }
  .tab {
    padding: 6px 16px; border-radius: 6px; cursor: pointer;
    font-size: 0.85rem; font-weight: 500;
    background: transparent; border: 1px solid var(--border); color: var(--muted);
    transition: all 0.15s;
  }
  .tab.active { background: var(--accent); border-color: var(--accent); color: #000; font-weight: 700; }

  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  textarea, input[type="file"] {
    width: 100%; background: var(--input-bg); border: 1px solid var(--border);
    border-radius: 8px; color: var(--text); padding: 12px;
    font-family: 'Courier New', monospace; font-size: 0.8rem;
    resize: vertical; outline: none;
  }
  textarea:focus { border-color: var(--accent2); }
  textarea { min-height: 120px; }

  .file-row { display: flex; gap: 12px; margin-bottom: 8px; align-items: center; }
  .file-row label { min-width: 80px; font-size: 0.85rem; color: var(--muted); }
  .file-row input[type="file"] {
    flex: 1; padding: 8px; cursor: pointer; min-height: unset;
  }

  .btn {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 10px 20px; border-radius: 8px; cursor: pointer;
    font-weight: 600; font-size: 0.9rem; border: none;
    transition: opacity 0.15s;
  }
  .btn:hover { opacity: 0.85; }
  .btn-primary { background: var(--accent); color: #000; }
  .btn-secondary { background: var(--surface2); color: var(--text); border: 1px solid var(--border); }

  .actions { display: flex; gap: 12px; align-items: center; margin-top: 12px; }
  .hint { font-size: 0.8rem; color: var(--muted); }
  .error-msg { color: var(--red); font-size: 0.85rem; margin-top: 8px; }

  /* ── Loading ── */
  .spinner {
    display: inline-block; width: 16px; height: 16px;
    border: 2px solid rgba(247,147,26,0.3); border-top-color: var(--accent);
    border-radius: 50%; animation: spin 0.6s linear infinite;
  }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* ── Result Area ── */
  #results { display: none; }

  /* ── Story Section ── */
  .story-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 16px; margin-bottom: 24px;
  }
  .story-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px; padding: 16px;
  }
  .story-card .label { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 6px; }
  .story-card .value { font-size: 1.3rem; font-weight: 700; color: var(--text); }
  .story-card .sub { font-size: 0.8rem; color: var(--muted); margin-top: 4px; }
  .story-card.highlight { border-color: var(--accent); }
  .story-card.highlight .value { color: var(--accent); }

  /* ── Flow Diagram ── */
  .flow-section {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px; padding: 20px; margin-bottom: 24px;
  }
  .flow-title { font-size: 1rem; font-weight: 600; margin-bottom: 16px; display: flex; align-items: center; gap: 8px; }
  .flow-diagram {
    display: flex; align-items: flex-start; gap: 16px;
  }
  .flow-col { flex: 1; }
  .flow-col-title { font-size: 0.75rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 8px; }
  .flow-item {
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 8px; padding: 10px 12px; margin-bottom: 8px;
    font-size: 0.82rem;
  }
  .flow-item .amount { font-weight: 700; color: var(--green); }
  .flow-item .script-type {
    display: inline-block; padding: 2px 8px; border-radius: 4px;
    font-size: 0.7rem; font-weight: 600; margin-top: 4px;
    background: rgba(99,102,241,0.15); color: var(--accent2);
  }
  .flow-arrow {
    display: flex; flex-direction: column; align-items: center;
    justify-content: center; padding: 0 8px; color: var(--muted);
    font-size: 1.5rem; flex-shrink: 0; align-self: center;
  }
  .fee-box {
    background: rgba(239,68,68,0.1);
    border: 1px dashed var(--red);
    border-radius: 8px; padding: 10px 12px; margin-top: 8px;
    font-size: 0.82rem; color: var(--red);
  }
  .fee-box .amount { font-weight: 700; }

  /* ── Warning Badges ── */
  .warnings-row { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 24px; }
  .warning-badge {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 6px 12px; border-radius: 20px; font-size: 0.8rem; font-weight: 600;
  }
  .warning-badge.rbf    { background: rgba(234,179,8,0.15);   border: 1px solid var(--yellow); color: var(--yellow); }
  .warning-badge.high   { background: rgba(239,68,68,0.15);   border: 1px solid var(--red);    color: var(--red); }
  .warning-badge.dust   { background: rgba(239,68,68,0.1);    border: 1px solid var(--red);    color: var(--red); }
  .warning-badge.unk    { background: rgba(148,163,184,0.1);  border: 1px solid var(--muted);  color: var(--muted); }

  /* ── Segwit Savings Bar ── */
  .savings-bar-wrap {
    background: var(--surface);
    border: 1px solid var(--border); border-radius: 12px;
    padding: 20px; margin-bottom: 24px;
  }
  .bar-container {
    height: 32px; background: var(--surface2);
    border-radius: 6px; overflow: hidden; display: flex; margin-top: 12px;
  }
  .bar-non-witness { background: var(--accent2); height: 100%; transition: width 0.5s; }
  .bar-witness     { background: var(--accent);  height: 100%; transition: width 0.5s; }
  .bar-legend { display: flex; gap: 20px; margin-top: 8px; font-size: 0.8rem; }
  .bar-legend span { display: flex; align-items: center; gap: 6px; }
  .dot { width: 10px; height: 10px; border-radius: 2px; flex-shrink: 0; }
  .dot.nw { background: var(--accent2); }
  .dot.w  { background: var(--accent); }

  /* ── Details Toggle ── */
  .details-toggle {
    display: flex; align-items: center; gap: 8px;
    cursor: pointer; font-size: 0.85rem; color: var(--muted);
    user-select: none; margin-bottom: 12px;
  }
  .details-toggle:hover { color: var(--text); }
  .chevron { transition: transform 0.2s; }
  .chevron.open { transform: rotate(90deg); }

  /* ── Technical Fields (collapsed by default) ── */
  .tech-details { display: none; }
  .tech-details.open { display: block; }
  .code-block {
    background: var(--input-bg); border: 1px solid var(--border);
    border-radius: 8px; padding: 16px; font-family: 'Courier New', monospace;
    font-size: 0.78rem; overflow-x: auto; white-space: pre-wrap;
    word-break: break-all; color: var(--text); margin-bottom: 16px;
  }

  /* ── vin/vout tables ── */
  .io-section { margin-bottom: 24px; }
  .io-section h3 { font-size: 0.9rem; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 12px; }
  .io-card {
    background: var(--surface);
    border: 1px solid var(--border); border-radius: 10px;
    padding: 14px 16px; margin-bottom: 10px;
  }
  .io-card .row { display: flex; gap: 8px; align-items: flex-start; margin-bottom: 6px; font-size: 0.82rem; }
  .io-card .key { color: var(--muted); min-width: 120px; flex-shrink: 0; }
  .io-card .val { color: var(--text); word-break: break-all; }
  .io-card .val.mono { font-family: 'Courier New', monospace; }
  .io-card .val.green { color: var(--green); font-weight: 700; }
  .witness-list { background: var(--input-bg); border-radius: 6px; padding: 8px 10px; font-family: monospace; font-size: 0.75rem; margin-top: 4px; }
  .witness-item { margin-bottom: 3px; color: var(--muted); }
  .witness-item:last-child { margin-bottom: 0; }

  /* ── Tooltip ── */
  [data-tip] { cursor: help; border-bottom: 1px dashed var(--muted); }
  .tooltip { position: relative; display: inline-block; }
  .tooltip:hover::after {
    content: attr(data-tip);
    position: absolute; bottom: 100%; left: 50%; transform: translateX(-50%);
    background: #111; border: 1px solid var(--border);
    color: var(--text); padding: 4px 8px; border-radius: 4px;
    white-space: nowrap; font-size: 0.75rem; z-index: 999;
    margin-bottom: 4px; pointer-events: none;
  }

  /* ── Block mode results ── */
  .block-header-card {
    background: var(--surface); border: 1px solid var(--accent);
    border-radius: 12px; padding: 20px; margin-bottom: 24px;
  }
  .block-stat-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }
  .bstat { background: var(--surface2); border-radius: 8px; padding: 12px; }
  .bstat .lbl { font-size: 0.72rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.8px; margin-bottom: 4px; }
  .bstat .val { font-size: 1.1rem; font-weight: 700; }

  .tx-list { display: flex; flex-direction: column; gap: 8px; }
  .tx-row {
    background: var(--surface); border: 1px solid var(--border);
    border-radius: 8px; padding: 10px 14px; cursor: pointer;
    transition: border-color 0.15s;
  }
  .tx-row:hover { border-color: var(--accent2); }
  .tx-row .txid-short { font-family: monospace; font-size: 0.8rem; color: var(--muted); }
  .tx-row .tx-meta { display: flex; gap: 16px; font-size: 0.82rem; margin-top: 4px; }
  .tx-expand { display: none; padding: 12px 0 4px; }
  .tx-expand.open { display: block; }
</style>
</head>
<body>

<header>
  <div class="logo">⛓ Chain<span>Lens</span></div>
  <div class="tagline">Bitcoin Transaction Visualizer — Summer of Bitcoin 2026</div>
</header>

<div class="container">

  <!-- ── Input Panel ── -->
  <div class="input-panel">
    <div class="panel-title">Analyze a Bitcoin Transaction or Block</div>

    <div class="tabs">
      <button class="tab active" onclick="switchTab('tx')">Transaction (Fixture JSON)</button>
      <button class="tab" onclick="switchTab('block')">Block Files (.dat)</button>
    </div>

    <!-- Transaction Mode -->
    <div class="tab-panel active" id="tab-tx">
      <textarea id="fixture-input" placeholder='Paste fixture JSON here, e.g.&#10;{&#10;  "network": "mainnet",&#10;  "raw_tx": "0200000001...",&#10;  "prevouts": [...]&#10;}'></textarea>
      <div class="actions">
        <button class="btn btn-primary" onclick="analyzeTx()">
          <span>🔍 Analyze</span>
        </button>
        <button class="btn btn-secondary" onclick="loadExample()">Load Example</button>
        <span class="hint">Paste raw fixture JSON from the <code>fixtures/transactions/</code> directory</span>
      </div>
      <div id="tx-error" class="error-msg"></div>
    </div>

    <!-- Block Mode -->
    <div class="tab-panel" id="tab-block">
      <div class="file-row">
        <label>blk*.dat</label>
        <input type="file" id="blk-file" accept=".dat">
      </div>
      <div class="file-row">
        <label>rev*.dat</label>
        <input type="file" id="rev-file" accept=".dat">
      </div>
      <div class="file-row">
        <label>xor.dat</label>
        <input type="file" id="xor-file" accept=".dat">
      </div>
      <div class="actions">
        <button class="btn btn-primary" onclick="analyzeBlock()">
          <span>🔍 Analyze Block</span>
        </button>
      </div>
      <div id="blk-error" class="error-msg"></div>
    </div>
  </div>

  <!-- ── Results ── -->
  <div id="results"></div>
</div>

<script>
// ── Tab switching ──────────────────────────────────────────
function switchTab(name) {
  document.querySelectorAll('.tab').forEach((t,i) => {
    t.classList.toggle('active', ['tx','block'][i] === name);
  });
  document.querySelectorAll('.tab-panel').forEach((p,i) => {
    p.classList.toggle('active', ['tab-tx','tab-block'][i] === 'tab-'+name);
  });
}

// ── Example fixture ───────────────────────────────────────
function loadExample() {
  document.getElementById('fixture-input').value = JSON.stringify({
    "network": "mainnet",
    "raw_tx": "020000000111111111111111111111111111111111111111111111111111111111111111110000000000ffffffff02b0040000000000001976a914010101010101010101010101010101010101010188ac00000000000000000a6a08736f622d3230323600000000",
    "prevouts": [{
      "txid": "1111111111111111111111111111111111111111111111111111111111111111",
      "vout": 0,
      "value_sats": 2000,
      "script_pubkey_hex": "76a914020202020202020202020202020202020202020288ac"
    }]
  }, null, 2);
}

// ── Transactions Mode ─────────────────────────────────────
async function analyzeTx() {
  const raw = document.getElementById('fixture-input').value.trim();
  const errEl = document.getElementById('tx-error');
  errEl.textContent = '';

  if (!raw) { errEl.textContent = 'Please paste a fixture JSON first.'; return; }

  let fixture;
  try { fixture = JSON.parse(raw); }
  catch(e) { errEl.textContent = 'Invalid JSON: ' + e.message; return; }

  showLoading();
  try {
    const resp = await fetch('/api/analyze', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(fixture)
    });
    const data = await resp.json();
    renderTransaction(data);
  } catch(e) {
    showError('Network error: ' + e.message);
  }
}

// ── Block Mode ────────────────────────────────────────────
async function analyzeBlock() {
  const blkFile = document.getElementById('blk-file').files[0];
  const revFile = document.getElementById('rev-file').files[0];
  const xorFile = document.getElementById('xor-file').files[0];
  const errEl = document.getElementById('blk-error');
  errEl.textContent = '';

  if (!blkFile || !revFile || !xorFile) {
    errEl.textContent = 'Please select all three files (blk*.dat, rev*.dat, xor.dat).';
    return;
  }

  showLoading();
  const formData = new FormData();
  formData.append('blk', blkFile);
  formData.append('rev', revFile);
  formData.append('xor', xorFile);

  try {
    const resp = await fetch('/api/analyze_block', { method: 'POST', body: formData });
    const data = await resp.json();
    if (Array.isArray(data)) {
      renderBlocks(data);
    } else {
      renderTransaction(data);
    }
  } catch(e) {
    showError('Network error: ' + e.message);
  }
}

// ── Rendering helpers ─────────────────────────────────────
function showLoading() {
  document.getElementById('results').style.display = 'block';
  document.getElementById('results').innerHTML =
    '<div style="text-align:center;padding:40px;"><div class="spinner"></div><div style="margin-top:12px;color:var(--muted);">Analyzing…</div></div>';
}

function showError(msg) {
  document.getElementById('results').innerHTML =
    `<div style="background:rgba(239,68,68,0.1);border:1px solid var(--red);border-radius:12px;padding:20px;color:var(--red);">
      <strong>Error:</strong> ${escHtml(msg)}
    </div>`;
}

function escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function sats(n) {
  if (n === undefined || n === null) return '—';
  if (n >= 100_000_000) return (n/100_000_000).toFixed(8) + ' BTC';
  return n.toLocaleString() + ' sat';
}

function scriptTypeBadge(t) {
  const colors = {
    p2pkh:'#6366f1',p2sh:'#8b5cf6',p2wpkh:'#0ea5e9',p2wsh:'#06b6d4',
    p2tr:'#f7931a',op_return:'#64748b','p2sh-p2wpkh':'#0ea5e9',
    'p2sh-p2wsh':'#06b6d4',p2tr_keypath:'#f7931a',p2tr_scriptpath:'#fb923c',
    coinbase:'#94a3b8',unknown:'#475569'
  };
  const c = colors[t] || '#475569';
  return `<span class="script-type" style="background:${c}22;color:${c};border:1px solid ${c}44">${escHtml(t||'unknown')}</span>`;
}

function locktimeText(type, val) {
  if (type === 'none') return 'No locktime (final)';
  if (type === 'block_height') return `Locked until block #${val.toLocaleString()}`;
  if (type === 'unix_timestamp') return `Locked until ${new Date(val*1000).toUTCString()}`;
  return `${type}: ${val}`;
}

// ── Render a single transaction ───────────────────────────
function renderTransaction(data) {
  const el = document.getElementById('results');
  el.style.display = 'block';

  if (!data.ok) {
    showError((data.error?.code || 'ERROR') + ': ' + (data.error?.message || 'Unknown error'));
    return;
  }

  el.innerHTML = buildTransactionHTML(data);
  // bind toggle
  el.querySelectorAll('.details-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.target);
      const ch = btn.querySelector('.chevron');
      if (target) target.classList.toggle('open');
      if (ch) ch.classList.toggle('open');
    });
  });
}

function buildTransactionHTML(d) {
  const warningCodes = (d.warnings || []).map(w => w.code);
  const totalIn = d.total_input_sats;
  const totalOut = d.total_output_sats;
  const fee = d.fee_sats;

  // ── Story cards
  let cards = `
    <div class="story-grid">
      <div class="story-card highlight">
        <div class="label">Transaction ID</div>
        <div class="value" style="font-size:0.7rem;word-break:break-all;font-family:monospace">${escHtml(d.txid)}</div>
        <div class="sub">${d.segwit ? 'SegWit transaction' : 'Legacy transaction'}</div>
      </div>
      <div class="story-card">
        <div class="label">Fee Paid</div>
        <div class="value">${sats(fee)}</div>
        <div class="sub">${d.fee_rate_sat_vb} sat/vB — ${d.vbytes} vBytes</div>
      </div>
      <div class="story-card">
        <div class="label">Inputs → Outputs</div>
        <div class="value">${d.vin?.length || 0} → ${d.vout?.length || 0}</div>
        <div class="sub">${sats(totalIn)} in, ${sats(totalOut)} out</div>
      </div>
      <div class="story-card">
        <div class="label">Weight</div>
        <div class="value">${(d.weight||0).toLocaleString()} WU</div>
        <div class="sub">${d.size_bytes} bytes on disk</div>
      </div>
      <div class="story-card">
        <div class="label">Locktime</div>
        <div class="value" style="font-size:0.9rem">${locktimeText(d.locktime_type, d.locktime_value)}</div>
        <div class="sub">Version ${d.version}</div>
      </div>
    </div>`;

  // ── Warnings
  let warnHtml = '';
  if (warningCodes.length > 0) {
    const map = {
      RBF_SIGNALING: ['rbf','⚡ RBF Signaling — this transaction can be replaced (bumped) by the sender before confirmation'],
      HIGH_FEE:      ['high','🔥 High Fee — fee is unusually high (>200 sat/vB or >1M sats total)'],
      DUST_OUTPUT:   ['dust','🪣 Dust Output — an output is below the 546 sat dust limit and may be unspendable'],
      UNKNOWN_OUTPUT_SCRIPT: ['unk','❓ Unknown Script Type — at least one output uses a non-standard script'],
    };
    warnHtml = '<div class="warnings-row">';
    warningCodes.forEach(code => {
      const [cls, label] = map[code] || ['unk', code];
      warnHtml += `<div class="warning-badge ${cls}" title="${escHtml(label)}">${escHtml(label)}</div>`;
    });
    warnHtml += '</div>';
  }

  // ── Flow Diagram
  let inputs = (d.vin||[]).map(v => `
    <div class="flow-item">
      <div><strong>${sats(v.prevout?.value_sats)}</strong></div>
      ${scriptTypeBadge(v.script_type)}
      <div style="font-family:monospace;font-size:0.7rem;color:var(--muted);margin-top:4px">${escHtml(v.address||v.txid?.slice(0,16)+'…'||'')}</div>
    </div>`).join('');

  let outputs = (d.vout||[]).map(v => `
    <div class="flow-item">
      <div><strong class="${v.script_type==='op_return'?'':'amount'}">${v.script_type==='op_return'?'OP_RETURN data anchor':sats(v.value_sats)}</strong></div>
      ${scriptTypeBadge(v.script_type)}
      ${v.address ? `<div style="font-family:monospace;font-size:0.7rem;color:var(--muted);margin-top:4px">${escHtml(v.address)}</div>` : ''}
    </div>`).join('');

  let flowHtml = `
    <div class="flow-section">
      <div class="flow-title">💸 Value Flow — What happened?</div>
      <div class="flow-diagram">
        <div class="flow-col">
          <div class="flow-col-title">Inputs (spending)</div>
          ${inputs}
        </div>
        <div class="flow-arrow">→</div>
        <div class="flow-col">
          <div class="flow-col-title">Outputs (receiving)</div>
          ${outputs}
          <div class="fee-box">
            <span class="amount">🔥 Fee: ${sats(fee)}</span><br>
            <span style="font-size:0.75rem">${d.fee_rate_sat_vb} sat/vB = ${sats(totalIn)} − ${sats(totalOut)}</span>
          </div>
        </div>
      </div>
    </div>`;

  // ── SegWit Savings bar
  let savingsHtml = '';
  if (d.segwit && d.segwit_savings) {
    const s = d.segwit_savings;
    const nwPct = +(s.non_witness_bytes / s.total_bytes * 100).toFixed(1);
    const wPct = +(s.witness_bytes / s.total_bytes * 100).toFixed(1);
    savingsHtml = `
      <div class="savings-bar-wrap">
        <div class="flow-title">⚡ SegWit Weight Discount</div>
        <p style="font-size:0.85rem;color:var(--muted);margin-bottom:8px">
          Witness data gets a 75% discount: ${s.witness_bytes} witness bytes × 1 vs non-witness ${s.non_witness_bytes} bytes × 4.
          You saved <strong style="color:var(--accent)">${s.savings_pct}%</strong> in fees compared to a legacy transaction.
        </p>
        <div style="display:flex;gap:24px;font-size:0.82rem;margin-bottom:8px;">
          <span>Actual weight: <strong style="color:var(--green)">${s.weight_actual.toLocaleString()} WU</strong></span>
          <span>Legacy equivalent: <strong style="color:var(--red)">${s.weight_if_legacy.toLocaleString()} WU</strong></span>
        </div>
        <div class="bar-container">
          <div class="bar-non-witness" style="width:${nwPct}%"></div>
          <div class="bar-witness" style="width:${wPct}%"></div>
        </div>
        <div class="bar-legend">
          <span><div class="dot nw"></div> Non-witness (×4): ${s.non_witness_bytes}B</span>
          <span><div class="dot w"></div> Witness discount (×1): ${s.witness_bytes}B</span>
        </div>
      </div>`;
  }

  // ── Inputs detail
  let vinHtml = `<div class="io-section"><h3>Inputs (${(d.vin||[]).length})</h3>`;
  (d.vin||[]).forEach((v, i) => {
    const rtl = v.relative_timelock;
    let rtlText = 'Disabled';
    if (rtl?.enabled) rtlText = `${rtl.type}: ${rtl.value} ${rtl.type==='time'?'seconds':'blocks'}`;

    vinHtml += `
      <div class="io-card">
        <div class="row"><span class="key">Input #${i}</span></div>
        <div class="row"><span class="key">Spending</span><span class="val mono">${escHtml(v.txid)}:${v.vout}</span></div>
        <div class="row"><span class="key">Value</span><span class="val green">${sats(v.prevout?.value_sats)}</span></div>
        <div class="row"><span class="key">Script Type</span><span class="val">${scriptTypeBadge(v.script_type)}</span></div>
        <div class="row"><span class="key">Address</span><span class="val mono">${escHtml(v.address||'—')}</span></div>
        <div class="row"><span class="key">Sequence</span><span class="val mono">0x${(v.sequence>>>0).toString(16).padStart(8,'0')} ${v.sequence<=0xFFFFFFFD?'<span style="color:var(--yellow)">(RBF)</span>':''}</span></div>
        <div class="row"><span class="key">Relative Lock</span><span class="val">${escHtml(rtlText)}</span></div>
        ${v.witness?.length ? `
        <div class="row"><span class="key">Witness (${v.witness.length} items)</span>
          <div class="witness-list">${v.witness.map((w,j)=>`<div class="witness-item">[${j}] ${w?escHtml(w.slice(0,80)+(w.length>80?'…':'')):'&lt;empty&gt;'}</div>`).join('')}</div>
        </div>` : ''}
        <div class="details-toggle" data-target="vin-asm-${i}"><span class="chevron">▶</span> Script ASM</div>
        <div class="tech-details" id="vin-asm-${i}"><div class="code-block">${escHtml(v.script_asm||'(empty)')}</div></div>
      </div>`;
  });
  vinHtml += '</div>';

  // ── Outputs detail
  let voutHtml = `<div class="io-section"><h3>Outputs (${(d.vout||[]).length})</h3>`;
  (d.vout||[]).forEach((v) => {
    voutHtml += `
      <div class="io-card">
        <div class="row"><span class="key">Output #${v.n}</span></div>
        <div class="row"><span class="key">Value</span><span class="val green">${v.script_type==='op_return'?'0 (unspendable)':sats(v.value_sats)}</span></div>
        <div class="row"><span class="key">Script Type</span><span class="val">${scriptTypeBadge(v.script_type)}</span></div>
        <div class="row"><span class="key">Address</span><span class="val mono">${escHtml(v.address||'—')}</span></div>
        ${v.script_type==='op_return'?`
        <div class="row"><span class="key">OP_RETURN Data</span><span class="val mono">${escHtml(v.op_return_data_hex||'(none)')}</span></div>
        ${v.op_return_data_utf8?`<div class="row"><span class="key">UTF-8</span><span class="val">"${escHtml(v.op_return_data_utf8)}"</span></div>`:''}
        <div class="row"><span class="key">Protocol</span><span class="val">${escHtml(v.op_return_protocol||'unknown')}</span></div>
        `:''}
        <div class="details-toggle" data-target="vout-asm-${v.n}"><span class="chevron">▶</span> ScriptPubKey ASM</div>
        <div class="tech-details" id="vout-asm-${v.n}"><div class="code-block">${escHtml(v.script_asm||'(empty)')}</div></div>
      </div>`;
  });
  voutHtml += '</div>';

  // ── Full JSON toggle
  const techHtml = `
    <div class="details-toggle" data-target="full-json"><span class="chevron">▶</span> Show Full JSON Report</div>
    <div class="tech-details" id="full-json">
      <div class="code-block">${escHtml(JSON.stringify(d, null, 2))}</div>
    </div>`;

  return cards + warnHtml + flowHtml + savingsHtml + vinHtml + voutHtml + techHtml;
}

// ── Render multiple blocks ────────────────────────────────
function renderBlocks(blocks) {
  const el = document.getElementById('results');
  el.style.display = 'block';
  let html = `<h2 style="margin-bottom:16px;font-size:1.1rem;">Found ${blocks.length} block(s)</h2>`;
  blocks.forEach((b, bi) => {
    if (!b.ok) {
      html += `<div style="background:rgba(239,68,68,0.1);border:1px solid var(--red);border-radius:12px;padding:16px;margin-bottom:16px;color:var(--red);">Block ${bi+1} error: ${escHtml(b.error?.message||'?')}</div>`;
      return;
    }
    html += buildBlockHTML(b, bi);
  });
  el.innerHTML = html;
  el.querySelectorAll('.details-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.target);
      const ch = btn.querySelector('.chevron');
      if (target) target.classList.toggle('open');
      if (ch) ch.classList.toggle('open');
    });
  });
  el.querySelectorAll('.tx-row').forEach(row => {
    row.addEventListener('click', () => {
      const exp = document.getElementById(row.dataset.expand);
      if (exp) exp.classList.toggle('open');
    });
  });
}

function buildBlockHTML(b, bi) {
  const bh = b.block_header;
  const bs = b.block_stats;
  let h = `
    <div class="block-header-card">
      <div class="flow-title">🟠 Block #${b.coinbase?.bip34_height||'?'} — ${escHtml(bh.block_hash)}</div>
      <div class="block-stat-grid">
        <div class="bstat"><div class="lbl">Transactions</div><div class="val">${b.tx_count}</div></div>
        <div class="bstat"><div class="lbl">Total Fees</div><div class="val">${sats(bs.total_fees_sats)}</div></div>
        <div class="bstat"><div class="lbl">Total Weight</div><div class="val">${bs.total_weight.toLocaleString()} WU</div></div>
        <div class="bstat"><div class="lbl">Avg Fee Rate</div><div class="val">${bs.avg_fee_rate_sat_vb} sat/vB</div></div>
        <div class="bstat"><div class="lbl">Timestamp</div><div class="val" style="font-size:0.8rem">${new Date(bh.timestamp*1000).toUTCString()}</div></div>
        <div class="bstat"><div class="lbl">Merkle Root Valid</div><div class="val" style="color:${bh.merkle_root_valid?'var(--green)':'var(--red)'}">${bh.merkle_root_valid?'✓ Valid':'✗ INVALID'}</div></div>
      </div>

      <div class="details-toggle" style="margin-top:16px" data-target="blk-hdr-${bi}"><span class="chevron">▶</span> Block Header Details</div>
      <div class="tech-details" id="blk-hdr-${bi}">
        <div class="code-block">${escHtml(JSON.stringify(bh, null, 2))}</div>
      </div>
    </div>

    <div class="tx-list">
      <h3 style="font-size:0.9rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.8px;margin-bottom:12px">Transactions</h3>`;

  (b.transactions||[]).forEach((tx, ti) => {
    const short = tx.txid?.slice(0,16)+'…';
    h += `
      <div class="tx-row" data-expand="blk${bi}-tx${ti}">
        <div class="txid-short">${ti===0?'⭐ Coinbase — ':''}${escHtml(short)}</div>
        <div class="tx-meta">
          <span>${(tx.vin||[]).length} in / ${(tx.vout||[]).length} out</span>
          ${tx.fee_sats?`<span style="color:var(--red)">Fee: ${sats(tx.fee_sats)}</span>`:''}
          <span>${tx.vbytes||0} vB</span>
          <span style="color:var(--muted)">${tx.segwit?'SegWit':'Legacy'}</span>
        </div>
        <div class="tx-expand" id="blk${bi}-tx${ti}">
          ${buildTransactionHTML(tx)}
        </div>
      </div>`;
  });
  h += `</div>`;
  return h;
}
</script>
</body>
</html>"""


# ============================================================
# HTTP Request Handler
# ============================================================

class ChainLensHandler(BaseHTTPRequestHandler):
    """
    Minimal HTTP server handler for Chain Lens.
    Routes:
      GET  /             → HTML visualizer
      GET  /api/health   → {"ok": true}
      POST /api/analyze  → transaction analysis
      POST /api/analyze_block → block analysis (multipart)
    """

    def log_message(self, format, *args):
        """Suppress default access log to keep output clean."""
        pass

    def send_json(self, data: dict, status: int = 200):
        body = json.dumps(data).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

    def send_html(self, html: str, status: int = 200):
        body = html.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == '/api/health':
            # Health check — grader requires this endpoint
            self.send_json({'ok': True})
        elif path in ('/', '/index.html'):
            self.send_html(HTML_PAGE)
        else:
            self.send_json({'error': 'Not found'}, 404)

    def do_POST(self):
        path = urlparse(self.path).path

        if path == '/api/analyze':
            # Transaction analysis
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)
            try:
                fixture = json.loads(body)
                result = analyze_transaction(fixture)
                self.send_json(result)
            except ValueError as e:
                self.send_json({'ok': False, 'error': {'code': 'INVALID_TX', 'message': str(e)}}, 400)
            except Exception as e:
                self.send_json({'ok': False, 'error': {'code': 'SERVER_ERROR', 'message': str(e)}}, 500)

        elif path == '/api/analyze_block':
            # Block file analysis — reads multipart form data
            content_type = self.headers.get('Content-Type', '')
            if 'multipart/form-data' not in content_type:
                self.send_json({'ok': False, 'error': {'code': 'BAD_REQUEST', 'message': 'Expected multipart/form-data'}}, 400)
                return

            # Parse multipart manually (simple boundary-based parser)
            try:
                content_length = int(self.headers.get('Content-Length', 0))
                body = self.rfile.read(content_length)
                files = parse_multipart(body, content_type)

                blk_data_raw = files.get('blk', b'')
                rev_data_raw = files.get('rev', b'')
                xor_data = files.get('xor', b'')

                # XOR decode
                blk_data = xor_decode(blk_data_raw, xor_data)
                rev_data = xor_decode(rev_data_raw, xor_data)

                blocks = parse_block_file(blk_data, rev_data)
                self.send_json(blocks)
            except Exception as e:
                self.send_json({'ok': False, 'error': {'code': 'BLOCK_ERROR', 'message': str(e)}}, 500)
        else:
            self.send_json({'error': 'Not found'}, 404)

    def do_OPTIONS(self):
        """Handle CORS preflight."""
        self.send_response(200)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()


def parse_multipart(body: bytes, content_type: str) -> dict:
    """
    Simple multipart/form-data parser.
    Extracts file contents by field name.
    """
    # Extract boundary from Content-Type header
    for part in content_type.split(';'):
        part = part.strip()
        if part.startswith('boundary='):
            boundary = part[9:].strip('"').encode('utf-8')
            break
    else:
        return {}

    files = {}
    delimiter = b'--' + boundary
    parts = body.split(delimiter)

    for part in parts[1:]:  # skip preamble
        if part.startswith(b'--'):
            break  # end delimiter --boundary--
        # Split headers from body
        if b'\r\n\r\n' in part:
            headers_raw, content = part.split(b'\r\n\r\n', 1)
        elif b'\n\n' in part:
            headers_raw, content = part.split(b'\n\n', 1)
        else:
            continue

        # Strip trailing CRLF
        content = content.rstrip(b'\r\n')

        # Extract field name from Content-Disposition header
        headers_text = headers_raw.decode('utf-8', errors='replace')
        name = None
        for line in headers_text.split('\n'):
            line = line.strip()
            if line.lower().startswith('content-disposition'):
                for token in line.split(';'):
                    token = token.strip()
                    if token.startswith('name='):
                        name = token[5:].strip('"').strip("'")
                        break

        if name:
            files[name] = content

    return files


# ============================================================
# Main
# ============================================================

class ReusableHTTPServer(HTTPServer):
    allow_reuse_address = True


def main():
    port = int(os.environ.get('PORT', '3000'))
    server = ReusableHTTPServer(('0.0.0.0', port), ChainLensHandler)

    url = f'http://127.0.0.1:{port}'
    # Print URL as first line to stdout — required by web.sh spec
    print(url, flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == '__main__':
    main()
