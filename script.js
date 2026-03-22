/* ═══════════════════════════════════════════════════════════════════
   FlagVault CTF — Stack Smash · Challenge #PWN1
   ───────────────────────────────────────────────────────────────
   CHALLENGE:   nc challenge.flagvault.local 9001
   BINARY:      stack_smash (ELF 64-bit, no canary, no PIE, NX on)
   VULN:        Stack buffer overflow via gets() in vuln()
   TECHNIQUE:   ret2win — overwrite saved RIP with win() address

   BINARY PROPERTIES:
     Arch:  amd64-64-little
     RELRO: Partial
     Stack: No canary found
     NX:    NX enabled
     PIE:   No PIE (fixed load address)

   OFFSET:  40 bytes (32-byte buffer + 8-byte saved RBP)
   win():   0x401196 (read from: nm stack_smash | grep win)

   FLAG:    FlagVault{r3t2w1n_cl4ss1c_st4ck_0v3rfl0w}
   ═══════════════════════════════════════════════════════════════════ */

'use strict';

const FLAG       = 'FlagVault{r3t2w1n_cl4ss1c_st4ck_0v3rfl0w}';
const WIN_ADDR   = 0x401196;
const BUF_DEFAULT = 32;

/* ──────── Memory layout visualiser ──────── */
let bufSize = BUF_DEFAULT;

function updateVis() {
  const inp = document.getElementById('buf-size');
  const val = parseInt(inp.value, 10);
  if (isNaN(val) || val < 8 || val > 256) return;
  bufSize = val;
  renderMemLayout();
  document.getElementById('od-pad').textContent  = `${bufSize} bytes of 'A'`;
  document.getElementById('od-total').textContent = `${bufSize + 8} bytes`;
}

function renderMemLayout() {
  const container = document.getElementById('mem-layout');
  container.innerHTML = '';

  const BASE = 0x7ffd00001000;

  // From HIGH (top of diagram) to LOW (bottom): RIP → RBP → buffer
  const segments = [
    { label:'Higher addresses', addr: null, type:'spacer' },
    { label:'saved RIP', detail:'← overwrite this → win()', addr: BASE + bufSize + 8, type:'rip-over', size:8 },
    { label:'saved RBP', detail:'← 8 bytes padding', addr: BASE + bufSize, type:'rbp', size:8 },
    { label:`char name[${bufSize}]`, detail:`← buffer starts here (${bufSize}B)`, addr: BASE, type:'buf', size: bufSize },
    { label:'Lower addresses (RSP)', addr: null, type:'spacer' },
  ];

  segments.forEach(seg => {
    const row = document.createElement('div');
    row.className = 'ml-row';

    if (seg.type === 'spacer') {
      row.innerHTML = `<span class="ml-addr"></span><span style="font-family:var(--font-mono);font-size:.62rem;color:var(--text-dim);padding:.2rem .8rem">${seg.label}</span>`;
      container.appendChild(row);
      return;
    }

    const addrStr = `0x${seg.addr.toString(16)}`;
    row.innerHTML = `
      <span class="ml-addr">${addrStr}</span>
      <span class="ml-cell ml-${seg.type}">
        <span class="ml-name">${escHtml(seg.label)}</span>
        <span style="font-family:var(--font-mono);font-size:.64rem;color:rgba(255,255,255,.35)">${seg.detail}</span>
        <span class="ml-size">${seg.size}B</span>
      </span>`;
    container.appendChild(row);
  });

  // Overflow arrow annotation
  const arrow = document.createElement('div');
  arrow.style.cssText = 'font-family:var(--font-mono);font-size:.68rem;color:var(--accent);margin-top:.4rem;padding-left:94px';
  arrow.innerHTML = `↑ Overflow ${bufSize} bytes of input past the buffer → overwrite RBP → overwrite RIP with win()`;
  container.appendChild(arrow);
}

/* ──────── Walkthrough step toggles ──────── */
function toggleWT(n) {
  const body = document.getElementById(`wt${n}-body`);
  const tog  = document.getElementById(`wt${n}-tog`);
  if (!body) return;
  const hidden = body.classList.toggle('hidden');
  if (tog) tog.textContent = hidden ? '▶' : '▼';
}

/* ──────── Flag reveal ──────── */
function revealFlag() {
  const wrap = document.getElementById('flag-reveal');
  if (!wrap || !wrap.classList.contains('hidden')) return;
  document.getElementById('fr-val').textContent = FLAG;
  wrap.classList.remove('hidden');
  setTimeout(() => wrap.scrollIntoView({ behavior: 'smooth', block: 'center' }), 300);
}

function copyFlag() {
  const v = document.getElementById('fr-val').textContent;
  const t = document.getElementById('copy-toast');
  navigator.clipboard.writeText(v).catch(() => {
    const ta = document.createElement('textarea');
    ta.value = v; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
  });
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 2000);
}

/* ──────── Hints ──────── */
function toggleHint(n) {
  const b = document.getElementById(`h${n}b`);
  const t = document.getElementById(`h${n}t`);
  const h = b.classList.toggle('hidden');
  t.textContent = h ? '▼ Reveal' : '▲ Hide';
}

/* ──────── Submit ──────── */
function submitFlag() {
  const v = document.getElementById('flag-input').value.trim();
  const r = document.getElementById('flag-result');
  if (`FlagVault{${v}}` === FLAG) {
    r.className = 'submit-result correct';
    r.innerHTML = '✓ &nbsp;Correct! Flag accepted. +300 pts — shell popped!';
    revealFlag();
  } else {
    r.className = 'submit-result incorrect';
    r.innerHTML = '✗ &nbsp;Incorrect. Run your exploit against the server: python3 exploit.py';
  }
}

/* ──────── Utility ──────── */
function escHtml(s) {
  return String(s)
    .replace(/&/g,'&amp;')
    .replace(/</g,'&lt;')
    .replace(/>/g,'&gt;');
}

/* ──────── Boot ──────── */
document.addEventListener('DOMContentLoaded', () => {
  renderMemLayout();

  document.getElementById('flag-input')?.addEventListener('keydown', e => {
    if (e.key === 'Enter') submitFlag();
  });

  console.log('%c💥 FlagVault CTF — Stack Smash (ret2win)', 'font-size:14px;font-weight:bold;color:#00e8c8;');
  console.log('%cBinary: stack_smash | No canary | No PIE | NX on', 'color:#b8cdd9;font-family:monospace;');
  console.log(`%cwin() @ 0x${WIN_ADDR.toString(16)} | offset = ${BUF_DEFAULT + 8} bytes`, 'color:#f5a623;font-family:monospace;');
  console.log(`%cPayload: b'A'*${BUF_DEFAULT + 8} + p64(0x${WIN_ADDR.toString(16)})`, 'color:#ff2d6b;font-family:monospace;');
  console.log(`%cFlag: ${FLAG}`, 'color:#00e8c8;font-family:monospace;');
});
