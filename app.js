'use strict';
const STORE = 'vault.v1', ITER = 600000, IDLE_MS = 60000;
const $ = id => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = buf => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

// meta holds the data key wrapped by the password (pw) and by the recovery key (rec).
let key = null, raw = null, meta = null, items = [], current = null, hiddenAt = 0;

const load = () => { try { return JSON.parse(localStorage.getItem(STORE)); } catch { return null; } };

async function derive(password, s) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: s, iterations: ITER, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function decrypt(box, k) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(box.iv) }, k, unb64(box.data)));
}
async function encrypt(bytes, k) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, bytes);
  return { iv: b64(iv), data: b64(data) };
}
const dataKey = bytes => crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
async function wrap(bytes, secret) {
  const s = crypto.getRandomValues(new Uint8Array(16));
  return { salt: b64(s), ...await encrypt(bytes, await derive(secret, s)) };
}
const unwrap = async (slot, secret) => decrypt(slot, await derive(secret, unb64(slot.salt)));
const cleanKey = t => t.toUpperCase().replace(/[^A-Z0-9]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');

async function write(nextItems, nextMeta) {
  const body = await encrypt(enc.encode(JSON.stringify(nextItems)), key);
  try {
    localStorage.setItem(STORE, JSON.stringify({ v: 2, ...nextMeta, ...body }));
  } catch (e) { alert('Could not save. Check that private browsing is off and storage is not full.'); throw e; }
  items = nextItems; meta = nextMeta;
}
const save = next => write(next, meta);

// Opens a stored vault or backup with either secret. Upgrades the first version's format.
async function unlock(box, secret, recovery) {
  let bytes, m, list;
  if (box.v === 2) {
    const slot = recovery ? box.rec : box.pw;
    bytes = await unwrap(slot, recovery ? cleanKey(secret) : secret);
    m = { pw: box.pw, rec: box.rec };
    list = await decrypt(box, await dataKey(bytes));
  } else {
    if (recovery) throw new Error('No recovery key');
    list = await decrypt(box, await derive(secret, unb64(box.salt)));
    bytes = crypto.getRandomValues(new Uint8Array(32));
    m = { pw: await wrap(bytes, secret) };
  }
  const parsed = JSON.parse(dec.decode(list));
  raw = bytes; key = await dataKey(bytes); meta = m; items = parsed;
}

function checkNew(pw, again) {
  if (pw.length < 8) throw new Error('Use at least 8 characters.');
  if (pw !== again) throw new Error('Passwords do not match.');
}

async function issueKey() {
  const abc = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  const code = Array.from(crypto.getRandomValues(new Uint8Array(20)), b => abc[b % 32]).join('');
  await write(items, { pw: meta.pw, rec: await wrap(raw, code) });
  $('key').textContent = code.match(/.{4}/g).join('-');
  $('keyCopy').textContent = 'Copy';
  $('keyBox').showModal();
}

function showGate() {
  const isNew = !load();
  $('gate').hidden = false; $('app').hidden = true;
  $('pw2').hidden = !isNew; $('pw2').required = isNew;
  $('restoreNew').hidden = !isNew;
  $('forgot').hidden = isNew;
  $('gateBtn').textContent = isNew ? 'Create vault' : 'Unlock';
  $('gateHint').textContent = isNew ? 'Choose a master password (8+ characters). It cannot be recovered.' : '';
  $('gate').reset(); $('gateErr').textContent = '';
}
function lock() {
  key = raw = meta = null; items = []; current = null;
  document.querySelectorAll('dialog').forEach(d => d.close());
  $('form').reset(); $('rForm').reset(); $('fForm').reset(); $('key').textContent = ''; $('search').value = '';
  $('list').replaceChildren();
  for (const id of ['vName', 'vUser', 'vPass', 'vUrl']) $(id).textContent = '';
  showGate();
}
function openApp() {
  $('gate').reset(); $('gate').hidden = true; $('app').hidden = false;
  render();
}

$('gate').onsubmit = async e => {
  e.preventDefault();
  const pw = $('pw').value, box = load();
  $('gateErr').textContent = ''; $('gateBtn').disabled = true;
  try {
    if (box) {
      await unlock(box, pw);
      if (box.v !== 2) await save(items);
      openApp();
    } else {
      checkNew(pw, $('pw2').value);
      raw = crypto.getRandomValues(new Uint8Array(32));
      key = await dataKey(raw);
      await write([], { pw: await wrap(raw, pw) });
      navigator.storage?.persist?.();
      openApp();
      await issueKey();
    }
  } catch (err) {
    $('gateErr').textContent = box ? 'Wrong password.' : err.message;
  } finally { $('gateBtn').disabled = false; }
};

function render() {
  const q = $('search').value.trim().toLowerCase();
  const shown = items.filter(i => i.name.toLowerCase().includes(q))
    .sort((a, b) => a.name.localeCompare(b.name));
  $('list').replaceChildren(...shown.map(i => {
    const li = document.createElement('li'), btn = document.createElement('button');
    btn.textContent = i.name;
    // Show the user name only to tell apart entries with the same name.
    if (i.user && items.filter(o => o.name.toLowerCase() === i.name.toLowerCase()).length > 1) {
      const sub = document.createElement('small'); sub.textContent = i.user; btn.append(sub);
    }
    btn.onclick = () => view(i);
    li.append(btn); return li;
  }));
  $('empty').hidden = items.length > 0;
}

const DOTS = '••••••••';
function view(item) {
  current = item;
  $('vName').textContent = item.name;
  $('vUser').textContent = item.user || '—';
  $('vPass').textContent = item.pass ? DOTS : '—';
  $('vUrl').textContent = item.url || '—';
  $('reveal').textContent = 'Show';
  $('open').hidden = !item.url;
  $('view').showModal();
}
function edit(item) {
  current = item;
  const f = $('form'); f.reset();
  f.elements.pass.type = 'password'; $('peek').textContent = 'Show password';
  $('eTitle').textContent = item ? 'Edit' : 'New credential';
  if (item) for (const k of ['name', 'user', 'pass', 'url']) f.elements[k].value = item[k];
  $('editor').showModal();
}

$('search').oninput = render;
$('lock').onclick = lock;
$('add').onclick = () => edit(null);
$('close').onclick = () => $('view').close();
$('cancel').onclick = () => $('editor').close();
$('view').onclose = () => { $('vPass').textContent = ''; };
$('edit').onclick = () => { const i = current; $('view').close(); edit(i); };
$('reveal').onclick = () => {
  const show = $('reveal').textContent === 'Show';
  $('vPass').textContent = show ? current.pass : DOTS;
  $('reveal').textContent = show ? 'Hide' : 'Show';
};
$('peek').onclick = () => {
  const p = $('form').elements.pass, show = p.type === 'password';
  p.type = show ? 'text' : 'password';
  $('peek').textContent = show ? 'Hide password' : 'Show password';
};
document.querySelectorAll('[data-copy]').forEach(b => b.onclick = async () => {
  try { await navigator.clipboard.writeText(current[b.dataset.copy]); b.textContent = 'Copied'; }
  catch { b.textContent = 'Failed'; }
  setTimeout(() => b.textContent = 'Copy', 1200);
});
$('open').onclick = () => {
  const raw = current.url.trim();
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : 'https://' + raw);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') throw 0;
    window.open(u.href, '_blank', 'noopener,noreferrer');
  } catch { alert('This is not a web address.'); }
};
$('del').onclick = async () => {
  if (!confirm(`Delete "${current.name}"? This cannot be undone.`)) return;
  await save(items.filter(i => i.id !== current.id));
  $('view').close(); render();
};
$('form').onsubmit = async e => {
  e.preventDefault();
  const v = Object.fromEntries(new FormData(e.target));
  v.name = v.name.trim();
  if (!v.name) return;
  v.id = current ? current.id : b64(crypto.getRandomValues(new Uint8Array(12)));
  await save(current ? items.map(i => i.id === v.id ? v : i) : [...items, v]);
  $('editor').close(); render();
};

$('backup').onclick = async () => {
  const name = `vault-backup-${new Date().toISOString().slice(0, 10)}.txt`;
  const file = new File([localStorage.getItem(STORE)], name, { type: 'text/plain' });
  if (navigator.canShare?.({ files: [file] })) {
    try { await navigator.share({ files: [file] }); return; }
    catch (e) { if (e.name === 'AbortError') return; }
  }
  const a = document.createElement('a');
  a.href = URL.createObjectURL(file); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
const askRestore = () => { $('rForm').reset(); $('rErr').textContent = ''; $('restorer').showModal(); };
$('restore').onclick = $('restoreNew').onclick = askRestore;
$('rCancel').onclick = () => $('restorer').close();
$('rForm').onsubmit = async e => {
  e.preventDefault();
  try {
    const box = JSON.parse(await $('rFile').files[0].text()), secret = $('rPw').value;
    let recovered = false;
    try { await unlock(box, secret); }
    catch { await unlock(box, secret, true); recovered = true; }
    await save(items);
    $('restorer').close();
    if (recovered) { lock(); askReset(); $('fKey').value = secret; }
    else openApp();
  } catch { $('rErr').textContent = 'Wrong password or key, or not a backup file.'; }
};

const askReset = () => { $('fForm').reset(); $('fErr').textContent = ''; $('reset').showModal(); };
$('forgot').onclick = () => {
  if (!load()?.rec) return alert('No recovery key was set up for this vault, so the password cannot be reset.');
  askReset();
};
$('fCancel').onclick = () => $('reset').close();
$('fForm').onsubmit = async e => {
  e.preventDefault();
  const pw = $('fPw').value;
  try { checkNew(pw, $('fPw2').value); } catch (err) { $('fErr').textContent = err.message; return; }
  try { await unlock(load(), $('fKey').value, true); }
  catch { $('fErr').textContent = 'That recovery key is not correct.'; return; }
  await write(items, { pw: await wrap(raw, pw), rec: meta.rec });
  $('reset').close(); openApp();
  await issueKey(); // the used key is replaced
};
$('newKey').onclick = async () => {
  if (meta.rec && !confirm('Create a new recovery key? The old one will stop working.')) return;
  await issueKey();
};
$('keyCopy').onclick = async () => {
  try { await navigator.clipboard.writeText($('key').textContent); $('keyCopy').textContent = 'Copied'; }
  catch { $('keyCopy').textContent = 'Failed'; }
};
$('keyDone').onclick = () => $('keyBox').close();
$('keyBox').onclose = () => { $('key').textContent = ''; };

// Lock after a minute away, so there is time to paste into another app.
document.addEventListener('visibilitychange', () => {
  if (document.hidden) hiddenAt = Date.now();
  else if (key && Date.now() - hiddenAt > IDLE_MS) lock();
});
// And after two minutes without a touch.
let idle;
for (const ev of ['pointerdown', 'keydown']) document.addEventListener(ev, () => {
  clearTimeout(idle); idle = setTimeout(() => { if (key) lock(); }, 2 * IDLE_MS);
}, true);

if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js');
showGate();
