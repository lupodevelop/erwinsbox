import { MAX_FILE } from './boxcrypto.js';
import { parseInvite } from './v5codec.js';
import { V5 } from './v5client.js';
import { link, PACE_MS, coverClock, unit } from './link.js';
import qrcode from './qrcode.js';

const $ = (id) => document.getElementById(id);
const MAX_TEXT = 2000;
const OPEN_FOR_S = 20; // a sealed message stays open this long, then collapses for good
const MAX_VOICE_S = 60;
const IMAGES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);
const AUDIO = new Set(['audio/webm', 'audio/ogg', 'audio/mp4']);
const EMOJI = '😀 😂 🙂 😉 😍 😎 🤔 😅 😢 😡 👍 👎 👏 🙏 💪 🔥 ✨ 🎉 ❤️ 💀 👀 🐺 🐱 📦 🔒 🕵️ ☕ 🍕 ✅ ❌ ⚠️ ❓'.split(' ');

// Portable copy (opened from a file): no server served this page, so ask which one to use.
const PORTABLE = location.protocol === 'file:';
let home = PORTABLE ? null : location.origin;

// The secret lives only in the fragment, which browsers never send to the server.
// A new link pasted into an open tab changes only the fragment: start over with it.
addEventListener('hashchange', () => location.reload());
// A v5 link carries no box options beyond the keyword. Cover traffic is always on; no crowd, blur or extra nodes yet.
const options = (i) => (i ? { ...i, nodes: [], cover: true, crowd: false, blur: false } : null);
let frag = !PORTABLE && location.hash.length > 1 ? location.hash.slice(1) : null;
let invite = frag ? options(parseInvite(frag)) : null;
if (frag && !invite) $('lobby-err').textContent = 'That invite link is damaged, or comes from an older version.';
$('rules-row').hidden = $('nodes-row').hidden = true;
if (PORTABLE) $('server-row').hidden = false;
if (invite) {
  $('go').textContent = 'Climb into the box';
  $('rules-row').hidden = $('nodes-row').hidden = true; // set by whoever opened the box, carried in the link
  if (invite.keyword) {
    $('kw-label').textContent = 'Keyword';
    $('keyword').required = true;
    $('kw-hint').textContent = 'This box needs a keyword. Ask whoever invited you, on another channel. A different keyword opens a different box, and nobody can tell which is which.';
  } else {
    for (const id of ['kw-label', 'keyword', 'kw-hint']) $(id).hidden = true;
  }
}
const inviteLink = () => `${home}/#${frag}`;

const hue = (fp) => parseInt(fp.slice(0, 4), 16) % 360;
const human = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const human_t = (s) => (s % 86400 === 0 ? `${s / 86400} d` : s % 3600 === 0 ? `${s / 3600} h` : s % 60 === 0 ? `${s / 60} min` : `${s} s`);
const el = (tag, props = {}) => Object.assign(document.createElement(tag), props);

function line(cls, nick, fp, ...content) {
  const li = el('li', { className: cls });
  if (nick) {
    const b = el('b', { textContent: nick });
    if (fp) b.style.setProperty('--h', hue(fp));
    li.append(b, ' ');
  }
  for (const c of content) li.append(typeof c === 'string' ? el('span', { textContent: c }) : c);
  const log = $('log');
  const stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 40;
  log.append(li);
  if (stick) log.scrollTop = log.scrollHeight;
  return li;
}

// The message disappears for everyone who shows it, ttl seconds after it is shown. A received message (`id`) goes when the client says its
// deadline passed, counted on the larger of its two clocks; the sender's own copy goes on a timer.
function vanish(li, ttl, cleanup, id) {
  if (!ttl) return;
  li.append(el('small', { className: 'ttl', textContent: ` vanishes in ${human_t(ttl)}` }));
  let t = null;
  // The timer holds the node and so its text: the session's end cancels it and empties the node.
  const forget = owned(() => { clearTimeout(t); expiring.delete(id); li.replaceChildren(); li.remove(); cleanup?.(); });
  const go = () => { forget(); expiring.delete(id); li.remove(); cleanup?.(); };
  if (id) expiring.set(id, go);
  else t = setTimeout(go, ttl * 1000);
}

// What to do when the client says a received message reached its deadline, by id.
const expiring = new Map();

// What the session put on the page that outlives a call: lifetime timers, countdowns, reveal
// callbacks and the payloads they hold. Each owner registers a cleanup and drops it when its own
// end comes first. wipeSession() runs the rest, so nothing from the session outlives its end, not
// even until the page navigates.
const sessionOwned = new Set();
const owned = (fn) => { sessionOwned.add(fn); return () => sessionOwned.delete(fn); };
// Every blob URL and payload shown, until its own cleanup runs.
const liveMedia = new Set();
function wipeSession() {
  for (const f of [...sessionOwned]) try { f(); } catch { /* wipe the rest anyway */ }
  sessionOwned.clear();
  expiring.clear();
  for (const release of [...liveMedia]) release();
  $('log').replaceChildren();
}

// -> [elements, cleanup]. Only raster images and audio render inline; everything else is a download.
function media(name, mime, data) {
  const kind = IMAGES.has(mime) || AUDIO.has(mime) ? mime : 'application/octet-stream';
  const url = URL.createObjectURL(new Blob([data], { type: kind }));
  const parts = [el('a', { href: url, download: name, textContent: `${name} (${human(data.length)})` })];
  if (IMAGES.has(mime)) parts.unshift(el('img', { src: url, alt: name, className: 'pic' }));
  if (AUDIO.has(mime)) parts.unshift(el('audio', { src: url, controls: true, className: 'voice' }));
  // Revoking the URL does not stop a player that already has the data: stop it and drop its source.
  const players = parts.filter((p) => p.tag === 'audio' || p.tagName === 'AUDIO');
  const release = () => {
    liveMedia.delete(release);
    for (const a of players) { a.pause?.(); a.removeAttribute?.('src'); a.load?.(); }
    URL.revokeObjectURL(url);
    data.fill(0);
  };
  liveMedia.add(release);
  return [parts, release];
}

// Schrödinger: the message is in the box until someone looks. Opened once, then it collapses for good. `reveal` asks the client for the content,
// which it gives the first time only; the client says when the window after the reveal has passed (`id`), 20 s or the ttl if shorter.
function sealed(nick, fp, reveal, ttl, discard, id) {
  const open = el('button', { type: 'button', className: 'seal', textContent: '📦 Sealed · open once' });
  const li = line('msg sealed', nick, fp, open);
  let collapse = null, stop = null;
  // Nothing of the payload outlives the item: not on expiry, not when it is closed, not at the end.
  const release = () => {
    collapse?.();
    li.replaceChildren();
    reveal = null;
    open.onclick = null;
    discard?.();
    discard = null;
    forget();
  };
  const forget = owned(release);
  open.onclick = () => {
    if (!reveal) return;
    const got = reveal();
    reveal = null; // once
    if (!got) return;
    const [parts, cleanup] = got;
    let left = ttl > 0 ? Math.min(ttl, OPEN_FOR_S) : OPEN_FOR_S;
    const close = el('button', { type: 'button', className: 'ghost small', textContent: `Close (gone in ${left} s)` });
    const countdown = setInterval(() => { left = Math.max(0, left - 1); close.textContent = `Close (gone in ${left} s)`; }, 1000);
    expiring.set(id, () => collapse?.());
    stop = () => { clearInterval(countdown); expiring.delete(id); };
    open.replaceWith(...parts, close);
    li.classList.add('opened');
    collapse = () => {
      if (!collapse) return;
      collapse = null;
      stop();
      cleanup();
      li.replaceChildren(li.firstChild, ' ', el('span', { className: 'gone', textContent: 'looked at · the box is empty now' }));
      li.classList.remove('opened');
      discard?.();
      discard = null;
      forget();
    };
    close.onclick = () => collapse?.();
  };
  return li;
}

// valid() is checked after the last await, right before the DOM is touched: an update that the
// session's end or a newer update made stale changes nothing. `remove(id)`, at the creator, puts a
// Remove button beside every other member.
async function renderMembers(s, status, valid, remove) {
  const emoji = await s.safetyEmoji(), code = await s.safetyCode();
  if (!valid()) return;
  $('sas-emoji').textContent = emoji;
  $('sas').textContent = code;
  const ul = $('members');
  ul.replaceChildren();
  for (const [id, p] of [[null, { nick: s.nick + ' (you)', fp: s.fp }], ...s.peers]) {
    const n = el('span', { className: 'nick', textContent: p.nick });
    n.style.setProperty('--h', hue(p.fp));
    const li = el('li');
    li.append(n, el('code', { textContent: p.fp }));
    if (id && remove) {
      const b = el('button', { type: 'button', className: 'remove', textContent: 'Remove' });
      b.setAttribute('aria-label', `Remove ${p.nick}`);
      b.onclick = () => { b.disabled = true; remove(id); };
      li.append(b);
    }
    ul.append(li);
  }
  const k = s.peers.size;
  $('status').textContent = (k ? `box sealed · ${k + 1} inside` : 'box sealed · alone for now, send the invite link') + status();
}

$('enter').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('lobby-err').textContent = '';
  if (!window.isSecureContext || !crypto.subtle) {
    $('lobby-err').textContent = 'WebCrypto needs a secure context: use https, a .onion address, localhost or the portable file.';
    return;
  }
  if (PORTABLE) {
    // Accept a full invite link, or just a server to open a new box on.
    const v = $('server').value.trim();
    const [base, f] = v.split('#');
    frag = f;
    if (!/^https?:\/\/[\x21-\x7e]+$/.test(base)) { $('lobby-err').textContent = 'Paste an invite link, or a server address starting with http:// or https://.'; return; }
    home = base.replace(/\/+$/, '');
    if (frag !== undefined) {
      invite = options(parseInvite(frag));
      if (!invite) { $('lobby-err').textContent = 'That invite link is damaged, or comes from an older version.'; return; }
      if (invite.keyword && !$('keyword').value.trim()) { $('lobby-err').textContent = 'This box needs a keyword.'; $('keyword').focus(); return; }
    }
  }
  const keyword = $('keyword').value;
  $('go').disabled = true;
  $('go').textContent = keyword.trim() ? 'Stretching the keyword…' : 'Sealing…';
  let s;
  try {
    if (invite) s = await V5.join(invite, keyword);
    else {
      let client;
      ({ client, fragment: frag } = await V5.create(keyword));
      s = client;
      invite = options(parseInvite(frag));
    }
  } catch {
    $('lobby-err').textContent = 'This browser lacks Ed25519/X25519 in WebCrypto. Update it (Firefox 130+, Chrome 133+, Safari 17+, Tor Browser 15+).';
    $('go').disabled = false;
    return;
  }
  $('keyword').value = '';
  $('server').value = '';
  if (!PORTABLE) history.replaceState(null, '', location.pathname); // keep the secret out of the address bar
  $('lobby').hidden = true;
  $('chat').hidden = false;
  if (invite.keyword) $('invite-hint').textContent = 'The link alone does not open this box: share the keyword on another channel.';
  connect(s);
});

function connect(s) {
  // The page's own node first, then the extra bridged nodes listed in the invite link.
  const nodes = [...new Set([home, ...invite.nodes])];
  // Box rules: the same for every member, fixed by the link. Nobody can switch them off for themselves.
  const cover = invite.cover || invite.crowd;
  let once = false;
  $('log').classList.toggle('veiled', !!invite.blur);
  $('rules').textContent = [cover ? 'cover traffic' : 'no cover traffic', invite.blur ? 'privacy blur' : 'no blur', invite.crowd ? 'hidden in the crowd' : null, invite.keyword ? 'keyword' : null].filter(Boolean).join(' · ');
  const status = () => (cover ? ' · cover traffic on' : '') + (invite.crowd ? ' · in the crowd' : '') + (nodes.length > 1 ? ` · node ${net.cur + 1}/${nodes.length}` : '');
  // What the session started and its end must stop (media, their timers). After the end, `over`
  // holds and nothing new starts.
  let over = false, renders = 0, endNote = null;
  const owned = new Set();
  const own = (stop) => { owned.add(stop); return () => owned.delete(stop); };
  const refresh = () => { const n = ++renders; return renderMembers(s, status, () => !over && n === renders, s.creator ? removeMember : null); };

  const show = (ev) => {
    for (const x of ev) {
      if (x.type === 'msg' && x.once) sealed(x.nick, x.fp, () => { const e = net.reveal(x.id); return e && [[el('span', { textContent: e.text })], () => {}]; }, x.ttl, null, x.id);
      else if (x.type === 'msg') vanish(line('msg', x.nick, x.fp, x.text), x.ttl, null, x.id);
      else if (x.type === 'file' && x.once) sealed(x.nick, x.fp, () => { const e = net.reveal(x.id); return e && media(e.name, e.mime, e.data); }, x.ttl, null, x.id);
      else if (x.type === 'file') { const [parts, cleanup] = media(x.name, x.mime, x.data); vanish(line('msg', x.nick, x.fp, ...parts), x.ttl, cleanup, x.id); }
      else if (x.type === 'expire') expiring.get(x.id)?.();
      else if (x.type === 'filestart') line('sys', null, null, `${x.nick} is sending ${x.name} (${human(x.size)})…`);
      else if (x.type === 'sent') line('sys', null, null, `${x.name}: sent.`);
      else if (x.type === 'notsent') line('sys warn', null, null, `${x.name}: not sent (${x.why}). Nobody received part of it.`);
      else if (x.type === 'gap') line('sys warn', null, null, `Messages from ${x.nick} were lost on the way, and the rest of theirs cannot be read here. Leave and rejoin with the link to read them again.`);
      else if (x.type === 'join') line('sys', null, null, `${x.nick} climbed in · ${x.fp}. Compare the safety emoji again.`);
      else if (x.type === 'leave') line('sys', null, null, x.timeout ? `${x.nick} went silent and was removed` : `${x.nick} left the box`);
      else if (x.type === 'knock') knock(x);
      else if (x.type === 'admitted') line('sys', null, null, 'The creator let you in.');
      // Times only, for diagnostics: no content and no key.
      else if (x.type === 'diag' || x.type === 'trace') document.dispatchEvent(new CustomEvent('erwinsbox:diag', { detail: { what: x.what, deadline: x.deadline } }));
      else if (x.type === 'end') {
        // Shown by ended(), after the session's lines are wiped.
        endNote = x.reason === 'closed' ? 'The creator closed the box. Nothing was kept.' : x.reason === 'removed' ? 'The creator removed you from the box. Nothing was kept.'
          : 'The box expired: the creator renewed nothing in time. Nothing was kept.';
        queueMicrotask(() => net.leave());
      }
    }
    // The update's promise goes back to link.js, which ends the session if it rejects.
    if (ev.some((x) => x.type === 'join' || x.type === 'leave')) return refresh();
  };

  // The creator removes a member: the new view and the Keys of the new generation go out, and the member list follows.
  const removeMember = async (id) => {
    const r = await s.remove(id);
    if (over) return;
    if (r.out.length && !net.push(r.out)) return;
    await show(r.ev);
  };

  // A join request at the creator: nobody enters until the creator lets them in.
  const knock = (x) => {
    const b = el('button', { type: 'button', className: 'admit', textContent: 'Let in' });
    b.onclick = async () => {
      b.disabled = true;
      const r = await s.admit(x.id);
      if (over) return;
      if (r.out.length && !net.push(r.out)) return;
      b.textContent = 'Let in ✓';
      await show(r.ev);
    };
    line('sys', null, null, `Someone knocks · ${x.fp}. Compare the fingerprint with them, then `, b);
  };

  // What the page keeps beside the log: draft, invite and its QR, safety code, members, and the
  // controls whose closures still hold the session. The invite secret is zeroed in place.
  const clearSessionUi = () => {
    $('text').value = '';
    $('emoji').hidden = true;
    const qr = $('qr');
    qr.hidden = true;
    qr.width = qr.height = 0;
    $('sas-emoji').textContent = $('sas').textContent = '';
    $('members').replaceChildren();
    $('file').value = '';
    for (const id of ['copy', 'qr-btn']) { $(id).onclick = null; $(id).disabled = true; }
    $('attach').onclick = null;
    $('file').onchange = null;
    $('mic').onclick = null;
    invite.secret?.fill?.(0);
  };
  const ended = (reason) => {
    over = true;
    wipeSession(); // every ending, before anything navigates
    clearSessionUi();
    for (const stop of owned) try { stop(); } catch { /* stop the rest anyway */ }
    owned.clear();
    $('dot').classList.remove('on');
    $('status').textContent = 'box opened · session over';
    $('text').disabled = true;
    if (reason === 'overflow') line('sys warn', null, null, 'Too much traffic waiting: you left the box.');
    else if (reason === 'lost') line('sys warn', null, null, 'Connection lost: you are out of the box and nothing was kept. Open the link again to ask to rejoin.');
    else if (reason === 'error') line('sys warn', null, null, 'Something went wrong: you left the box. Nothing was kept.');
    else if (endNote) line('sys', null, null, endNote);
  };
  const ready = () => {
    $('dot').classList.add('on');
    line('sys', null, null, `You are in. Your fingerprint is ${s.fp}.` + (nodes.length > 1 ? ` Hopping at random between ${nodes.length} nodes.` : ''));
    return refresh();
  };
  const net = link(s, { nodes, cover, crowd: invite.crowd, gap: coverClock(), ui: { show, refresh, ready, ended } }, { unit });
  const { leave } = net;

  addEventListener('pagehide', leave);
  // The creator's leave closes the box for everyone: the sealed Close goes out as the last frame.
  if (s.creator) $('leave').textContent = 'Close the box';
  $('leave').onclick = async () => {
    if (s.creator && !over) await s.close();
    leave();
    location.replace(PORTABLE ? location.href.split('#')[0] : location.pathname);
  };
  // Panic: Esc twice within 600 ms leaves, wipes the page and replaces it with a blank one.
  let lastEsc = 0;
  addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (e.timeStamp - lastEsc < 600) {
      leave();
      document.body.replaceChildren();
      location.replace('about:blank');
    }
    lastEsc = e.timeStamp;
  });

  $('copy').onclick = async () => {
    try { await navigator.clipboard.writeText(inviteLink()); $('copy').textContent = 'Copied'; }
    catch { $('copy').textContent = 'Copy failed: use QR'; }
    setTimeout(() => { $('copy').textContent = 'Copy invite link'; }, 1500);
  };
  $('qr-btn').onclick = () => {
    const c = $('qr');
    c.hidden = !c.hidden;
    $('qr-btn').setAttribute('aria-expanded', String(!c.hidden));
    if (c.hidden) return;
    const q = qrcode(0, 'M');
    q.addData(inviteLink());
    q.make();
    const n = q.getModuleCount(), px = 4, quiet = 4;
    c.width = c.height = (n + 2 * quiet) * px;
    const g = c.getContext('2d');
    g.fillStyle = '#fff';
    g.fillRect(0, 0, c.width, c.height);
    g.fillStyle = '#000';
    for (let r = 0; r < n; r++) for (let k = 0; k < n; k++) if (q.isDark(r, k)) g.fillRect((k + quiet) * px, (r + quiet) * px, px, px);
  };

  const pick = $('emoji');
  for (const em of EMOJI) {
    const b = el('button', { type: 'button', textContent: em, role: 'menuitem' });
    b.onclick = () => {
      const t = $('text');
      const at = t.selectionStart ?? t.value.length;
      t.value = t.value.slice(0, at) + em + t.value.slice(t.selectionEnd ?? at);
      t.focus();
      t.selectionStart = t.selectionEnd = at + em.length;
    };
    pick.append(b);
  }
  $('emoji-btn').onclick = () => { pick.hidden = !pick.hidden; $('emoji-btn').setAttribute('aria-expanded', String(!pick.hidden)); };

  // View once applies to the next text, file or voice message.
  const onceBtn = $('once');
  onceBtn.onclick = () => { once = !once; onceBtn.setAttribute('aria-pressed', String(once)); };
  const takeOnce = () => { const o = once; once = false; onceBtn.setAttribute('aria-pressed', 'false'); return o; };
  const sentSealed = () => line('msg mine sealed', s.nick, s.fp, el('span', { className: 'gone', textContent: 'sealed message sent · each reader can open it once' }));

  const ttl = () => Number($('ttl').value);
  // After the end nothing is written to the page and the data a late callback carries is zeroed.
  const note = (...args) => (over ? null : line(...args));
  const sendData = async (name, mime, data, voice = false) => {
    if (over) { data.fill(0); return; }
    if (data.length === 0 || data.length > MAX_FILE) { note('sys warn', null, null, `${name}: files must be 1 byte to 5 MB.`); return; }
    const o = takeOnce();
    let n;
    try { n = await net.sendFile(name, mime, data, ttl(), o, voice); } catch (e) { note('sys warn', null, null, `${name}: ${e.message}`); return; }
    if (n === null || over) { data.fill(0); return; } // the session ended while the file was sealed
    const secs = Math.ceil((n * (cover ? 110 : PACE_MS)) / 1000);
    line('sys', null, null, `Sending ${name} (${human(data.length)}), about ${secs} s…`);
    if (o) sentSealed();
    else { const [parts, cleanup] = media(name, mime, data.slice()); vanish(line('msg mine', s.nick, s.fp, ...parts), ttl(), cleanup); }
  };
  $('attach').onclick = () => $('file').click();
  $('file').onchange = async (e) => {
    const f = e.target.files[0];
    e.target.value = '';
    if (f) await sendData(f.name, f.type, new Uint8Array(await f.arrayBuffer())); // sendData checks the end after the read
  };

  // Walkie-talkie: click to record, click again to send (stops by itself after a minute).
  const mic = $('mic');
  let rec = null;
  // Only offered where recording can actually work (Tor Browser, for one, has no microphone).
  mic.hidden = !(navigator.mediaDevices?.getUserMedia && window.MediaRecorder);
  // The recording belongs to the session: its end stops recorder, tracks and timers, and a
  // permission that arrives after the end is released at once.
  let asking = false;
  mic.onclick = async () => {
    if (rec) { rec.stop(); return; }
    if (over || asking) return;
    asking = true;
    let stream;
    try { stream = await navigator.mediaDevices.getUserMedia({ audio: true }); }
    catch { mic.hidden = true; note('sys warn', null, null, 'Voice messages are off: this browser gives no microphone access.'); return; }
    finally { asking = false; }
    // From here the stream is owned: the session's end, a failure below or the end of the
    // recording releases it, whichever comes first, exactly once.
    let r = null, tick = null, limit = null, done = false;
    const chunks = [];
    const finish = () => {
      if (done) return false;
      done = true;
      disown();
      clearInterval(tick);
      clearTimeout(limit);
      stream.getTracks().forEach((t) => t.stop());
      if (rec === r) rec = null;
      mic.textContent = '🎤';
      mic.setAttribute('aria-pressed', 'false');
      return true;
    };
    // The session ended: stop without sending.
    const disown = own(() => { finish(); try { if (r && r.state !== 'inactive') r.stop(); } catch { /* released anyway */ } });
    if (over) { finish(); return; }
    try {
      const type = ['audio/webm;codecs=opus', 'audio/ogg;codecs=opus', 'audio/mp4'].find((t) => MediaRecorder.isTypeSupported(t)) ?? '';
      r = new MediaRecorder(stream, type ? { mimeType: type, audioBitsPerSecond: 24000 } : {});
      r.ondataavailable = (e) => chunks.push(e.data);
      r.onstop = async () => {
        if (!finish()) return;
        const mime = (r.mimeType || 'audio/webm').split(';')[0];
        const data = new Uint8Array(await new Blob(chunks).arrayBuffer());
        await sendData(`voice.${mime.split('/')[1]}`, mime, data, true); // sendData drops it if the session is over
      };
      rec = r;
      const started = Date.now();
      tick = setInterval(() => { mic.textContent = `■ ${Math.round((Date.now() - started) / 1000)} s`; }, 250);
      limit = setTimeout(() => { if (rec === r) r.stop(); }, MAX_VOICE_S * 1000);
      r.start(1000);
    } catch {
      finish();
      note('sys warn', null, null, 'Recording could not start: nothing was recorded.');
      return;
    }
    mic.setAttribute('aria-pressed', 'true');
  };

  const text = $('text');
  const submit = async () => {
    const t = text.value.trim();
    if (!t || !net.up) return;
    if (new TextEncoder().encode(t).length > MAX_TEXT) { line('sys warn', null, null, 'Too long for one frame.'); return; }
    text.value = '';
    pick.hidden = true;
    const o = takeOnce();
    let sent;
    try { sent = await net.send(t, ttl(), o); } catch (e) { if (over) return; if (!text.value) text.value = t; note('sys warn', null, null, `Not sent: ${e.message}.`); return; }
    if (!sent) return;
    if (o) sentSealed();
    else vanish(line('msg mine', s.nick, s.fp, t), ttl());
  };
  $('composer').addEventListener('submit', (e) => { e.preventDefault(); submit(); });
  text.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) { e.preventDefault(); submit(); } });
  text.focus();
}

(PORTABLE ? $('server') : $('go')).focus();
