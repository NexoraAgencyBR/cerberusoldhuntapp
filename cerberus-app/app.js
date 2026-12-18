/* Cerberus no celular. Conversa com a extensão com tudo cifrado (AES-GCM).
 * A chave fica só neste aparelho; o endereço do app não guarda dado nenhum. */
(() => {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const fmt = (n, d = 0) => n == null || !isFinite(n) ? '—' : Number(n).toLocaleString('pt-BR', { minimumFractionDigits: d, maximumFractionDigits: d });
  const dur = (min) => min == null ? '—' : min >= 60 ? `${Math.floor(min / 60)}h ${String(Math.round(min % 60)).padStart(2, '0')}min` : `${Math.round(min)}min`;
  const hhmm = (t) => new Date(t).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
  const mem = {
    get(k) { try { return JSON.parse(localStorage.getItem('cb_' + k)); } catch { return null; } },
    set(k, v) { try { localStorage.setItem('cb_' + k, JSON.stringify(v)); } catch {} },
    del(k) { try { localStorage.removeItem('cb_' + k); } catch {} }
  };

  // ---------- chave ----------
  const b64 = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64 = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
  const enc = (s) => new TextEncoder().encode(s);
  const pickKey = (s) => (String(s).match(/(?:#k=|^)([A-Za-z0-9_-]{43})\s*$/) || [])[1] || null;
  let K = null, secret = null;
  async function useSecret(s) {
    const part = async (l) => new Uint8Array(await crypto.subtle.digest('SHA-256', enc(`cerberus|${l}|${s}`)));
    K = { key: await crypto.subtle.importKey('raw', await part('key'), 'AES-GCM', false, ['encrypt', 'decrypt']), up: 'cbu-' + b64((await part('up')).slice(0, 18)), down: 'cbd-' + b64((await part('down')).slice(0, 18)) };
    secret = s;
  }
  async function seal(o) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc('up') }, K.key, enc(JSON.stringify(o))));
    const all = new Uint8Array(12 + ct.length); all.set(iv); all.set(ct, 12);
    return b64(all);
  }
  async function open(text) {
    try { const a = unb64(text); return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: a.slice(0, 12), additionalData: enc('down') }, K.key, a.slice(12)))); }
    catch { return null; }
  }

  // ---------- estado ----------
  let tab = 'home', st = mem.get('state'), hist = mem.get('hist'), shots = null, stock = null, note = '', sheet = null, bootAt = Date.now(), netBad = '', downAt = 0;
  const waits = new Map(), seen = new Set();
  const who = mem.get('who') || b64(crypto.getRandomValues(new Uint8Array(6))); mem.set('who', who);
  const live = { pc: null, dc: null, state: 'off', lastAt: 0, fails: 0, nextTry: 0, timer: 0 };
  const isLive = () => live.dc?.readyState === 'open' && Date.now() - live.lastAt < 15000;
  let pts = (mem.get('pts') || []).filter((x) => Date.now() - x[0] < 3600000), wake = null;
  const PULLS = ['Pets', 'Pedras', 'Gema da Alma', 'Artefatos místicos', 'Receitas', 'Livros', 'Tesouros de pet'];
  const CATS = ['Itens', 'Escama', 'Couro', 'Chifre', 'Garra', 'Olho', 'Esfera', 'Pet', 'Livros', 'Tesouro de Pet', 'Pedra', 'Artefato Místico', 'Gema da Alma'];
  const RARS = [['INCOMUM', 'Incomum'], ['RARO', 'Raro'], ['ÉPICO', 'Épico']];
  const COSTS = [[100, '100+10'], [10, '10+1'], [1, '×1']];
  const marks = { pull: new Set(), comb: new Set(mem.get('comb') || ['Itens']) };

  // ---------- mensageiro (MQTT por WebSocket seguro) ----------
  // Usa dois servidores públicos ao mesmo tempo: se um cair, o outro segura.
  // Eles só veem texto cifrado; a chave nunca sai dos seus aparelhos.
  const BROKERS = ['wss://broker.emqx.io:8084/mqtt', 'wss://broker.hivemq.com:8884/mqtt'];
  function makeBus(topic, onText, onChange) {
    const E = new TextEncoder(), D = new TextDecoder();
    const str = (t) => { const b = E.encode(t); return [b.length >> 8, b.length & 255, ...b]; };
    const packet = (head, body) => {
      const len = []; let n = body.length;
      do { let d = n % 128; n = Math.floor(n / 128); if (n) d |= 128; len.push(d); } while (n);
      const out = new Uint8Array(1 + len.length + body.length);
      out[0] = head; out.set(len, 1); out.set(body, 1 + len.length);
      return out;
    };
    const links = BROKERS.map((url) => ({ url, ws: null, ready: false, wait: 1000, next: 0, seenAt: 0, pingAt: 0 }));
    let dead = false;
    function open(l) {
      let ws; try { ws = new WebSocket(l.url, 'mqtt'); } catch { l.next = Date.now() + 30000; return; }
      l.ws = ws; l.seenAt = l.pingAt = Date.now(); ws.binaryType = 'arraybuffer';
      let buf = new Uint8Array(0);
      ws.onopen = () => ws.send(packet(16, [...str('MQTT'), 4, 2, 0, 60, ...str('cb' + Math.random().toString(36).slice(2, 14))]));
      ws.onmessage = (e) => {
        l.seenAt = Date.now();
        const add = new Uint8Array(e.data), all = new Uint8Array(buf.length + add.length); all.set(buf); all.set(add, buf.length); buf = all;
        for (;;) { // um pacote pode chegar partido ou colado em outro
          let i = 1, n = 0, m = 1, b;
          do { if (i >= buf.length) return; b = buf[i++]; n += (b & 127) * m; m *= 128; } while (b & 128 && i < 5);
          if (n > 65536) return ws.close();
          if (buf.length < i + n) return;
          const type = buf[0] >> 4, body = buf.slice(i, i + n);
          buf = buf.slice(i + n);
          if (type === 2) { if (body[1]) return ws.close(); ws.send(packet(130, [0, 1, ...str(topic), 0])); }
          if (type === 9) { l.ready = true; l.wait = 1000; onChange(); }
          if (type === 3) { const t = (body[0] << 8) | body[1]; if (D.decode(body.slice(2, 2 + t)) === topic) onText(D.decode(body.slice(2 + t))); }
        }
      };
      ws.onclose = () => { if (l.ws !== ws) return; l.ws = null; l.ready = false; l.next = Date.now() + l.wait; l.wait = Math.min(l.wait * 2, 60000); if (!dead) onChange(); };
    }
    const tick = () => {
      if (dead) return;
      const now = Date.now();
      for (const l of links) {
        if (!l.ws) { if (now >= l.next) open(l); continue; }
        if (now - l.seenAt > 100000 || (!l.ready && now - l.seenAt > 15000)) { const w = l.ws; l.ws = null; l.ready = false; l.next = now + l.wait; l.wait = Math.min(l.wait * 2, 60000); try { w.close(); } catch {} onChange(); continue; }
        if (l.ready && now - l.pingAt > 25000) { l.pingAt = now; l.ws.send(new Uint8Array([192, 0])); }
      }
    };
    const timer = setInterval(tick, 2000); tick();
    return {
      tick,
      ready: () => links.some((l) => l.ready),
      send(to, text) { let ok = false; const p = packet(48, [...str(to), ...E.encode(text)]); for (const l of links) if (l.ready) { try { l.ws.send(p); ok = true; } catch {} } return ok; },
      close() { dead = true; clearInterval(timer); links.forEach((l) => { const w = l.ws; l.ws = null; l.ready = false; try { w?.close(); } catch {} }); }
    };
  }

  // ---------- conversa ----------
  let bus = null, skew = 0, hbAt = 0;
  async function send(msg, label) {
    if (!K) return null;
    const id = b64(crypto.getRandomValues(new Uint8Array(9)));
    if (isLive() && msg.c !== 'rtc') live.dc.send(JSON.stringify({ ...msg, id }));
    else {
      for (let i = 0; i < 24 && !bus?.ready(); i++) await new Promise((ok) => setTimeout(ok, 250)); // espera conectar
      if (!bus?.ready() || !bus.send(K.up, await seal({ ...msg, id, ts: Date.now() + skew }))) {
        if (msg.c !== 'hb') toast(navigator.onLine ? 'Não consegui falar com o mensageiro. Tentando de novo…' : 'O celular está sem internet.', true);
        return null;
      }
    }
    if (label) {
      note = label;
      waits.set(id, setTimeout(() => { waits.delete(id); note = ''; toast('O computador não respondeu em 2 min. Veja se o jogo está aberto no Chrome.', true); draw(); }, 120000));
      draw();
    }
    return id;
  }
  function settle(id) { const t = waits.get(id); if (t) clearTimeout(t); waits.delete(id); note = ''; }
  function listen() {
    if (!K || bus) return;
    downAt = Date.now();
    bus = makeBus(K.down, async (text) => {
      const m = text.length < 40000 && await open(text);
      if (!m || seen.has(m.mid || m.id + m.t)) return;
      seen.add(m.mid || m.id + m.t);
      if (m.t === 'rtc') return gotAnswer(m);
      receive(m);
    }, () => { downAt = bus?.ready() ? 0 : downAt || Date.now(); if (bus?.ready() && Date.now() - hbAt > 3000) beat(true); conn(); });
  }
  function beat(hi) { hbAt = Date.now(); send({ c: 'hb', hi: !!hi }); } // avisa o computador que tem alguém olhando
  function receive(m) {
    if (m.t === 'noview') { toast(m.msg, true); return; }
    if (m.t === 'state') { if (st && m.at <= st.at && st.at - m.at < 600000) return; skew = m.at - Date.now(); const old = st; st = m; sample(); const lk = (m.lucky || []).find((x) => x.l || x.s); if (old?.lucky && lk && lk.t > Math.max(0, ...old.lucky.map((x) => x.t))) { toast(`Saiu no tiro: ${lk.i}, ${[lk.l && 'Lendário', lk.s && 'Shiny'].filter(Boolean).join(' ')}!`); try { navigator.vibrate?.([200, 100, 200, 100, 400]); } catch {} } const lg = (m.drops || []).find((x) => x.l); if (old && lg && lg.t > Math.max(0, ...(old.drops || []).map((x) => x.t)) ) { toast('Lendário! ' + (lg.p ? 'Parceiro ' : '') + lg.i); try { navigator.vibrate?.([200, 100, 200, 100, 400]); } catch {} } if (!isLive() || Date.now() % 5 === 0) mem.set('state', st); if (old && !/^(home|drops)$/.test(tab)) return conn(); }
    if (m.t === 'hist') { hist = m; mem.set('hist', hist); }
    if (m.t === 'reply') {
      if (m.wait) { if (waits.has(m.id)) { clearTimeout(waits.get(m.id)); waits.set(m.id, setTimeout(() => { settle(m.id); draw(); }, 600000)); note = m.msg; } }
      else if (waits.has(m.id) || !m.ok) { settle(m.id); toast(m.msg, !m.ok); }
    }
    if (m.t === 'shots') { shots = m; const mine = waits.has(m.id); settle(m.id); if (mine) openPull(); }
    if (m.t === 'stock') { stock = m; const mine = waits.has(m.id); settle(m.id); if (mine) openComb(); }
    draw();
  }
  // ---------- ao vivo: conexão direta com o computador ----------
  function liveOff(failed) {
    clearTimeout(live.timer);
    try { live.pc?.close(); } catch {}
    live.pc = live.dc = live.stream = null; live.state = 'off'; attach();
    if (failed) { live.fails++; live.nextTry = Date.now() + [60000, 180000, 600000, 1800000][Math.min(3, live.fails - 1)]; }
    draw();
  }
  async function goLive(manual) {
    if (!K || live.state !== 'off' || document.visibilityState !== 'visible' || typeof RTCPeerConnection === 'undefined') return;
    if (!bus?.ready() || (!manual && Date.now() < live.nextTry)) return;
    live.state = 'try'; conn();
    const pc = live.pc = new RTCPeerConnection({ iceServers: [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] }] });
    const dc = pc.createDataChannel('cerberus');
    pc.addTransceiver('video', { direction: 'recvonly' });
    pc.ontrack = (e) => { live.stream = new MediaStream([e.track]); attach(); };
    dc.onopen = () => { if (live.pc !== pc) return; clearTimeout(live.timer); live.dc = dc; live.state = 'on'; live.fails = 0; live.lastAt = Date.now(); if (viewOn) view(true); draw(); };
    dc.onmessage = (e) => { live.lastAt = Date.now(); let m; try { m = JSON.parse(e.data); } catch { return; } receive(m); };
    dc.onclose = () => { if (live.pc === pc) { live.nextTry = Date.now() + 5000; liveOff(false); } };
    pc.onconnectionstatechange = () => { if (live.pc === pc && pc.connectionState === 'failed') liveOff(true); };
    live.timer = setTimeout(() => { if (live.pc === pc && live.state !== 'on') liveOff(true); }, 30000);
    try {
      await pc.setLocalDescription(await pc.createOffer());
      await new Promise((ok) => { const t = setTimeout(ok, 3000); pc.onicecandidate = (e) => { if (!e.candidate) { clearTimeout(t); ok(); } }; });
      if (live.pc !== pc) return;
      const sdp = pc.localDescription.sdp.split(/\r?\n/).filter((l) => !/^a=candidate:.* tcp /i.test(l)).join('\r\n');
      live.ask = await send({ c: 'rtc', who, sdp });
      if (!live.ask) liveOff(true);
    } catch { if (live.pc === pc) liveOff(true); }
  }
  // ---------- tela do jogo ----------
  let viewOn = mem.get('view') !== false;
  function view(on) { viewOn = on; mem.set('view', on); if (isLive()) live.dc.send(JSON.stringify({ c: 'view', on, id: b64(crypto.getRandomValues(new Uint8Array(6))) })); attach(); }
  function attach() {
    const v = $('#game'), w = $('#visor'); if (!v) return;
    const ok = isLive() && viewOn && live.stream;
    if (ok && v.srcObject !== live.stream) { v.srcObject = live.stream; v.play().catch(() => {}); }
    if (!ok && v.srcObject) v.srcObject = null;
    w.classList.toggle('on', !!ok);
    $('#vmsg').textContent = !isLive() ? 'A imagem aparece quando a conexão estiver ao vivo' : !viewOn ? 'Imagem desligada' : st?.hid ? 'O jogo está em segundo plano no PC, então a imagem congela' : '';
  }
  function gotAnswer(m) {
    if (!live.pc || live.state !== 'try' || m.id !== live.ask || live.pc.signalingState !== 'have-local-offer') return;
    live.pc.setRemoteDescription({ type: 'answer', sdp: m.sdp }).catch(() => liveOff(true));
  }
  // ---------- gráfico ----------
  function sample() {
    if (st.off || st.xg == null) return;
    const l = pts[pts.length - 1];
    if (l && (st.xg < l[1] || st.cg < l[2])) pts = []; // a sessão foi zerada no computador
    if (l && pts.length && st.at - l[0] < 5000) return;
    pts.push([st.at, st.xg, st.cg]);
    while (pts.length > 720 || (pts.length && st.at - pts[0][0] > 3600000)) pts.shift();
    if (pts.length % 6 === 0) mem.set('pts', pts);
  }
  // ritmo de verdade nos 5 min anteriores a cada ponto
  function rates(i) {
    const out = [];
    for (let n = 0, j = 0; n < pts.length; n++) {
      while (pts[n][0] - pts[j][0] > 300000 && j < n - 1) j++;
      const dt = pts[n][0] - pts[j][0];
      if (dt >= 60000) out.push([pts[n][0], (pts[n][i] - pts[j][i]) / dt * 3600000]);
    }
    return out;
  }
  function chart(i, title, unit, d) {
    const R = rates(i), now = R.length ? R[R.length - 1][1] : null;
    const head = `<div class="row ch"><span>${title} <span class="dim small">últimos 5 min</span></span><b>${now == null ? '—' : fmt(now, d) + unit}</b></div>`;
    if (R.length < 3) return head + '<p class="note">O gráfico aparece depois de alguns minutos de dados.</p>';
    const W = 340, H = 90, t0 = R[0][0], t1 = R[R.length - 1][0], top = Math.max(...R.map((r) => r[1])) * 1.1 || 1;
    const xy = R.map(([t, v]) => `${((t - t0) / (t1 - t0 || 1) * W).toFixed(1)},${(H - v / top * (H - 4)).toFixed(1)}`);
    return `${head}<svg class="chart" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img" aria-label="${title}, de ${hhmm(t0)} a ${hhmm(t1)}"><polygon points="0,${H} ${xy.join(' ')} ${W},${H}"/><polyline points="${xy.join(' ')}"/></svg>
      <div class="ax"><span>${hhmm(t0)}</span><span>máx. ${fmt(top / 1.1, d)}${unit}</span><span>${hhmm(t1)}</span></div>`;
  }
  async function keepAwake(on) {
    mem.set('awake', on);
    try { if (on && document.visibilityState === 'visible') { wake = await navigator.wakeLock.request('screen'); } else { await wake?.release(); wake = null; } }
    catch { if (on) toast('Este celular não deixou manter a tela ligada.', true); }
  }

  // ---------- telas ----------
  let toastT, holding = false;
  function toast(text, bad) { const t = $('#toast'); t.textContent = text; t.className = bad ? 'bad' : ''; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => (t.hidden = true), bad ? 8000 : 6000); }
  function conn() {
    const el = $('#conn'); let text, bad = false;
    if (!K) text = 'Não conectado';
    else if (netBad) { text = netBad; bad = true; }
    else if (downAt && Date.now() - downAt > 12000) { text = navigator.onLine ? 'Reconectando…' : 'Celular sem internet'; bad = true; }
    else if (isLive()) text = st?.off ? 'Ao vivo, mas o jogo saiu da batalha' : 'Ao vivo';
    else {
      const s = st ? Math.round((Date.now() + skew - st.at) / 1000) : null, off = Date.now() - bootAt > 20000;
      const when = s == null ? 'Esperando o computador…' : s < 60 ? 'Atualizado agora' : `Atualizado há ${dur(s / 60)}`;
      if (s != null && s > 60 && off) { text = `Sem notícia do computador há ${dur(s / 60)}`; bad = true; }
      else if (s == null && off) { text = 'O computador não respondeu'; bad = true; }
      else text = live.state === 'try' ? when + ', ligando ao vivo…' : when + (s == null ? '' : ', a cada 5 s');
    }
    el.textContent = text; el.className = bad ? 'bad' : isLive() ? 'live' : '';
  }
  const chk = (kind, list) => list.map((c) => `<label class="row"><span>${esc(c)}</span><input type="checkbox" data-mark="${kind}" value="${esc(c)}" ${marks[kind].has(c) ? 'checked' : ''}></label>`).join('');
  const busy = () => waits.size ? 'disabled' : '';
  const luckyRows = (l) => l.map((x) => `<div class="row"><span class="${x.l ? 'leg' : x.s ? 'shi' : 'epi'}">${x.q > 1 ? fmt(x.q) + 'x ' : ''}${esc(x.i)}<br><span class="small">${x.l ? 'Lendário' : x.e ? 'Épico' : 'Raro'}${x.s ? ' · Shiny' : ''}</span></span><span class="dim small">${esc(x.c)}<br>${new Date(x.t).toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' })} ${hhmm(x.t)}</span></div>`).join('');
  const views = {
    home() {
      if (!st) return '<p class="box">Esperando a primeira resposta do computador. Deixe o jogo aberto no Chrome, com "Ligar o app do celular" marcado no painel.</p>';
      const s = st, bar = (c, l, v, p) => `<div class="small"><span class="dim">${l}</span> ${v}</div><div class="bar"><i class="${c}" data-p="${Math.max(0, Math.min(100, p || 0))}"></i></div>`, bar2 = (...a) => `<div>${bar(...a)}</div>`;
      const hp = s.hpv && s.hpv[0] != null ? `${fmt(s.hpv[0])} / ${fmt(s.hpv[1])}` : fmt(s.hp) + '%';
      return `${bar('hp', 'Vida', hp, s.hp)}<div class="two">${bar2('fu', 'Fúria', fmt(s.fury) + '%', s.fury)}${bar2('xp', 'XP', fmt(s.xp, 1) + '%', s.xp)}</div>
        <div class="two hero"><div><span>XP por hora, média</span><b>${fmt(s.xph, 1)}%</b></div><div><span>Próximo nível em</span><b>${dur(s.lvlMin)}</b></div></div>
        <div class="row"><span class="dim">Cobre por hora</span><span>${fmt(s.cph)}</span></div>
        ${s.buffs ? `<h2>Bônus ativos</h2><div class="chips">${s.buffs.map(([l, ok]) => `<span class="${ok ? 'yes' : 'no'}">${esc(l)}<i>${ok ? 'ativo' : 'desligado'}</i></span>`).join('')}</div>` : ''}
        ${isLive() ? '' : `<p class="box small">${live.state === 'try' ? 'Ligando a conexão direta com o computador. Enquanto isso, atualiza a cada 5 s.' : 'Sua rede não deixou a conexão direta. Atualiza a cada 5 s.'}</p>${live.state === 'try' ? '' : '<button class="btn" data-a="live">Tentar ao vivo</button>'}`}
        <h2>Ritmo</h2>${chart(1, 'XP por hora', '%', 1)}${chart(2, 'Cobre por hora', '', 0)}
        <h2>Comandos</h2>
        ${s.busy ? `<p class="box">${esc(s.status || 'Automação em andamento…')}</p>` : ''}
        <div class="two"><button class="btn" data-do="collect" ${busy()}>Recolher</button><button class="btn" data-do="bag" ${busy()}>Ver mochila</button>
        <button class="btn" data-do="scroll" ${busy()}>Trocar scroll</button><button class="btn" data-do="food" ${busy()}>Trocar comida</button>
        <button class="btn" data-a="city" ${busy()}>Ir à cidade</button><button class="btn warn" data-do="stop">Parar</button>${s.paused ? '<button class="btn main" data-do="resume">Voltar</button>' : '<button class="btn" data-do="pause">Pausar tudo</button>'}</div>
        ${s.paused ? '<p class="note">Automações pausadas. Os avisos continuam.</p>' : ''}
        <h2>Recursos</h2>${Object.entries(s.coins || {}).map(([k, v]) => `<div class="row"><span>${esc(k === 'GOLD' ? 'Gold' : k)}</span><span>${fmt(v)}</span></div>`).join('')}
        ${s.bmk > Date.now() ? `<div class="row"><span>Mercado Negro muda em</span><span>${dur((s.bmk - Date.now()) / 60000)}</span></div>` : ''}${s.prey ? `<div class="row"><span>Prey</span><span class="ok">${s.prey} rolagem(ns) grátis</span></div>` : ''}
        ${s.bag ? `<div class="row"><span>Mochila <span class="dim small">${s.bagAt ? 'às ' + hhmm(s.bagAt) : ''}</span></span><span>${fmt(s.bag[0])} de ${fmt(s.bag[1])}</span></div>` : ''}
        <h2>Consumíveis</h2>${(s.items || []).map((i) => `<div class="row"><span>${esc(i.n)}</span><span class="${i.c === 0 ? 'red' : ''}">${fmt(i.c)}</span></div>`).join('')}`;
    },
    drops() {
      const d = st?.drops || [], n = st?.luckyN;
      return `${n ? `<h2>Saiu nos tiros</h2><div class="three"><div class="leg"><b>${fmt(n.l)}</b>Lendários</div><div class="epi"><b>${fmt(n.e)}</b>Épicos</div><div class="shi"><b>${fmt(n.s)}</b>Shiny</div></div>${luckyRows(st.lucky || []) || '<p class="note">Quando sair Épico, Lendário ou Shiny, aparece aqui.</p>'}` : ''}<h2>Seus drops</h2>${d.length ? d.map((x) => `<div class="row"><span class="${x.l ? 'leg' : ''}">${x.p ? 'Parceiro ' : ''}${esc(x.i)}${x.l ? '<br><span class="small">Lendário</span>' : ''}</span><span class="dim">${hhmm(x.t)}</span></div>`).join('') : '<p class="note">Nenhum drop Épico ou melhor nesta sessão.</p>'}
        <h2>O que as automações fizeram</h2>${(st?.log || []).map((x) => `<div class="row"><span class="small">${esc(x.x)}</span><span class="dim small">${hhmm(x.t)}</span></div>`).join('') || '<p class="note">Nada ainda.</p>'}`;
    },
    pull: () => `<h2>Dar tiro</h2><p class="note">Marque o que quer. Antes de gastar, você escolhe qual tiro e confirma.</p>${chk('pull', PULLS)}<p></p><button class="btn main" data-a="pull" ${busy()}>Continuar</button>`,
    comb: () => `<h2>Combinar</h2><p class="note">Marque as categorias. O computador lê o estoque e você escolhe a raridade e as tentativas.</p>${chk('comb', CATS)}<p></p><button class="btn main" data-a="comb" ${busy()}>Continuar</button>`,
    more() {
      const set = st?.set || {}, tog = [['autoCollect', 'Recolher automaticamente'], ['swapScroll', 'Trocar o scroll quando acabar'], ['swapDrop', 'Sem scroll de XP, usar o de Drop'], ['swapFood', 'Trocar a comida quando acabar'], ['bagAuto', 'Conferir a mochila de tempos em tempos'], ['fountainOn', 'Jogar moeda na Fonte'], ['feedOn', 'Alimentar um animal'], ['shopOn', 'Comprar na cidade o que faltar'], ['reportOn', 'Enviar relatório']];
      const day = (k) => k.slice(8) + '/' + k.slice(5, 7);
      return `<h2>Automações</h2>${st ? tog.map(([k, l]) => `<label class="row"><span>${l}</span><input type="checkbox" data-set="${k}" ${set[k] ? 'checked' : ''}></label>`).join('') : '<p class="note">Esperando o computador.</p>'}
        <h2>Por dia</h2>${hist?.days?.length ? hist.days.map((d) => `<div class="row"><span>${day(d.k)} <span class="dim small">${dur(d.ms / 60000)}</span><br><span class="dim small">${fmt(d.cobre)} de cobre, ${fmt(d.drops)} drops${d.leg ? `, <span class="leg">${d.leg} lendário(s)</span>` : ''}</span></span><span>+${fmt(d.xp, 1)}%</span></div>`).join('') : '<p class="note">Carregando do computador…</p>'}
        <h2>Áreas por XP/hora</h2>${hist?.areas?.length ? hist.areas.map((a) => `<div class="row"><span>${esc(a.a)} <span class="dim small">${esc(a.m)}, nv ${esc(a.lv)}</span><br><span class="dim small">${fmt(a.c)} de cobre/h em ${dur(a.ms / 60000)}</span></span><span>${fmt(a.x, 1)}%</span></div>`).join('') : '<p class="note">Sem áreas ainda.</p>'}
        <h2>Este celular</h2><label class="row"><span>Manter a tela ligada</span><input type="checkbox" data-awake ${mem.get('awake') ? 'checked' : ''}></label><p class="note">Ligue para deixar ao vivo o dia inteiro. De preferência, com o celular no carregador.</p><div class="two"><button class="btn" data-a="copykey">Copiar código</button><button class="btn warn" data-a="forget">Desconectar</button></div>
        <p class="note">No iPhone, depois de adicionar à tela inicial, abra pelo ícone e cole o código uma vez.</p>`;
    }
  };
  const pairView = () => `<h2>Conectar ao computador</h2><p>No painel da extensão, abra <b>Alertas</b>, ligue o app do celular e aponte a câmera para o QR code.</p>
    <p class="note">Já copiou o código? Cole aqui:</p><input type="text" id="code" autocomplete="off" autocapitalize="off" spellcheck="false" aria-label="Código de conexão"><p></p><button class="btn main" data-a="pair">Conectar</button>`;
  function draw() {
    conn();
    $('#nav').hidden = !K; $('#refresh').hidden = true;
    $('#visor').hidden = !K || tab !== 'home' || !st;
    if (st) { $('#vname').textContent = st.name || ''; $('#vsub').textContent = `Nível ${st.level ?? '?'} · ${st.area || '?'}${/cidade/i.test(st.area || '') ? '' : ' ' + (st.mode || '')}`; }
    attach();
    $('#nav').innerHTML = [['home', 'Início'], ['drops', 'Drops'], ['pull', 'Tiros'], ['comb', 'Combinar'], ['more', 'Mais']].map(([k, l]) => `<button data-tab="${k}" ${tab === k ? 'aria-current="page"' : ''}>${l}</button>`).join('');
    if (document.activeElement?.id !== 'code' && !holding) $('#view').innerHTML = K ? (note ? `<p class="box" role="status">${esc(note)}</p>` : '') + views[tab]() : pairView();
    document.querySelectorAll('[data-p]').forEach((e) => (e.style.transform = `scaleX(${e.dataset.p / 100})`));
  }

  // ---------- confirmação ----------
  const unit = (o) => sheet.kind === 'pull' ? o : 5;
  const free = (it, o) => sheet.kind === 'pull' ? it.free : it.free[o];
  const max = (it, o = it.opt) => o == null ? 0 : Math.min(sheet.kind === 'pull' ? 50 : 200, Math.floor(free(it, o) / unit(o)));
  function openPull() {
    const list = shots.list.filter(([c]) => marks.pull.has(c)).map(([cat, , f]) => ({ cat, free: f, times: 1, opt: null }));
    showSheet('pull', list);
  }
  function openComb() { showSheet('comb', stock.list.map(([cat, a, b, c]) => ({ cat, free: { INCOMUM: a, RARO: b, 'ÉPICO': c }, times: 1, opt: null }))); }
  function showSheet(kind, items) {
    sheet = { kind, opts: kind === 'pull' ? COSTS : RARS, items };
    items.forEach((it) => { const o = sheet.opts.find(([v]) => max(it, v) >= 1); it.opt = o ? o[0] : null; });
    drawSheet();
  }
  const plan = () => sheet.items.filter((i) => i.opt != null && i.times > 0);
  const total = () => plan().reduce((n, i) => n + unit(i.opt) * i.times, 0);
  const okText = () => sheet.kind === 'pull' ? `OK, gastar ${fmt(total())} tiros` : `OK, usar ${fmt(total())} itens`;
  const line = (it) => sheet.kind === 'pull' ? `Gasta ${fmt(it.opt * it.times)} de ${fmt(it.free)} livres.` : `Usa ${fmt(it.times * 5)} de ${fmt(free(it, it.opt))} livres. Cada tentativa tem 10% de chance.`;
  function drawSheet() {
    const el = $('#sheet'); el.hidden = !sheet;
    if (!sheet) { el.innerHTML = ''; return; }
    const top = el.querySelector('.card')?.scrollTop || 0;
    el.innerHTML = `<div class="card" role="dialog" aria-modal="true" aria-label="Confirmar"><h2>${sheet.kind === 'pull' ? 'Qual tiro?' : 'Qual combinação?'}</h2>
      ${sheet.items.map((it, i) => `<div class="item"><b>${esc(it.cat)}</b>${it.opt == null ? `<p class="note">${sheet.kind === 'pull' ? 'Sem tiros livres.' : 'Menos de 5 livres da mesma raridade.'} Fica de fora.</p>` : `
        <div class="opts">${sheet.opts.map(([v, l]) => `<button data-i="${i}" data-opt="${v}" aria-pressed="${it.opt === v}" ${max(it, v) < 1 ? 'disabled' : ''}>${l}</button>`).join('')}</div>
        <div class="qty"><label>${sheet.kind === 'pull' ? 'Vezes' : 'Tentativas'} <input type="number" inputmode="numeric" min="1" max="${max(it)}" data-times="${i}" value="${it.times}"></label><button class="btn" data-max="${i}">Máx. ${fmt(max(it))}</button></div>
        <div class="small ${sheet.kind === 'comb' && it.opt !== 'INCOMUM' ? 'red' : 'dim'}" data-line="${i}">${line(it)}</div>`}</div>`).join('')}
      <p></p><div class="two"><button class="btn" data-a="cancel">Cancelar</button><button class="btn main" data-a="ok" ${total() ? '' : 'disabled'}>${okText()}</button></div></div>`;
    el.querySelector('.card').scrollTop = top;
  }
  const clamp = (it, v) => Math.max(1, Math.min(Math.floor(Number(v) || 1), max(it)));

  // ---------- toques ----------
  document.addEventListener('click', async (e) => {
    holding = false; const b = e.target.closest('button'); if (!b) return;
    const d = b.dataset;
    if (d.tab) { tab = d.tab; draw(); scrollTo(0, 0); $('#fx').className = ''; void $('#fx').offsetWidth; $('#fx').className = 'go'; setTimeout(() => ($('#fx').className = ''), 620); if (tab === 'more' && (isLive() || !hist || Date.now() - hist.at > 1800000)) send({ c: 'hist' }); return; }
    if (d.a === 'live') return goLive(true);
    if (d.a === 'view') return view(!viewOn);
    if (d.a === 'zoom') return $('#visor').classList.toggle('near');
    if (d.a === 'city') return send({ c: 'city' }, 'Pedindo para ir à cidade…');
    if (d.do) return send({ c: 'do', a: d.do }, { collect: 'Pedindo para recolher…', bag: 'Pedindo para ver a mochila…', scroll: 'Pedindo a troca de scroll…', food: 'Pedindo a troca de comida…', stop: 'Pedindo para parar…', pause: 'Pedindo para pausar…', resume: 'Pedindo para voltar…' }[d.do]);
    if (d.a === 'pull') { if (!marks.pull.size) return toast('Marque pelo menos uma categoria.', true); return send({ c: 'shots' }, 'Pedindo o saldo de tiros…'); }
    if (d.a === 'comb') { if (!marks.comb.size) return toast('Marque pelo menos uma categoria.', true); return send({ c: 'stock', cats: [...marks.comb] }, 'Pedindo para ler o estoque…'); }
    if (d.opt) { const it = sheet.items[d.i]; it.opt = sheet.kind === 'pull' ? +d.opt : d.opt; it.times = clamp(it, it.times); return drawSheet(); }
    if (d.max) { const it = sheet.items[d.max]; it.times = max(it); return drawSheet(); }
    if (d.a === 'cancel') { sheet = null; return drawSheet(); }
    if (d.a === 'ok') {
      const k = sheet.kind, p = plan().map((i) => k === 'pull' ? { cat: i.cat, cost: i.opt, times: i.times } : { cat: i.cat, opt: i.opt, times: i.times });
      sheet = null; drawSheet();
      return send({ c: k, plan: p }, 'Pedido enviado. Esperando o computador…');
    }
    if (d.a === 'pair') { const k = pickKey($('#code').value.trim()); if (!k) return toast('Esse código não é válido. Copie de novo no painel.', true); document.activeElement?.blur(); return connect(k); }
    if (d.a === 'copykey') return navigator.clipboard.writeText(secret).then(() => toast('Código copiado. Não mande para ninguém.'), () => toast('Não consegui copiar.', true));
    if (d.a === 'forget') { if (d.sure) { bus?.close(); bus = null; liveOff(false); pts = []; mem.del('pts'); K = null; secret = null; st = hist = null; ['key', 'state', 'hist'].forEach(mem.del); draw(); } else { d.sure = 1; b.textContent = 'Toque de novo'; } }
  });
  document.addEventListener('input', (e) => {
    const i = e.target.dataset.times; if (i == null || !sheet) return;
    const it = sheet.items[i]; it.times = clamp(it, e.target.value);
    $(`[data-line="${i}"]`).textContent = line(it); $('[data-a=ok]').textContent = okText();
  });
  // com a tela mudando a cada segundo, não redesenha no meio de um toque
  document.addEventListener('pointerdown', () => (holding = true));
  ['pointerup', 'pointercancel'].forEach((n) => document.addEventListener(n, () => setTimeout(() => (holding = false), 350)));
  document.addEventListener('change', (e) => {
    const t = e.target;
    if (t.dataset.awake != null) keepAwake(t.checked);
    if (t.dataset.times != null && sheet) t.value = sheet.items[t.dataset.times].times;
    if (t.dataset.mark) { t.checked ? marks[t.dataset.mark].add(t.value) : marks[t.dataset.mark].delete(t.value); if (t.dataset.mark === 'comb') mem.set('comb', [...marks.comb]); }
    if (t.dataset.set) { if (st) st.set[t.dataset.set] = t.checked; send({ c: 'set', k: t.dataset.set, v: t.checked }); }
  });

  // ---------- início ----------
  async function connect(s) {
    await useSecret(s); mem.set('key', s); tab = 'home'; bootAt = Date.now(); draw(); bus?.close(); bus = null; listen();
  }
  document.addEventListener('visibilitychange', () => {
    if (!K) return;
    if (document.visibilityState === 'visible') {
      listen();
      if (mem.get('awake')) keepAwake(true);
      if (live.state === 'on' && !isLive()) live.nextTry = 0;
      beat(true);
    } else if (!isLive()) { bus?.close(); bus = null; }
  });
  setInterval(() => {
    conn();
    if (!K || document.visibilityState !== 'visible') return;
    if (live.state === 'on' && !isLive()) { live.nextTry = Date.now(); liveOff(false); }
    if (!bus) listen();
    if (!isLive() && Date.now() - hbAt > 18000 && bus?.ready()) beat();
    if (live.state === 'off') goLive();
  }, 3000);
  (async () => {
    const fromUrl = pickKey(location.hash);
    if (location.hash) history.replaceState(null, '', location.pathname); // tira a chave da barra de endereço
    const s = fromUrl || mem.get('key');
    if (fromUrl && fromUrl !== mem.get('key')) { st = hist = null; }
    if (s) await connect(s); else draw();
    if (mem.get('awake')) keepAwake(true);
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
  })();
})();
