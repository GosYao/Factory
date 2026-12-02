'use strict';
/* NorthWind Bank agent workspace. Talks to the workspace API; no data is hard-coded here. */
const S = {
  lang: localStorage.getItem('nw.lang') === 'fr' ? 'fr' : 'en',
  me: null, agent: null, queues: {}, pick: {}, detail: null, access: {}, accessError: {},
  running: new Set(), error: null, copied: null, loginError: null, loading: false, input: '', wantCase: null, config: {},
};
const $ = (id) => document.getElementById(id);
const T = (en, fr) => (S.lang === 'fr' ? fr : en);
const L = (o) => (o == null ? '' : typeof o === 'string' ? o : (o[S.lang] ?? o.en ?? o.orig ?? ''));
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const rich = (s) => esc(s).replace(/`([^`]+)`/g, '<code>$1</code>');
const locale = () => (S.lang === 'fr' ? 'fr-CA' : 'en-CA');
const num = (n) => Number(n).toLocaleString(locale());
const TZ = 'America/Toronto';

function torontoParts(iso) {
  const parts = new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).formatToParts(new Date(iso));
  const g = (t) => parts.find((p) => p.type === t).value;
  return { day: `${g('year')}-${g('month')}-${g('day')}`, h: +g('hour'), m: g('minute') };
}
function hm(iso) {
  if (!iso) return '';
  const p = torontoParts(iso);
  const time = S.lang === 'fr' ? `${p.h} h ${p.m}` : `${p.h}:${p.m}`;
  if (p.day === torontoParts(new Date().toISOString()).day) return time;
  const d = new Intl.DateTimeFormat(locale(), { timeZone: TZ, month: 'short', day: 'numeric' }).format(new Date(iso));
  return `${d}, ${time}`;
}
function waiting(iso) {
  const mins = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 60000));
  if (mins < 60) return T(`waiting ${mins} min`, `en attente ${mins} min`);
  const h = Math.round(mins / 60);
  if (h < 48) return T(`waiting ${h} h`, `en attente ${h} h`);
  const d = Math.round(h / 24);
  return T(`waiting ${d} d`, `en attente ${d} j`);
}

async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: { Accept: 'application/json' }, credentials: 'same-origin' };
  if (init.method !== 'GET') {
    init.headers['X-NW-CSRF'] = '1';
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body || {});
  }
  const r = await fetch(path, init);
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== '/api/login') {
    S.me = null; S.detail = null; render();
    throw Object.assign(new Error('signed out'), { status: 401 });
  }
  if (!r.ok) throw Object.assign(new Error(typeof data.detail === 'string' ? data.detail : r.statusText), { status: r.status });
  return data;
}

const AGENT_NAMES = {
  support: () => T('Support agent', 'Agent de soutien'),
  reporting: () => T('Reporting agent', 'Agent de rapports'),
};
const BLURBS = {
  support: () => T('Helps front-line staff with active service orders.', 'Aide le personnel de première ligne avec les commandes de service actives.'),
  reporting: () => T('Answers aggregate questions for operations and compliance.', 'Répond aux questions agrégées pour les opérations et la conformité.'),
};
const QUEUE_NAMES = { support: () => T('Work queue', 'File de travail'), reporting: () => T('Saved questions', 'Questions enregistrées') };
const DATASETS = {
  'customer-orders': () => T('Active service orders', 'Commandes de service actives'),
  'customer-archive': () => T('Closed accounts and completed orders', 'Comptes fermés et commandes terminées'),
};

// ---------------------------------------------------------------- data flow
function errText(e) {
  if (e.message === 'visitor_quota') return T('You have reached today\'s limit of agent questions for the demo. Try again tomorrow.', 'Vous avez atteint la limite quotidienne de questions aux agents pour la démo. Réessayez demain.');
  if (e.message === 'site_quota') return T('The demo has reached its daily limit of agent questions. Try again tomorrow.', 'La démo a atteint sa limite quotidienne de questions aux agents. Réessayez demain.');
  if (e.message === 'conversation_full') return T('This conversation is full. Cases reset every hour.', 'Cette conversation est pleine. Les dossiers sont réinitialisés chaque heure.');
  return e.message;
}

async function signIn(username, password) {
  S.loginError = null;
  try {
    S.me = await api('/api/login', { method: 'POST', body: { username, password } });
    await enter();
  } catch (err) {
    S.loginError = err.status === 401 ? T('Wrong username or password.', "Nom d'utilisateur ou mot de passe incorrect.")
      : err.status === 423 ? T('Too many failed attempts. Try again in 15 minutes.', 'Trop de tentatives échouées. Réessayez dans 15 minutes.')
        : err.status === 429 ? T('Too many attempts from this address. Wait a few minutes.', 'Trop de tentatives depuis cette adresse. Patientez quelques minutes.')
          : err.message;
    render();
  }
}

async function boot() {
  readHash();
  S.config = await api('/api/config').catch(() => ({}));
  try { S.me = await api('/api/me'); await enter(); } catch (e) { if (e.status !== 401) S.loginError = e.message; render(); }
}

async function enter() {
  if (!S.agent || !S.me.agents.includes(S.agent)) S.agent = S.me.agents[0];
  S.loading = true; render();
  await Promise.all(S.me.agents.map(loadQueue));
  S.loading = false;
  let target = null;
  if (S.wantCase) {
    const owner = S.me.agents.find((a) => (S.queues[a] || []).some((c) => c.id === S.wantCase));
    if (owner) { S.agent = owner; target = S.wantCase; }
    S.wantCase = null;
  }
  if (!S.agent || !S.me.agents.includes(S.agent)) S.agent = S.me.agents[0];
  target = target || S.pick[S.agent] || (S.queues[S.agent][0] || {}).id;
  render();
  if (target) await openCase(target);
}

async function loadQueue(agent) { S.queues[agent] = await api(`/api/cases?agent=${encodeURIComponent(agent)}`); }

async function loadAccess(agent = S.agent) {
  try { S.access[agent] = await api(`/api/access?agent=${encodeURIComponent(agent)}`); S.accessError[agent] = null; }
  catch (e) { if (e.status !== 401) S.accessError[agent] = e.message; }
  render();
}

async function openCase(id) {
  S.pick[S.agent] = id; S.error = null; S.copied = null;
  if (!S.detail || S.detail.case.id !== id) S.detail = null;
  render();
  try {
    await api(`/api/cases/${encodeURIComponent(id)}/open`, { method: 'POST' });
    const d = await api(`/api/cases/${encodeURIComponent(id)}`);
    if (S.pick[S.agent] !== id) return;
    S.detail = d; render(); loadAccess();
    if (d.needs_agent) runAgent(id);
  } catch (e) { if (e.status !== 401) { S.error = e.message; render(); } }
}

async function withCase(id, fn) {
  S.running.add(id); S.error = null; render();
  try {
    const d = await fn();
    if (S.detail && S.detail.case.id === id) S.detail = d;
    await loadQueue(d.case.agent);
  } catch (e) { if (e.status !== 401 && S.pick[S.agent] === id) S.error = errText(e); }
  S.running.delete(id); render();
}

function runAgent(id) {
  return withCase(id, () => api(`/api/cases/${encodeURIComponent(id)}/run`, { method: 'POST', body: { lang: S.lang } })).then(() => loadAccess());
}

function post(path, body) {
  const id = S.detail.case.id;
  return withCase(id, () => api(`/api/cases/${encodeURIComponent(id)}/${path}`, { method: 'POST', body }));
}

// ---------------------------------------------------------------- views
function chip(item) {
  switch (item.status) {
    case 'needs_approval': return ['warn', T('Needs approval', 'Approbation requise')];
    case 'access_denied': return ['deny', T('Access denied', 'Accès refusé')];
    case 'approved': return ['ok', T('Approved', 'Approuvé')];
    case 'handed_off': return ['ok', T('Handed off', 'Transféré')];
    case 'declined': return ['plain', T('Declined', 'Refusé')];
    case 'answered': return ['ok', T('Answered', 'Répondu')];
    case 'in_summary': return ['ok', T('In summary', 'Au sommaire')];
    case 'flagged': return ['warn', T(`${item.status_count} flagged`, `${item.status_count} signalés`)];
    case 'ready': return ['plain', item.cadence === 'monthly' ? T('Monthly', 'Mensuel') : T('Ready', 'Prêt')];
    default: return ['plain', T('New', 'Nouveau')];
  }
}

function provenance(r) {
  const none = (en, fr) => `<em>${T(en, fr)}</em>`;
  const sources = (r.sources || []).map((s) => `<code>${esc(s)}</code>`).join('');
  const calls = (r.tool_calls || []).map((c) => `<code>${esc(c.display)}</code><em>${esc(L(c.summary))}</em>`).join('');
  return `<div class="prov">
    <div><span>${T('Sources', 'Sources')}</span>${sources || none('None. No data was read.', "Aucune. Aucune donnée n'a été lue.")}</div>
    <div><span>${T('Tool calls', "Appels d'outils")}</span>${calls || none('None.', 'Aucun.')}</div>
  </div>`;
}

function userBubble(t) {
  return `<div class="you"><div class="who">${esc(t.actor)} · ${hm(t.created_at)}</div><p>${esc(L(t.text))}</p></div>`;
}

function agentBubble(t, agent) {
  const r = t.response;
  const denied = !!r.denied && !(r.facts || []).length;
  const v = r.visuals || {};
  let body = `<p>${rich(L(r.answer))}</p>`;
  if ((r.facts || []).length) body += `<dl class="facts">${r.facts.map((f) => `<dt>${esc(L(f.label))}</dt><dd>${esc(L(f.value))}</dd>`).join('')}</dl>`;
  if (r.next_step && L(r.next_step)) body += `<p>${rich(L(r.next_step))}</p>`;
  if ((v.bars || []).length) {
    const max = Math.max(...v.bars.map((b) => b[2]));
    body += `<div class="bars">${v.bars.map(([n, tr, val]) => `<div class="bar"><div>${esc(n)} <small>· ${esc(tr)}</small></div><i data-w="${Math.round((val / max) * 100)}"></i><b>${num(val)}</b></div>`).join('')}</div>`;
  }
  if ((v.tiles || []).length) body += `<div class="tiles">${v.tiles.map(([val, l]) => `<div class="tile"><b>${num(val)}</b><span>${esc(L(l))}</span></div>`).join('')}</div>`;
  return `<div><div class="who"><i class="dot"></i>${AGENT_NAMES[agent]()} · ${hm(t.created_at)}</div>
    <div class="bubble ${denied ? 'deny' : ''}">${denied ? `<div class="deny-head">${T('Access denied', 'Accès refusé')}</div>` : ''}${body}${provenance(r)}</div></div>`;
}

function statusBubble(agent) {
  if (S.running.has(S.detail.case.id)) {
    return `<div><div class="who"><i class="dot"></i>${AGENT_NAMES[agent]()}</div><div class="bubble"><div class="working"><span class="spinner"></span>${T('Working: reading data and drafting an answer…', 'En cours : lecture des données et rédaction de la réponse…')}</div></div></div>`;
  }
  if (S.error) {
    const retry = S.detail.needs_agent ? `<button class="btn small" data-action="retry">${T('Try again', 'Réessayer')}</button>` : '';
    return `<div class="err">${esc(S.error)} ${retry}</div>`;
  }
  return '';
}

function thread(agent) {
  return S.detail.turns.map((t) => (t.role === 'user' ? userBubble(t) : t.response ? agentBubble(t, agent) : '')).join('') + statusBubble(agent);
}

function latest(field) {
  for (let i = S.detail.turns.length - 1; i >= 0; i -= 1) {
    const r = S.detail.turns[i].response;
    if (r && r[field]) return r[field];
  }
  return null;
}

function readOnlyNote(a) {
  return T(`The agent has read-only access and cannot ${a.verb.en}. Approving sends this to ${a.team.en}, who carry it out.`,
    `L'agent a un accès en lecture seule et ne peut pas ${a.verb.fr}. L'approbation transmet la demande à l'équipe ${a.team.fr}, qui l'exécute.`);
}

function actionCard() {
  const a = S.detail.action;
  if (!a) return '';
  const who = esc(a.decided_by || ''), at = hm(a.decided_at), team = L(a.team);
  const busy = S.running.has(S.detail.case.id) ? 'disabled' : '';
  let foot;
  if (a.status === 'approved') foot = `<div class="result">${T(`Approved by ${who} at ${at}. Sent to ${esc(team)}. The agent made no changes.`, `Approuvé par ${who} à ${at}. Transmis à l'équipe ${esc(team)}. L'agent n'a apporté aucun changement.`)}</div>`;
  else if (a.status === 'handed_off') foot = `<div class="result">${T(`Handed off by ${who} at ${at} to ${esc(team)}.`, `Transféré par ${who} à ${at} à l'équipe ${esc(team)}.`)}</div>`;
  else if (a.status === 'declined') foot = `<div class="result plain">${T(`Declined by ${who} at ${at}. Nothing was sent.`, `Refusé par ${who} à ${at}. Rien n'a été transmis.`)}</div>`;
  else if (a.kind === 'handoff') foot = `<div class="btns"><button class="btn primary" data-action="handoff" ${busy}>${T('Hand off', 'Transférer')}</button></div>`;
  else foot = `<div class="btns"><button class="btn primary" data-action="approve" ${busy}>${T('Approve', 'Approuver')}</button><button class="btn" data-action="decline" ${busy}>${T('Decline', 'Refuser')}</button></div>`;
  const ch = a.kind === 'handoff' || a.status !== 'proposed' ? '' : `<span class="chip warn">${T('A person must approve', 'Une personne doit approuver')}</span>`;
  const note = a.kind === 'handoff' ? L(a.note) : readOnlyNote(a);
  return `<div class="card action"><div class="card-head"><span class="label">${a.kind === 'handoff' ? T('Next step', 'Prochaine étape') : T('Proposed action', 'Action proposée')}</span><span class="grow"></span>${ch}</div><h3>${esc(L(a.title))}</h3><p>${esc(note)}</p>${foot}</div>`;
}

function draftCard() {
  const d = latest('draft_reply');
  if (!d) return '';
  const id = S.detail.case.id;
  const lang = d.language === 'fr' ? 'Français' : 'English';
  return `<div class="card"><div class="card-head"><span class="label">${T('Draft reply to customer', 'Ébauche de réponse au client')}</span><span class="chip plain">${lang} · ${T("customer's preference", 'préférence du client')}</span><span class="grow"></span><button class="btn small" data-action="copy">${S.copied === id ? T('Copied', 'Copié') : T('Copy', 'Copier')}</button></div>
    <p class="draft-text" id="draft">${esc(d.text)}</p><p class="fine">${T('A person reviews and sends every reply.', 'Une personne révise et envoie chaque réponse.')}</p></div>`;
}

function composer() {
  const d = S.detail;
  const busy = S.running.has(d.case.id) || d.needs_agent;
  const dis = busy ? 'disabled' : '';
  return `<div class="composer"><form data-form="ask"><input name="q" maxlength="2000" autocomplete="off" ${dis} aria-label="${T('Message', 'Message')}" placeholder="${T('Ask a follow-up question', 'Poser une question de suivi')}" value="${esc(S.input)}"><button class="btn primary" ${dis}>${T('Send', 'Envoyer')}</button></form>
    <p class="fine">${T('Answers come from an AI model using read-only tools. Check them before acting.', "Les réponses proviennent d'un modèle d'IA utilisant des outils en lecture seule. Vérifiez-les avant d'agir.")}</p></div>`;
}

function supportView() {
  const k = S.detail.case.customer || {};
  const acct = k.account || {};
  const acctLabel = acct.type === 'savings_closed'
    ? T(`Savings (closed ${acct.closed_year})`, `Épargne (fermé en ${acct.closed_year})`)
    : `${acct.type === 'savings' ? T('Savings', 'Épargne') : T('Chequing', 'Chèques')} ${esc(acct.masked || '')}`;
  return `<section class="ctx">
    <span class="avatar big">${esc(k.initials)}</span>
    <div><h1>${esc(k.name)}</h1><div class="sub">${T('Client since', 'Client depuis')} ${esc(k.since)} · ${T('synthetic record', 'dossier synthétique')}</div></div>
    <div class="fields">
      <div><span>${T('Preferred language', 'Langue préférée')}</span>${k.language === 'fr' ? 'Français' : 'English'}</div>
      <div><span>${T('Branch transit', 'Transit de la succursale')}</span>${esc(k.transit)}</div>
      <div><span>${T('Account', 'Compte')}</span>${acctLabel}</div>
      <div><span>${T('SIN', 'NAS')}</span>${T('Not loaded', 'Non chargé')}</div>
    </div>
  </section>
  <div class="thread"><div class="col">${thread('support')}${actionCard()}${draftCard()}</div></div>${composer()}`;
}

function reportingExtra() {
  const v = latest('visuals') || {};
  const d = S.detail, busy = S.running.has(d.case.id) ? 'disabled' : '';
  let out = '';
  if ((v.bars || []).length) {
    out += `<div class="card"><div class="card-head"><span class="label">${T('Next step', 'Prochaine étape')}</span></div>
      ${d.summary ? `<div class="result">${T(`Added to the daily summary by ${esc(d.summary.by)} at ${hm(d.summary.at)}.`, `Ajouté au sommaire quotidien par ${esc(d.summary.by)} à ${hm(d.summary.at)}.`)}</div>` : `<div class="btns"><button class="btn primary" data-action="summary" ${busy}>${T('Add to daily summary', 'Ajouter au sommaire quotidien')}</button></div>`}</div>`;
  }
  if ((v.flags || []).length) {
    out += `<div class="card"><div class="card-head"><span class="label">${T('Flagged for review', 'Signalés pour examen')}</span><span class="grow"></span><span class="chip warn">${T('An analyst decides', 'Un analyste décide')}</span></div>
      ${v.flags.map(([ref, what], i) => `<div class="flag"><div>${esc(L(what))}<small>${esc(ref)}</small></div>${d.referrals[String(i)] ? `<span class="chip ok">${T('Sent to compliance', 'Envoyé à la conformité')}</span>` : `<button class="btn small" data-action="flag" data-id="${i}" ${busy}>${T('Send to compliance analyst', "Envoyer à l'analyste de la conformité")}</button>`}</div>`).join('')}</div>`;
  }
  return out;
}

function reportingView() {
  const c = S.detail.case;
  return `<section class="ctx"><div><h1>${esc(L(c.title))}</h1><div class="sub">${esc(L(c.scope))}</div></div></section>
  <div class="thread"><div class="col">${thread('reporting')}${reportingExtra()}</div></div>${composer()}`;
}

function accessBox() {
  const a = S.access[S.agent];
  if (!a) {
    const msg = S.accessError[S.agent] ? T('Live access check unavailable.', "Vérification d'accès en direct indisponible.") : T('Checking access…', "Vérification de l'accès…");
    return `<div class="box"><div class="box-head"><h2>${T('What this agent can access', 'Ce à quoi cet agent a accès')}</h2></div><p class="fine">${msg}</p></div>`;
  }
  const steps = [[T('Tool', 'Outil'), a.tools.join(', ')], [T('Workload on EKS', 'Charge de travail sur EKS'), a.workload], [T('Service account', 'Compte de service'), a.service_account], [T('IAM role', 'Rôle IAM'), a.iam_role || T('unknown', 'inconnu')]];
  let blockedAt = null, blocked = null;
  (S.detail ? S.detail.turns : []).forEach((t) => { if (t.response && t.response.denied) { blocked = t.response.denied; blockedAt = t.created_at; } });
  const ds = a.datasets.map((d) => {
    const isBlocked = blocked === d.name && d.observed === false;
    const drift = d.observed !== null && d.observed !== d.expected;
    let ch = d.observed === null ? `<span class="chip plain">${T('Unknown', 'Inconnu')}</span>`
      : isBlocked ? `<span class="chip deny">${T('Blocked', 'Bloqué')} ${hm(blockedAt)}</span>`
        : d.observed ? `<span class="chip ok">${T('Read', 'Lecture')}</span>` : `<span class="chip plain">${T('Not granted', 'Non accordé')}</span>`;
    if (drift) ch += `<span class="chip deny">${T('Differs from baseline', 'Diffère de la base')}</span>`;
    return `<div class="ds ${isBlocked || drift ? 'blocked' : d.observed ? '' : 'no'}"><div><code>${esc(d.name)}</code><small>${DATASETS[d.name] ? DATASETS[d.name]() : ''}</small></div><div class="chips">${ch}</div></div>`;
  }).join('');
  const drift = a.drift && a.drift.length ? `<div class="drift"><b>${T('Access drift detected', "Dérive d'accès détectée")}</b>${T('Live access no longer matches the approved baseline for', "L'accès en direct ne correspond plus à la base approuvée pour")} ${a.drift.map((x) => `<code>${esc(x)}</code>`).join(', ')}.</div>` : '';
  return `${drift}<div class="box"><div class="box-head"><h2>${T('What this agent can access', 'Ce à quoi cet agent a accès')}</h2><span class="chip ok">${T('Read-only', 'Lecture seule')}</span></div>
    <ol class="chain">${steps.map(([l, v]) => `<li><span>${l}</span><code>${esc(v)}</code></li>`).join('')}<li><span>${T('Datasets', 'Jeux de données')}</span>${ds}</li></ol>
    <p class="fine"><span class="chip live">${T('Live check', 'Vérification en direct')}</span> ${T('at', 'à')} ${hm(a.checked_at)}</p></div>`;
}

function rightView() {
  const audit = S.detail ? [...S.detail.audit].sort((x, y) => (x.at < y.at ? -1 : 1)) : [];
  const model = (S.access[S.agent] || {}).model || '';
  return `${accessBox()}
    <div class="box"><div class="box-head"><h2>${T('Audit trail', "Piste d'audit")}</h2><span class="fine">${T('This case', 'Ce dossier')}</span></div>
      ${audit.length ? `<ol class="audit">${audit.map((e) => `<li><time>${hm(e.at)}</time><div><b>${esc(e.actor)}</b>${esc(L(e.text))}</div></li>`).join('')}</ol>` : `<p class="fine">${T('No events yet.', 'Aucun événement.')}</p>`}</div>
    <div class="box"><div class="box-head"><h2>${T('Privacy and residency', 'Confidentialité et résidence')}</h2></div>
      <dl class="kv"><dt>${T('Region', 'Région')}</dt><dd>${T('Canada Central (ca-central-1)', 'Canada-Centre (ca-central-1)')}</dd>
      <dt>${T('Model', 'Modèle')}</dt><dd>${model ? `<code>${esc(model)}</code> · ${T('Canada-only inference', 'Inférence au Canada seulement')}` : '—'}</dd>
      <dt>${T('Privacy', 'Vie privée')}</dt><dd>${T('PIPEDA and Quebec Law 25 notices', 'Avis LPRPDE et Loi 25 du Québec')}</dd>
      <dt>${T('Masking', 'Masquage')}</dt><dd>${T('Account numbers masked; SIN never loaded', 'Numéros de compte masqués; NAS jamais chargé')}</dd></dl></div>
    <div class="note"><b>${T('How this panel works.', 'Fonctionnement de ce panneau.')}</b> ${T('Each agent tries to read both datasets with its own AWS role and compares the result with the approved baseline. If the support role gained read access to <code>customer-archive</code>, the second row would turn red. That is the IAM drift scenario.', "Chaque agent tente de lire les deux jeux de données avec son propre rôle AWS et compare le résultat à la base approuvée. Si le rôle de soutien obtenait l'accès en lecture à <code>customer-archive</code>, la deuxième ligne deviendrait rouge. C'est le scénario de dérive IAM.")}</div>`;
}

function leftView() {
  const agents = S.me.agents;
  const sw = agents.length > 1
    ? `<div class="switch" role="group" aria-label="${T('Agent', 'Agent')}">${agents.map((k) => `<button data-action="agent" data-id="${k}" aria-pressed="${k === S.agent}">${AGENT_NAMES[k]()}</button>`).join('')}</div>`
    : `<div class="switch single"><button aria-pressed="true">${AGENT_NAMES[S.agent]()}</button></div>`;
  const items = S.queues[S.agent] || [];
  const list = items.map((x) => {
    const [cls, label] = chip(x);
    const sub = x.customer ? `${esc(x.customer.name)} · ${esc((x.customer.language || '').toUpperCase())} · ${waiting(x.created_at)}` : esc(L(x.sub));
    return `<button class="q" data-action="pick" data-id="${esc(x.id)}" aria-current="${x.id === S.pick[S.agent]}"><strong>${esc(L(x.title))}</strong><span class="sub"><span class="chip ${cls}">${label}</span>${sub}</span></button>`;
  }).join('');
  return `${sw}<p class="blurb">${BLURBS[S.agent]()}</p><span class="label">${QUEUE_NAMES[S.agent]()}</span>${list || `<p class="empty">${S.loading ? T('Loading…', 'Chargement…') : T('Nothing waiting.', 'Rien en attente.')}</p>`}`;
}

function demoBox() {
  const d = S.config.demo;
  if (!d) return '';
  return `<div class="demo"><strong>${T('Public demo', 'Démo publique')}</strong>
    <p>${T(`Sign in as <code>${esc(d.username)}</code> with password <code>${esc(d.password)}</code>.`, `Connectez-vous avec <code>${esc(d.username)}</code> et le mot de passe <code>${esc(d.password)}</code>.`)}</p>
    <p class="fine">${T(`All visitors share the same cases, and they reset every hour. Each visitor can ask the agents ${d.visitor_daily} questions a day. Everything you type is visible to other visitors.`, `Tous les visiteurs partagent les mêmes dossiers, réinitialisés chaque heure. Chaque visiteur peut poser ${d.visitor_daily} questions par jour aux agents. Tout ce que vous écrivez est visible par les autres visiteurs.`)}</p>
    <button class="btn" data-action="demo-login">${T('Sign in with the demo account', 'Se connecter avec le compte de démo')}</button></div>`;
}

function loginView() {
  return `<div class="login-card"><h1>${T('Agent Workspace', 'Espace agent')}</h1><p class="fine">${T('Sign in with your NorthWind staff account.', 'Connectez-vous avec votre compte du personnel NorthWind.')}</p>
    <form data-form="login"><label>${T('Username', "Nom d'utilisateur")}<input name="username" autocomplete="username" required></label>
    <label>${T('Password', 'Mot de passe')}<input name="password" type="password" autocomplete="current-password" required></label>
    ${S.loginError ? `<div class="err">${esc(S.loginError)}</div>` : ''}
    <button class="btn primary">${T('Sign in', 'Se connecter')}</button></form>
    ${demoBox()}
    <p class="fine">${T('Authorized staff only. All activity is logged.', 'Personnel autorisé seulement. Toute activité est journalisée.')}</p></div>`;
}

function render() {
  document.documentElement.lang = locale();
  $('strip').textContent = T('NorthWind Bank is fictional. All customers, accounts and amounts are synthetic. Agents are read-only; a person approves every action.',
    "La Banque NorthWind est fictive. Tous les clients, comptes et montants sont synthétiques. Les agents sont en lecture seule; une personne approuve chaque action.");
  $('product').textContent = T('Agent Workspace', 'Espace agent');
  $('residency').textContent = T('Data stays in Canada', 'Données hébergées au Canada');
  document.querySelectorAll('.lang button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.id === S.lang)));
  const signedIn = !!S.me;
  $('grid').hidden = !signedIn;
  $('login').hidden = signedIn;
  if (!signedIn) {
    $('staff').innerHTML = '';
    const keep = $('login').querySelector('input[name=username]');
    const user = keep ? keep.value : '';
    $('login').innerHTML = loginView();
    if (user) $('login').querySelector('input[name=username]').value = user;
    return;
  }
  const me = S.me;
  const sub = me.demo ? esc(L(me.title)) : `${esc(L(me.title))} · ${T('Staff ID', 'ID employé')} ${esc(me.staff_id)}`;
  $('staff').innerHTML = `<span class="avatar">${esc(me.initials)}</span><div>${esc(me.display_name)}<small>${sub}</small></div><button class="btn small signout" data-action="logout">${T('Sign out', 'Déconnexion')}</button>`;
  $('left').innerHTML = leftView();
  if (!S.detail) {
    $('centre').innerHTML = `<div class="thread"><p class="empty">${S.error ? esc(S.error) : T('Loading…', 'Chargement…')}</p></div>`;
  } else {
    $('centre').innerHTML = S.detail.case.agent === 'support' ? supportView() : reportingView();
  }
  $('right').innerHTML = rightView();
  document.querySelectorAll('[data-w]').forEach((el) => { el.style.width = `${el.dataset.w}%`; });
}

// ---------------------------------------------------------------- events
function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text).catch(() => {});
  const ta = document.createElement('textarea');
  ta.value = text; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); } catch (_) { /* ignore */ }
  ta.remove();
  return Promise.resolve();
}

document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-action]');
  if (!b || b.disabled) return;
  const act = b.dataset.action;
  if (act === 'lang') { S.lang = b.dataset.id; localStorage.setItem('nw.lang', S.lang); render(); return; }
  if (act === 'demo-login' && S.config.demo) { signIn(S.config.demo.username, S.config.demo.password); return; }
  if (!S.me) return;
  if (act === 'logout') { api('/api/logout', { method: 'POST' }).finally(() => { S.me = null; S.detail = null; S.queues = {}; S.access = {}; render(); }); }
  else if (act === 'agent') { S.agent = b.dataset.id; S.detail = null; render(); const id = S.pick[S.agent] || (S.queues[S.agent][0] || {}).id; if (id) openCase(id); }
  else if (act === 'pick') openCase(b.dataset.id);
  else if (act === 'retry') runAgent(S.detail.case.id);
  else if (act === 'copy') { const id = S.detail.case.id; copyText($('draft').textContent).then(() => { S.copied = id; render(); }); }
  else if (act === 'approve' || act === 'decline' || act === 'handoff') post('decision', { decision: act });
  else if (act === 'summary') post('summary', {});
  else if (act === 'flag') post('referrals', { index: Number(b.dataset.id) });
});

document.addEventListener('input', (e) => { if (e.target.name === 'q') S.input = e.target.value; });

document.addEventListener('submit', async (e) => {
  const form = e.target.closest('form[data-form]');
  if (!form) return;
  e.preventDefault();
  if (form.dataset.form === 'login') {
    const fd = new FormData(form);
    await signIn(fd.get('username'), fd.get('password'));
  } else if (form.dataset.form === 'ask') {
    const text = S.input.trim();
    if (!text || !S.detail) return;
    const id = S.detail.case.id;
    S.input = '';
    S.detail.turns.push({ role: 'user', actor: S.me.display_name, created_at: new Date().toISOString(), text: { orig: text } });
    await withCase(id, () => api(`/api/cases/${encodeURIComponent(id)}/messages`, { method: 'POST', body: { text, lang: S.lang } }));
    loadAccess();
  }
});

function readHash() {
  new URLSearchParams(location.hash.slice(1)).forEach((v, k) => {
    if (k === 'lang' && (v === 'en' || v === 'fr')) S.lang = v;
    if (k === 'agent' && (v === 'support' || v === 'reporting')) S.agent = v;
    if (k === 'case') S.wantCase = v;
  });
}
addEventListener('hashchange', () => { readHash(); if (S.me) enter(); else render(); });
boot();
