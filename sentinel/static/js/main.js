import {severityChart, timeline} from './charts.js';

const icons = {
  overview: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
  events: '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
  import: '<path d="M12 16V4m-5 5 5-5 5 5M4 15v5h16v-5"/>',
  anomaly: '<path d="M3 18h18M5 15l5-6 4 4 6-8"/><path d="M16 5h4v4"/>',
  risk: '<path d="M12 3 3 19h18L12 3zm0 6v4m0 3h.01"/>',
  incidents: '<rect x="5" y="5" width="14" height="16" rx="2"/><path d="M9 5V3h6v2m-6 6h6m-6 4h6"/>',
  reports: '<path d="M6 3h8l4 4v14H6zm7 0v5h5M9 12h6m-6 4h6"/>',
  audit: '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/>',
  shield: '<path d="M12 3 4 6v5c0 5 3 8 8 10 5-2 8-5 8-10V6zm-3 9 2 2 4-4"/>',
  key: '<circle cx="8" cy="12" r="4"/><path d="M12 12h8m-3 0v3"/>',
};
const icon = key => `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[key]}</svg>`;
const labels = {overview:'Overview', events:'Security Events', import:'Log Import', anomaly:'Anomaly Detection', risk:'Risk Analysis', incidents:'Incident Management', reports:'Reports', audit:'Audit Logs'};
const severities = ['Low', 'Medium', 'High', 'Critical'];
const statuses = ['Open', 'Investigating', 'Resolved'];
const page = document.querySelector('main');
const dialog = document.querySelector('dialog');
const notice = document.querySelector('#notice');
const filter = {from:'',to:'',severity:'',q:''};
let eventPage = 1, selectedIncident = null, currentEvents = [], renderVersion = 0, noticeTimer;
const html = value => String(value ?? '').replace(/[&<>"']/g, char => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[char]);
const num = value => Number(value).toLocaleString();
const stamp = value => html(value.replace('T', ' ').replace(/\.\d+Z$|Z$/, ' UTC'));
const tag = value => `<span class="tag ${html(value.toLowerCase())}">${html(value)}</span>`;
const opts = (items, value) => items.map(item => `<option${item === value ? ' selected' : ''}>${html(item)}</option>`).join('');
const route = () => location.hash.slice(1) in labels && Object.hasOwn(labels, location.hash.slice(1)) ? location.hash.slice(1) : 'overview';
const query = extra => new URLSearchParams({...Object.fromEntries(Object.entries(filter).filter(([,v]) => v)), ...extra});
const button = (text, attributes = '') => `<button class="button" type="button" ${attributes}>${text}</button>`;
const heading = (title, description, actions = '') => `<div class="page-head"><div><h1>${title}</h1><p class="subtitle">${description}</p></div>${actions}</div>`;
const panel = (title, description, content) => `<section class="panel"><div class="panel-head"><div><h2>${title}</h2>${description ? `<p class="muted">${description}</p>` : ''}</div></div>${content}</section>`;
const table = (names, rows, empty = 'No matching records.') => rows.length
  ? `<div class="table-wrap"><table><thead><tr>${names.map(name => `<th scope="col">${name}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`
  : `<p class="empty">${empty}</p>`;
const filterForm = (search = false) => `<form id="filters" class="filterbar">
  ${search ? `<label>Search<input name="q" type="search" maxlength="120" placeholder="Path, client, status or category" value="${html(filter.q)}"></label>` : ''}
  <label>From<input name="from" type="date" value="${html(filter.from)}"></label>
  <label>To<input name="to" type="date" value="${html(filter.to)}"></label>
  <label>Severity<select name="severity"><option value="">All severities</option>${opts(severities, filter.severity)}</select></label>
  <button class="button" type="submit">Apply filters</button>${button('Clear', 'data-action="clear"')}</form>`;

async function api(path, body) {
  const headers = {};
  const options = {headers};
  if (body !== undefined) {
    options.method = 'POST';
    headers['X-Sentinel-Request'] = '1';
    if (body instanceof FormData) options.body = body;
    else {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(body);
    }
  }
  const response = await fetch(`api/${path}`, options);
  const data = await response.json().catch(() => null);
  if (!response.ok || data === null) throw new Error(data?.error || 'Unable to reach Sentinel. Check your connection.');
  return data;
}

function flash(text, error = false) {
  clearTimeout(noticeTimer);
  notice.textContent = text;
  notice.classList.toggle('error', error);
  notice.hidden = false;
  noticeTimer = setTimeout(() => { notice.hidden = true; }, 6500);
}

function nav() {
  const groups = [['Monitor', ['overview','events','import']], ['Detection', ['anomaly','risk']], ['Response', ['incidents','reports','audit']]];
  document.querySelector('#navigation').innerHTML = groups.map(([group, keys]) =>
    `<p class="nav-group">${group.toUpperCase()}</p>${keys.map(key => `<a class="nav-link" href="#${key}"${route() === key ? ' aria-current="page"' : ''}>${icon(key)}${labels[key]}</a>`).join('')}`).join('');
  document.querySelector('#breadcrumb').textContent = labels[route()];
}

function eventsTable(events, compact = false) {
  currentEvents = events;
  const headers = compact ? ['Event', 'Category', 'Severity', 'Timestamp', 'Details']
    : ['Timestamp', 'Event', 'Client', 'HTTP', 'Duration', 'Severity', 'Risk', 'Details'];
  return table(headers, events.map(event => {
    const time = `<td>${stamp(event.timestamp)}</td>`;
    const path = `<td class="path" title="${html(event.path)}">${html(event.path)}</td>`;
    const severity = `<td>${tag(event.severity)}</td>`;
    const details = `<td><button class="text-button" type="button" data-event="${event.id}">View</button></td>`;
    return `<tr>${compact ? path + `<td>${html(event.category)}</td>` + severity + time
      : time + path + `<td>${html(event.client)}</td><td>${html(event.method)} ${event.status}</td><td>${num(event.duration_ms)} ms</td>` + severity + `<td>${event.risk}/100</td>`}${details}</tr>`;
  }), 'No events match this view.');
}

function overview(data) {
  const cards = [
    ['Total events',data.total,'events',''], ['Suspicious events',data.suspicious,'risk','amber'],
    ['High-risk events',data.high_risk,'shield','red'], ['Auth failures',data.auth_failures,'key','purple'],
    ['Open incidents',data.open_incidents,'incidents',''], ['Resolved incidents',data.resolved_incidents,'shield','green']
  ];
  return heading('Security Overview','Monitor application activity, anomalous behavior and incident response.',
    '<a class="button primary" href="#import">' + icon('import') + ' Import logs</a>')
    + filterForm() + `<div class="stats">${cards.map(([label,value,key,color]) => `<div class="stat"><div class="stat-icon ${color}">${icon(key)}</div><span class="stat-title">${label}</span><strong class="metric">${num(value)}</strong></div>`).join('')}</div>`
    + `<div class="grid">${panel('Event timeline','Application events and suspicious activity · UTC',timeline(data.timeline))}
    ${panel('Severity distribution','Risk classifications for the selected events',severityChart(data.severity))}</div>`
    + `<div class="grid">${panel('Anomaly scores','Highest Isolation Forest score per period',timeline(data.timeline,true))}
    ${panel('Event categories','Event counts by application response',Object.entries(data.categories).map(([key,value]) => `<div class="category"><span>${html(key)}</span><strong>${num(value)}</strong></div>`).join('') || '<p class="empty">No categories to display.</p>')}</div>`
    + panel('Recent alerts','Open an alert to view evidence or create an incident.',eventsTable(data.recent,true));
}

function logImport() {
  return heading('Log Import','Import application logs and refresh rules, anomaly scores and risk classifications.')
    + '<div class="grid">' + panel('Upload logs','CSV or JSON · up to 2 MB and 5,000 records per upload',
      `<form id="upload" class="form-grid"><label>Log file<input type="file" name="file" accept=".csv,.json" required></label>
       <div><button class="button primary" type="submit">${icon('import')} Import file</button></div></form>
       <p class="info">Fields required in each record include timestamp, client, method, path, status and duration_ms. Timestamps without an offset are treated as UTC. Duplicate rows are ignored.</p>`)
    + panel('Synthetic sample data','Explore Sentinel with generated application traffic.',
      `<div class="downloads">${button('Load sample data','data-action="demo"')}<a class="button" href="samples/csv">CSV sample</a><a class="button" href="samples/json">JSON sample</a></div>`)
    + '</div>';
}

function detector(data) {
  const model = data.model;
  return heading('Anomaly Detection', 'Train and inspect the local Isolation Forest detector.') + filterForm()
    + `<div class="grid">${panel('Anomaly scores','Maximum score per period · UTC',timeline(data.timeline,true))}
    ${panel('Detector settings', model ? `Trained on ${num(model.windows)} client and time windows` : 'Import at least 20 client and time windows to train.',
    `<form id="detector" class="form-grid"><label>Flag scores above<input name="threshold" type="number" min="0" max="1" step="any" required value="${model?.threshold ?? .6}"></label>
    <div><button class="button primary" type="submit">Train and rescore</button></div></form>`)}</div>`
    + panel('Rules and model comparison','Counts apply to events in the current selection.',
      `<div class="comparison"><div>ML only<strong>${num(data.comparison.ml_only)}</strong></div><div>Rules only<strong>${num(data.comparison.rules_only)}</strong></div><div>Both<strong>${num(data.comparison.both)}</strong></div></div>`);
}

function eventPageContent(data, risk) {
  const last = Math.max(1, Math.ceil(data.total / 25));
  return heading(risk ? 'Risk Analysis' : 'Security Events', risk ? 'Review suspicious events and the reasons behind their risk scores.' : 'Search application requests and inspect security evidence.')
    + filterForm(true) + panel(risk ? 'Suspicious events' : 'Event log', `${num(data.total)} matching events`, eventsTable(data.events)
    + `<div class="pager"><span>Page ${data.page} of ${last}</span><div class="actions">${button('Previous',`data-page="${data.page-1}" ${data.page <= 1 ? 'disabled' : ''}`)}${button('Next',`data-page="${data.page+1}" ${data.page >= last ? 'disabled' : ''}`)}</div></div>`);
}

function incidentList(rows, detail) {
  const list = table(['Incident','Status','Severity','Updated','Details'], rows.map(row =>
    `<tr><td class="path" title="${html(row.title)}">#${row.id} · ${html(row.title)}</td><td>${tag(row.status)}</td><td>${tag(row.severity)}</td><td>${stamp(row.updated_at)}</td><td>${button('Open',`data-incident="${row.id}"`)}</td></tr>`),
    'Create an incident from a recent alert or a suspicious event.');
  const {incident, history} = detail || {};
  const editor = incident ? panel(`Incident #${incident.id}`, html(incident.title),
    `<form id="incident-form" class="form-grid"><label>Status<select name="status">${opts(statuses,incident.status)}</select></label><label>Severity<select name="severity">${opts(severities,incident.severity)}</select></label>
     <label>Investigation note<textarea name="note" maxlength="2000"></textarea></label><div><button class="button primary">Save incident</button></div></form>
     <h3 class="info">Incident history</h3><ol class="history">${history.map(row => `<li><strong>${html(row.entry_type)}</strong> · ${stamp(row.created_at)}<br>${html(row.body)}</li>`).join('')}</ol>`) : '';
  return heading('Incident Management','Review alerts, record findings and resolve incidents.') + '<div class="stack">' + panel('Incidents','',list) + editor + '</div>';
}

function reports() {
  return heading('Reports','Export event classifications and incident investigation history.') + filterForm()
    + '<div class="grid">'
    + panel('Event export','CSV with application events, Anomaly scores and risk reasons.',`<a class="button primary" href="api/reports/events?${html(query())}">Download events CSV</a>`)
    + panel('Incident export','CSV with all incidents, lifecycle history and notes.','<a class="button" href="api/reports/incidents">Download incidents CSV</a>') + '</div>';
}

async function render() {
  const version = ++renderVersion;
  const view = route();
  nav();
  try {
    let result;
    if (view === 'overview' || view === 'anomaly') {
      const data = await api(`summary?${query({q:''})}`);
      if (version !== renderVersion) return;
      result = view === 'overview' ? overview(data) : detector(data);
    } else if (view === 'events' || view === 'risk') {
      const data = await api(`events?${query({page:eventPage,suspicious:view === 'risk' ? 1 : 0})}`);
      if (version !== renderVersion) return;
      result = eventPageContent(data,view === 'risk');
    } else if (view === 'import') result = logImport();
    else if (view === 'reports') result = reports();
    else if (view === 'incidents') {
      const [rows,detail] = await Promise.all([api('incidents'),selectedIncident ? api(`incidents/${selectedIncident}`) : null]);
      result = incidentList(rows,detail);
    } else {
      const rows = await api('audit');
      result = heading('Audit Logs','Review the 200 most recent workspace changes.')
        + panel('Activity','',table(['Action','Details','Timestamp'],rows.map(row =>
          `<tr><td>${html(row.action)}</td><td>${html(row.details)}</td><td>${stamp(row.created_at)}</td></tr>`)));
    }
    if (version === renderVersion) page.innerHTML = result;
  } catch (error) {
    if (version === renderVersion) page.innerHTML = heading(labels[view], html(error.message)) + button('Retry', 'data-action="retry"');
  }
}

function showEvent(id) {
  const event = currentEvents.find(item => item.id === id);
  if (!event) return;
  dialog.innerHTML = `<div class="panel-head"><h2 id="dialog-title">Event #${event.id}</h2>${button('Close','data-action="close"')}</div>
  <p><strong>${html(event.method)} ${html(event.path)}</strong> · ${event.status}</p>
  <p class="muted">${stamp(event.timestamp)} · ${html(event.client)} · ${num(event.duration_ms)} ms</p>
  <p class="info">${tag(event.severity)} Risk score ${event.risk}/100 · ML ${event.is_anomaly ? 'flagged' : event.anomaly_score == null ? 'pending' : 'within threshold'}</p>
  <h3>Risk evidence</h3><ul>${event.reasons.map(reason => `<li>${html(reason)}</li>`).join('')}</ul>
  ${event.features ? `<p class="info">${num(event.features.requests)} requests in the five-minute window · mean duration ${num(Math.round(event.features.mean_duration_ms))} ms</p>` : ''}
  ${event.active ? `<button class="button primary" type="button" data-create-incident="${event.alert_id}">Open incident</button>` : ''}`;
  dialog.showModal();
}

async function busy(control, task) {
  control.disabled = true;
  try { await task(); }
  catch (error) { flash(error.message,true); }
  finally { control.disabled = false; }
}

document.addEventListener('click', event => {
  const control = event.target.closest('button');
  if (!control) return;
  const action = control.dataset.action;
  if (control.dataset.event) showEvent(Number(control.dataset.event));
  if (control.dataset.page) { eventPage = Number(control.dataset.page); render(); }
  if (control.dataset.incident) { selectedIncident = Number(control.dataset.incident); render(); }
  if (control.dataset.createIncident) busy(control, async () => {
    const result = await api('incidents',{alert_id:Number(control.dataset.createIncident)});
    selectedIncident = result.id;
    dialog.close();
    if (route() === 'incidents') render(); else location.hash = 'incidents';
    flash(`Incident #${result.id} opened.`);
  });
  if (action === 'close') dialog.close();
  if (action === 'retry') render();
  if (action === 'clear') {
    for (const key of Object.keys(filter)) filter[key] = '';
    eventPage = 1;
    render();
  }
  if (action === 'demo') busy(control, async () => {
    const data = await api('demo',{});
    flash(`${num(data.inserted)} imported, ${num(data.duplicates)} duplicates.`);
  });
});

document.addEventListener('submit', event => {
  const form = event.target;
  const values = new FormData(form);
  event.preventDefault();
  if (form.id === 'filters') {
    if (values.get('from') && values.get('to') && values.get('from') > values.get('to')) {
      flash('The start date must come before the end date.', true);
      return;
    }
    for (const [key,value] of values) filter[key] = value;
    eventPage = 1;
    render();
    return;
  }
  const control = form.querySelector('button[type=submit],button:not([type])');
  if (form.id === 'upload') busy(control, async () => {
    const result = await api('import', values);
    form.reset();
    flash(`${num(result.inserted)} imported, ${num(result.duplicates)} duplicates.`);
  });
  if (form.id === 'detector') busy(control, async () => {
    const result = await api('detector',{threshold:Number(values.get('threshold'))});
    flash(`Model trained on ${num(result.windows)} windows.`);
    await render();
  });
  if (form.id === 'incident-form') busy(control, async () => {
    await api(`incidents/${selectedIncident}`,Object.fromEntries(values));
    flash('Incident saved.');
    await render();
  });
});

const sidebar = document.querySelector('#sidebar');
const menu = document.querySelector('#menu');
const setMenu = open => {
  sidebar.classList.toggle('open',open);
  menu.setAttribute('aria-expanded',String(open));
};
menu.addEventListener('click',() => setMenu(!sidebar.classList.contains('open')));
sidebar.addEventListener('click',event => { if (event.target.closest('a')) setMenu(false); });
document.addEventListener('keydown',event => { if (event.key === 'Escape') setMenu(false); });
window.addEventListener('hashchange',() => { eventPage = 1; filter.q = ''; setMenu(false); render(); });

let installPrompt;
const install = document.querySelector('#install');
window.addEventListener('beforeinstallprompt',event => {
  event.preventDefault();
  installPrompt = event;
  install.hidden = false;
});
install.addEventListener('click',async () => {
  if (!installPrompt) return;
  await installPrompt.prompt();
  installPrompt = null;
  install.hidden = true;
});
if ('serviceWorker' in navigator) navigator.serviceWorker.register('service-worker.js').catch(() => {});
const apk = document.querySelector('#android-download');
fetch(apk.href,{method:'HEAD'}).then(response => { apk.hidden = !response.ok; }).catch(() => {});
render();
