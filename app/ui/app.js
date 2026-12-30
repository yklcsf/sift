import { drawScene } from './scene.js';

const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
const POLL_MS = 3000;

let app = null;
let busy = false;

async function ask(cmd, args = {}) {
  const answer = await invoke('request', { request: { cmd, ...args } });
  if (answer.kind === 'error') throw answer.message;
  return answer;
}

function showError(id, message) {
  $(id).textContent = message ?? '';
  $(id).hidden = !message;
}

/** What the header says; the drawing follows the same state. */
function describe(s) {
  if (!s.enabled) return ['closed', 'Sift kapalı', 'Hiçbir bağlantıya dokunulmuyor.'];
  if (s.problem) return ['trouble', 'Sift çalışamıyor', s.problem];
  switch (s.network) {
    case 'offline': return ['closed', 'İnternet yok', 'Bağlantı gelince kendiliğinden devam eder.'];
    case 'checking': return ['open', 'Sift açık', 'Bağlantınız denetleniyor…'];
    default: return ['open', 'Sift açık', 'Yalnızca gereken sitelere müdahale ediliyor.'];
  }
}

function item(name, state, className, button) {
  const li = document.createElement('li');
  const label = Object.assign(document.createElement('span'), { className: 'name', textContent: name });
  const note = Object.assign(document.createElement('span'), { className: `state ${className}`, textContent: state });
  li.append(label, note);
  if (button) li.append(button);
  return li;
}

function removeButton(site) {
  const b = Object.assign(document.createElement('button'), { type: 'button', textContent: 'Çıkar' });
  b.setAttribute('aria-label', `${site} sitesini listeden çıkar`);
  b.addEventListener('click', () => change('remove-site', { site }));
  return b;
}

let shownSites = '';
function renderSites(s) {
  const key = JSON.stringify([s.sites, s.learned, s.unsolved]);
  if (key === shownSites) return;
  shownSites = key;
  const added = s.sites.map((x) => {
    const failed = s.unsolved.includes(x) || s.unsolved.includes(`www.${x}`);
    return item(x, failed ? 'Açılamadı' : 'Siz eklediniz', failed ? 'fail' : '', removeButton(x));
  });
  const found = [...new Set(s.learned.map((x) => x.replace(/^www\./, '')))]
    .filter((x) => !s.sites.includes(x))
    .map((x) => item(x, 'Otomatik bulundu', '', removeButton(x)));
  $('sites').replaceChildren(...added, ...found);
}

function describeDns(dns) {
  if (!dns.wanted) return 'Kapalı. Site adresi sorgularınız şifresiz gidiyor.';
  if (!dns.encrypted) return 'Bu ağda şifreli bağlantı kurulamadı.';
  return `Site adresi sorgularınız ${dns.provider} üzerinden şifreli gidiyor.`;
}

function render(s) {
  const [rift, title, summary] = describe(s);
  $('hero').dataset.rift = rift;
  if ($('title').textContent !== title) $('title').textContent = title;
  if ($('summary').textContent !== summary) $('summary').textContent = summary;
  $('enabled').checked = s.enabled;
  $('dns').checked = s.dns.wanted;
  $('dns-note').textContent = describeDns(s.dns);
  renderSites(s);
}

function setView(view) {
  $('app').dataset.view = view;
}

function renderSetup() {
  const { version, installedVersion, supported } = app;
  const current = installedVersion === version;
  setView('setup');
  $('hero').dataset.rift = current ? 'open' : 'closed';
  $('title').textContent = `Sift ${version}`;
  $('summary').textContent = !supported
    ? 'Windows 11 gerekir.'
    : current
      ? 'Kurulu ve hazır.'
      : installedVersion
        ? `Kurulu sürüm: ${installedVersion}`
        : 'Tek adımda kurulur.';
  $('setup-title').textContent = installedVersion ? 'Güncelleme' : 'Kurulum';
  $('install').textContent = current ? "Sift'i aç" : installedVersion ? 'Güncelle' : 'Kur';
  $('install').disabled = !supported;
}

function renderUpdate(version) {
  $('update').hidden = !version;
  if (version) $('update-title').textContent = `Sift ${version} çıktı`;
}

async function refresh() {
  if (busy) return;
  try {
    app ??= await invoke('app_state');
    if (app.setup) return renderSetup();
    $('version').textContent = `Sürüm ${app.version}`;
    renderUpdate(await invoke('new_version'));
    const status = await ask('status');
    if (busy) return;
    setView('ready');
    render(status);
  } catch (e) {
    $('hero').dataset.rift = 'trouble';
    $('title').textContent = 'Hizmet yanıt vermiyor';
    $('summary').textContent = String(e);
  }
}

/** Sends a change and shows the state the service reports back. */
async function change(cmd, args) {
  busy = true;
  try {
    render(await ask(cmd, args));
    return null;
  } catch (e) {
    return String(e);
  } finally {
    busy = false;
  }
}

async function install() {
  const button = $('install');
  button.disabled = true;
  showError('setup-error');
  try {
    if (app.installedVersion !== app.version) {
      $('summary').textContent = 'Kuruluyor…';
      await invoke('install');
    }
    await invoke('open_installed');
  } catch (e) {
    renderSetup();
    showError('setup-error', String(e));
  }
}

$('enabled').addEventListener('change', (e) => change('set-enabled', { on: e.target.checked }));
$('dns').addEventListener('change', (e) => change('set-encrypted-dns', { on: e.target.checked }));
$('install').addEventListener('click', install);
$('download').addEventListener('click', async () => {
  await invoke('download_update');
  $('update-note').textContent = 'Tarayıcınız dosyayı indiriyor. İnince açıp Güncelle düğmesine basın.';
});

$('add').addEventListener('submit', async (e) => {
  e.preventDefault();
  const field = $('site');
  const problem = field.value.trim() ? await change('add-site', { site: field.value }) : 'Önce bir adres yazın.';
  showError('site-error', problem);
  field.setAttribute('aria-invalid', String(Boolean(problem)));
  if (!problem) field.value = '';
  field.focus();
});
$('site').addEventListener('input', () => {
  showError('site-error');
  $('site').removeAttribute('aria-invalid');
});

$('check').addEventListener('click', async (e) => {
  e.target.disabled = true;
  $('check-note').textContent = 'Siteler deneniyor…';
  try {
    const { results } = await ask('check');
    $('results').replaceChildren(
      ...results.map((r) => item(r.name, r.ok ? `Açılıyor, ${r.millis} ms` : r.detail, r.ok ? 'ok' : 'fail')),
    );
    $('results').hidden = false;
    const failed = results.filter((r) => !r.ok).length;
    $('check-note').textContent = failed ? `${failed} site açılmıyor.` : 'Hepsi açılıyor.';
  } catch (error) {
    $('check-note').textContent = String(error);
  } finally {
    e.target.disabled = false;
  }
});

drawScene($('scene'));
refresh();
setInterval(() => document.hidden || app?.setup || refresh(), POLL_MS);
