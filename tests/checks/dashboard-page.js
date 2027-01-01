// Runs inside the dashboard's page (dashboard.ps1 puts the first part before the page's script and the second after it)
// and leaves one line per check in an element with the id "result". The PCs and the answers are made up here; like a browser, the
// stand-in for fetch has six connections and no more.
const pcs = {}, requests = [], waiting = [];
let connections = 0, hold = {};   // hold: path or command -> a promise that its answer waits for
const pc = (id, name, more) => pcs[id] = {id, name, machine: name, user: 'tester', local: '0', address: '192.168.0.20', os: 'Windows', version: '1.0.0', canUpdate: '0', admin: '0', readOnly: '0', key: 'K', state: 'idle', since: '5', paused: '0', last: 'exec first', lastAge: '5', cpu: '1', mem: '1', ...more};
pc('a', 'PC-A'); pc('b', 'PC-B', {canUpdate: '1', version: '0.9.0'}); pc('d', 'PC-D', {canUpdate: '1', version: '0.9.0'}); pc('r', 'PC-R', {readOnly: '1'}); pc('local', 'local', {local: '1'});
function answer(path, body) {
  if (path === '/api/targets') return [200, JSON.stringify(Object.values(pcs))];
  if (path === '/api/info') return [200, JSON.stringify({exe: 'agentprobe.exe', onPath: '1', version: '1.0.0', latest: '', page: '', online: '5', busy: '0'})];
  if (path === '/api/update-target') return [409, 'PC-B: 1 background job is running'];
  if (path === '/api/run') return [200, 'answer to ' + body];
  return [404, ''];
}
window.fetch = (url, opt = {}) => new Promise((done, fail) => {
  const u = new URL(url, 'http://x'), what = opt.body ?? u.pathname, r = {path: u.pathname, id: u.searchParams.get('id'), force: u.searchParams.has('force'), state: 'queued'};
  requests.push(r);
  const free = () => { connections--; waiting.shift()?.(); };
  const go = () => {
    if (r.state === 'aborted') return waiting.shift()?.();
    connections++; r.state = 'sent';
    Promise.all([new Promise(t => setTimeout(t, 20)), hold[what]]).then(() => {
      if (r.state === 'aborted') return;
      r.state = 'done'; free();
      const [status, text] = answer(u.pathname, opt.body); done(new Response(text, {status}));
    });
  };
  const abort = () => { const was = r.state; if (was === 'done') return; r.state = 'aborted'; if (was === 'sent') free(); fail(new DOMException('aborted', 'AbortError')); };
  if (opt.signal?.aborted) return abort();
  opt.signal?.addEventListener('abort', abort);
  if (connections < 6) go(); else waiting.push(go);
});
Object.defineProperty(navigator, 'language', {get: () => 'kok-IN'});
// ---- after the page
(async () => {
  const lines = [], q = s => document.querySelector(s), sleep = ms => new Promise(r => setTimeout(r, ms));
  const check = (name, ok, detail) => lines.push((ok ? 'ok' : 'no') + '\t' + name + '\t' + String(detail ?? '').replace(/\s+/g, ' '));
  const pane = () => q('#pane').textContent.replace(/\s+/g, ' ');
  const until = async f => { for (let i = 0; i < 200 && !f(); i++) await sleep(50); };
  try {
    check('Konkani is not Korean', lang === 'en', lang);
    lang = 'en'; applyStatic();
    await until(() => q('.tile[data-id=r]')); await sleep(4000);
    check('a PC that sends no picture is not said to be waited for', /No picture came back/.test(q('.tile[data-id=a] .pht').textContent), q('.tile[data-id=a] .pht').textContent);
    check('a PC that is shared read-only says so', /read-only/.test(q('.tile[data-id=r] .rights').textContent) && !/read-only/.test(q('.tile[data-id=a] .rights').textContent), q('.tile[data-id=r] .rights').textContent);

    // the panel beside the list
    tab = 'overview'; open('a'); await sleep(500);
    Object.assign(pcs.a, {state: 'busy', last: 'exec second'}); await sleep(3000); const busy = pane();
    Object.assign(pcs.a, {state: 'offline', since: '3'}); await sleep(3000); const off = pane();
    check('the connection card follows the PC', /State ?busy/.test(busy) && /exec second/.test(busy) && /State ?offline/.test(off) && /answer to triage/.test(off), busy + ' / ' + off);
    showTab('processes'); const before = pane(); pcs.a.state = 'idle'; await sleep(3000);
    check('a tab that was opened while the PC was away fills when it is back', /is offline/.test(before) && /answer to top/.test(pane()), pane());
    showTab('console'); await consoleRun('hostname'); pcs.a.state = 'offline'; await sleep(3000); pcs.a.state = 'idle'; await sleep(3000);
    check('the output of the console stays when the PC is away for a moment', /answer to hostname/.test(pane()), pane());
    tab = 'overview'; open('local'); await sleep(500); const gone = pcs.local; delete pcs.local; await sleep(3000);
    check('a PC that is not in the list any more is not shown as connected', q('#d-dot').className === 'dot offline' && !/idle/.test(q('#d-sub').textContent + pane()), q('#d-dot').className + ' ' + q('#d-sub').textContent + ' ' + pane());
    pcs.local = gone; await sleep(3000);
    check('and is shown again when it is back', /State ?idle/.test(pane()) && /idle/.test(q('#d-sub').textContent), pane());
    tab = 'screen'; open('r'); await sleep(200);
    check('the screen of a read-only PC does not advise to drive it', !/click, type, key/.test(pane()), pane());

    // the update dialog: the answer for one PC is not written into the dialog of another
    const updates = () => requests.filter(r => r.path === '/api/update-target').map(r => r.id + (r.force ? ' force' : '')).join(', ');
    let answerNow; hold['/api/update-target'] = new Promise(r => answerNow = r);
    tab = 'overview'; await until(() => info); open('b'); q('#d-update').click(); q('#upd-go').click(); await sleep(100);
    q('#upd-close').click(); open('d'); q('#d-update').click(); answerNow(); await sleep(500);
    check('the answer about one PC does not land in the update dialog of another', /PC-D/.test(q('#upd-title').textContent) && q('#upd-notice').hidden && !q('#upd-go').dataset.force, q('#upd-title').textContent + ' ' + q('#upd-notice').textContent + ' ' + q('#upd-go').textContent);
    check('but is told', /PC-B.*background job/.test(q('#toast').textContent), q('#toast').textContent);
    q('#upd-close').click(); open('b'); q('#d-update').click(); q('#upd-go').click(); await sleep(500);
    check('the dialog that asked gets it and offers to go ahead', /PC-B/.test(q('#upd-title').textContent) && /background job/.test(q('#upd-notice').textContent) && q('#upd-go').dataset.force === '1' && updates() === 'b, b', updates());
    q('#upd-close').click();

    // commands that take long: the list still gets through
    let end; const long = new Promise(r => end = r);
    for (const c of ['top --top 12', 'ps --top 20', 'windows', 'history --last 40', 'jobs', 'triage', 'sys']) hold[c] = long;
    open('a'); for (const t of ['processes', 'activity', 'overview', 'processes']) { showTab(t); await sleep(50); }
    await sleep(300); let from = requests.length; await sleep(6000);
    check('changing tabs on a slow PC leaves no requests behind', requests.slice(from).some(r => r.path === '/api/targets' && r.state === 'done'), connections + ' connections in use');
    showTab('console'); for (let i = 1; i <= 7; i++) { hold['wait ' + i] = long; consoleRun('wait ' + i); }
    await sleep(300); from = requests.length; await sleep(25000);
    const lists = requests.slice(from).filter(r => r.path === '/api/targets' && r.state === 'done').length;
    check('seven commands that wait do not cut off the list of PCs', lists >= 5 && !q('.app').classList.contains('lost'), lists + ' lists; ' + q('#conn').textContent);
    check('a command that is not sent yet says so', /waiting until one of the commands above has ended/.test(pane()), pane());
    end(); await sleep(1000);
    check('and is sent when it is its turn', [1, 2, 3, 4, 5, 6, 7].every(i => pane().includes('answer to wait ' + i)), pane());
    lines.push('end');
  } catch (e) { lines.push('stopped: ' + e.stack); }
  const out = document.createElement('pre'); out.id = 'result'; out.textContent = lines.join('\n'); document.body.append(out);
})();
