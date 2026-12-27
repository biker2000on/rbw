// End-to-end check of the Windows build against a local, synthetic Bitwarden server. Usage: node tests/windows.cjs [items]
const fs = require('fs'), os = require('os'), path = require('path'), { spawn } = require('child_process')
const N = +process.argv[2] || 500, PROFILE = 'porttest' + process.pid
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rbw-test-')), exe = path.resolve('target/release/rbw.exe')
const { srv, state, seen, ciphers, day, EMAIL, PASS } = require('./server.cjs')(N)
// ---- a pinentry that answers from a file
const answers = path.join(tmp, 'answers.txt'), pin = path.join(tmp, 'pin.cmd')
fs.writeFileSync(path.join(tmp, 'pin.cjs'), `const fs=require('fs');const a=fs.readFileSync(process.argv[2],'utf8').split('\\n');fs.writeFileSync(process.argv[2],a.slice(1).join('\\n'));process.stdout.write('OK\\n');require('readline').createInterface({input:process.stdin}).on('line',l=>process.stdout.write(l==='GETPIN'?'D '+a[0]+'\\nOK\\n':'OK\\n'))`)
fs.writeFileSync(pin, `@"${process.execPath}" "${path.join(tmp, 'pin.cjs')}" "${answers}"\r\n`)
const say = (...a) => fs.writeFileSync(answers, a.map((x) => x.replace(/%/g, '%25')).join('\n'))
const rbw = (args, input) => new Promise((res) => { const t = performance.now(), p = spawn(exe, args, { env: { ...process.env, RBW_PROFILE: PROFILE }, windowsHide: true }); let out = '', err = ''; p.stdout.on('data', (d) => (out += d)); p.stderr.on('data', (d) => (err += d)); const k = setTimeout(() => { err += ' TIMEOUT'; p.kill(); p.stdout.destroy(); p.stderr.destroy() }, 20000); p.stdin.on('error', () => {}); p.stdin.end(input ?? ''); p.on('close', (code) => { clearTimeout(k); res({ code, out: out.trim(), err: err.trim(), ms: Math.round(performance.now() - t) }) }) })
let fail = 0; const t = async (name, f) => { try { const x = await f(); console.log('ok   ' + name + (x ? `  [${x}]` : '')) } catch (e) { fail++; console.log('FAIL ' + name + '\n     ' + e.message) } }
const good = (r) => { if (r.code) throw new Error(`exit ${r.code}: ${(r.err || r.out).slice(0,900)}`); return r }, eq = (a, b) => { if (a !== b) throw new Error(`got ${JSON.stringify(a)}, wanted ${JSON.stringify(b)}`) }
srv.listen(0, '127.0.0.1', async () => {
  const url = 'http://127.0.0.1:' + srv.address().port
  for (const [k, v] of [['email', EMAIL], ['base_url', url], ['pinentry', pin]]) good(await rbw(['config', 'set', k, v]))
  await t('wrong password is refused, then sign-in works', async () => { say('nope', PASS); const r = good(await rbw(['login'])); return `${r.ms} ms, includes 2 password hashes and starting the agent` })
  await t('sign-in alone', async () => { good(await rbw(['purge'])); good(await rbw(['stop-agent'])); say(PASS); return good(await rbw(['login'])).ms + ' ms from nothing running' })
  await t('list everything', async () => { const r = good(await rbw(['list', '--fields', 'name,user,folder'])); eq(r.out.split(/\r?\n/).length, N + 3); if (!r.out.includes('Home/Network')) throw new Error('no folder'); return `${r.ms} ms for ${N} items` })
  await t('get a password', async () => { const r = good(await rbw(['get', 'Item 7'])); eq(r.out, 'pw-7-é'); return r.ms + ' ms' })
  await t('organization items decrypt', async () => eq(good(await rbw(['get', 'Item shared'])).out, 'pw-shared-é'))


  await t('lock blocks, unlock works', async () => { good(await rbw(['lock'])); if (!(await rbw(['unlocked'])).code) throw new Error('still unlocked'); say(PASS); const r = good(await rbw(['unlock'])); good(await rbw(['unlocked'])); return `unlock ${r.ms} ms` })
  await t('stop and cold unlock', async () => { good(await rbw(['stop-agent'])); say(PASS); const a = good(await rbw(['unlock'])), b = good(await rbw(['list'])); return `unlock ${a.ms} + list ${b.ms} ms` })
  await t('sync', async () => good(await rbw(['sync'])).ms + ' ms')
  await t('add and remove', async () => { good(await rbw(['add', 'New one', 'me'], 'secret-1\n')); eq(good(await rbw(['get', 'New one', 'me'])).out, 'secret-1'); good(await rbw(['remove', 'New one', 'me'])); if (!(await rbw(['get', 'New one', 'me'])).code) throw new Error('still there') })
  await t('30 reads at once', async () => { const rs = await Promise.all(Array.from({ length: 30 }, (_, n) => rbw(['get', 'Item ' + n]))); rs.forEach((r, n) => eq(good(r).out, `pw-${n}-é`)) })
  await t('two agents cannot run at once', async () => { const p = spawn(path.resolve('target/release/rbw-agent.exe'), { env: { ...process.env, RBW_PROFILE: PROFILE } }); eq(await new Promise((r) => p.on('exit', r)), 23) })
  await t('agent memory and pipe are private', async () => {
    const ps = `$d="$env:LOCALAPPDATA\\rbw-${PROFILE}\\cache\\run\\pidfile"; $id=[int](Get-Content $d); Add-Type -Namespace W -Name K -MemberDefinition '[DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a,bool b,int c);'; "mem=$([W.K]::OpenProcess(0x10,$false,$id))"; "dac=$([W.K]::OpenProcess(0x40000,$false,$id))"; "query=$([W.K]::OpenProcess(0x1000,$false,$id) -ne 0)"; $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; $c=New-Object IO.Pipes.NamedPipeClientStream('.', "rbw-${PROFILE}-$sid", 'InOut'); $c.Connect(2000); $a=[IO.Pipes.PipesAclExtensions]::GetAccessControl($c); "sddl=$($a.GetSecurityDescriptorSddlForm('Access').Replace($sid,'ME'))"; $c.Dispose()`
    const p = spawn('pwsh', ['-NoProfile', '-Command', ps]); let out = ''; p.stdout.on('data', (d) => (out += d)); p.stderr.on('data', (d) => (out += d)); await new Promise((r) => p.on('close', r)); out = out.trim().split(/\r?\n/).join(' ')
    if (!/mem=0 dac=0 query=True sddl=D:P\(A;;FA;;;ME\)$/.test(out)) throw new Error(out); return out })
  await t('two-step code', async () => { state.twofa = ['0']; good(await rbw(['purge'])); good(await rbw(['stop-agent'])); say(PASS, '123456'); good(await rbw(['login'])); eq(good(await rbw(['get', 'Item 3'])).out, 'pw-3-é') })
  // ---- whole-vault features
  const J = (r) => JSON.parse(good(r).out), vault = async () => J(await rbw(['vault'])), names = (v) => v.folders.map((f) => f.name).sort().join(), ops = async (...o) => J(await rbw(['apply'], JSON.stringify(o)))
  const open = (o) => rbw(['open'], JSON.stringify({ password: PASS, code: null, method: null, device_code: null, ...o })), need = async (o) => J(await open(o)).need
  const fresh = async () => { good(await rbw(['purge'])); good(await rbw(['stop-agent'])) }
  await t('open: wrong password, choice of method, wrong code, right code', async () => {
    state.twofa = ['0', '1']; await fresh(); const w = await open({ password: 'nope' }); if (!w.code || !/incorrect/.test(w.err)) throw new Error(w.err + w.out)
    eq(await need({}), 'method'); eq(await need({ method: 0 }), 'code:0'); if (!/not accepted/.test((await open({ method: 0, code: '1' })).err)) throw new Error('bad code accepted'); eq(await need({ method: 0, code: '123456' }), null) })
  await t('open: emailed new-device code', async () => { state.twofa = null; state.newDevice = true; await fresh(); eq(await need({}), 'device'); if (!/invalid new device/.test((await open({ device_code: '1' })).err)) throw new Error('bad code accepted'); eq(await need({ device_code: '777777' }), null); state.newDevice = false })
  await t('open: checks the password even when already unlocked', async () => { if (!(await open({ password: 'nope' })).code) throw new Error('accepted'); await rbw(['lock']); const r = good(await open({})); return `unlock ${r.ms} ms` })
  let v
  await t('whole vault in one read', async () => { const r = await rbw(['vault']); v = J(r); eq(v.items.length, ciphers.length); eq(names(v), 'Empty,Home,Home/Network'); eq(v.collections.map((x) => x.name + x.readOnly).join(), 'House/Streamingfalse,House/Billstrue'); eq(v.organizations[0].name, 'Family')
    const by = (n) => v.items.find((i) => i.name === 'Item ' + n); eq(by(7).login.password, 'pw-7-é'); eq(by('shared').login.password, 'pw-shared-é'); eq(by('trashed').deletedDate, day); eq(by('asks').login.password, null); eq(by('asks').login.username, 'userasks'); eq(by('viewonly').login.password, null)
    if (/"2\./.test(r.out) || 'key' in by(7)) throw new Error('left something encrypted'); return `${r.ms} ms for ${v.items.length} items` })
  const ids = () => v.items.filter((i) => !i.organizationId && !i.deletedDate).map((i) => i.id)
  await t('bulk move into a new folder, in batches', async () => { const all = ids(); seen.length = 0; const t0 = performance.now(), r = await ops({ op: 'addFolder', ref: 'tmp1', path: 'Home/Garage' }, { op: 'move', ids: all, folder: 'tmp1' }); eq(r.error, null); const ms = Math.round(performance.now() - t0); v = await vault(); eq(v.items.filter((i) => i.folderId === r.made.tmp1).length, all.length); return `${all.length} items, ${seen.filter((x) => x.includes('move')).length} request(s), ${ms} ms` })
  await t('an item the server will not move is reported', async () => { state.stuck = ids()[0]; const r = await ops({ op: 'move', ids: ids().slice(0, 3), folder: 'f0' }); state.stuck = null; if (!/left 1 item unchanged/.test(r.error)) throw new Error(r.error); return r.error })
  await t('renames undo themselves when one fails', async () => { state.failRename = 2; const r = await ops({ op: 'renameFolders', changes: [{ id: 'f0', path: 'House' }, { id: 'f1', path: 'House/Network' }] }); if (!/every name was put back/.test(r.error)) throw new Error(r.error); eq(names(await vault()), 'Empty,Home,Home/Garage,Home/Network') })
  await t('favorite, trash, restore, collections', async () => { const id = ids()[5], sh = v.items.find((i) => i.name === 'Item shared').id, at = async (x) => (v = await vault()).items.find((i) => i.id === x)
    const was = (await at(id)).folderId; eq((await ops({ op: 'favorite', ids: [id], on: true }, { op: 'trash', ids: [id] })).error, null); let i = await at(id); eq(i.favorite && !!i.deletedDate, true); eq(i.folderId, was); eq((await ops({ op: 'restore', ids: [id] })).error, null); eq((await at(id)).deletedDate, null)
    eq((await ops({ op: 'collections', org: 'org1', ids: [sh], add: ['col2'], remove: ['col1'] })).error, null); eq((await at(sh)).collectionIds.join(), 'col2') })
  await t('typed commands: move, rename, remove, list', async () => {
    eq(good(await rbw(['move', 'Home/Attic', 'Item 1', 'Item 2'])).out, 'Moved 2 items to Home/Attic'); eq(good(await rbw(['folder', 'rename', 'Home', 'House'])).out, 'Renamed 4 folders')
    const l = good(await rbw(['folders'])).out; if (!/House\/Attic\t2/.test(l)) throw new Error(l); if (!(await rbw(['folder', 'rename', 'House', 'House/x'])).code) throw new Error('moved into itself'); if (!(await rbw(['move', 'House', 'Nope'])).code) throw new Error('moved nothing')
    eq(good(await rbw(['move', '', '--from', 'House/Attic'])).out, 'Moved 2 items to No folder'); good(await rbw(['folder', 'add', 'Tools'])); if (!/kept/.test(good(await rbw(['folder', 'remove', 'House'])).out)) throw new Error('remove'); eq(names(await vault()), 'Empty,Tools'); if (!/Family\tHouse\/Bills\t1/.test(good(await rbw(['collections'])).out)) throw new Error('collections') })
  await t('nothing secret in the agent log', async () => { const d = path.join(process.env.APPDATA, 'rbw-' + PROFILE, 'data'); for (const f of fs.readdirSync(d)) { const x = fs.readFileSync(path.join(d, f), 'utf8'); if (x.includes(PASS) || x.includes('pw-')) throw new Error(f) } })
  await rbw(['stop-agent']); console.log(fail + ' failed')
  const dirs = [path.join(process.env.APPDATA, 'rbw-' + PROFILE), path.join(process.env.LOCALAPPDATA, 'rbw-' + PROFILE)]
  if (fail) try { console.log('agent log:\n' + fs.readFileSync(path.join(dirs[0], 'data', 'agent.err'), 'utf8').split('\n').slice(-12).join('\n')) } catch {}
  console.log('cache files:', fs.readdirSync(path.join(dirs[1], 'cache')).join(', '))
  for (const d of [...dirs, tmp]) fs.rmSync(d, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 })
  process.exit(fail ? 1 : 0)
})
