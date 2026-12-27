// A stand-in for Bitwarden's server with made-up data, encrypted the way Bitwarden does it.
const http = require('http'), c = require('crypto')
const PASS = 'local test pass %25'
// With `rich`, the vault also holds items with their own key, a passkey, a file and unusual fields.
module.exports = (N, rich = false, EMAIL = 'sam@example.com') => {
// ---- the same encryption Bitwarden uses
const ITER = 600000, mk = c.pbkdf2Sync(PASS, EMAIL, ITER, 32, 'sha256'), hash = c.pbkdf2Sync(mk, PASS, 1, 32, 'sha256').toString('base64')
const expand = (k, info) => c.createHmac('sha256', k).update(Buffer.concat([Buffer.from(info), Buffer.from([1])])).digest()
const stretched = Buffer.concat([expand(mk, 'enc'), expand(mk, 'mac')])
const enc = (k, v) => { const iv = c.randomBytes(16), a = c.createCipheriv('aes-256-cbc', k.subarray(0, 32), iv), ct = Buffer.concat([a.update(v), a.final()]); const mac = c.createHmac('sha256', k.subarray(32)).update(Buffer.concat([iv, ct])).digest(); return `2.${iv.toString('base64')}|${ct.toString('base64')}|${mac.toString('base64')}` }
const dec = (k, s) => { const [iv, ct] = s.slice(2).split('|').map((x) => Buffer.from(x, 'base64')); const d = c.createDecipheriv('aes-256-cbc', k.subarray(0, 32), iv); return Buffer.concat([d.update(ct), d.final()]).toString() }
const decRaw = (k, s) => { const [iv, ct, mac] = s.slice(2).split('|').map((x) => Buffer.from(x, 'base64')); if (!c.createHmac('sha256', k.subarray(32)).update(Buffer.concat([iv, ct])).digest().equals(mac)) throw new Error('wrong key'); const d = c.createDecipheriv('aes-256-cbc', k.subarray(0, 32), iv); return Buffer.concat([d.update(ct), d.final()]) }
const user = c.randomBytes(64), orgKey = c.randomBytes(64), rsa = c.generateKeyPairSync('rsa', { modulusLength: 2048 })
const u = (v) => enc(user, v), o = (v) => enc(orgKey, v), day = '2026-05-01T10:00:00.000Z'
const item = (n, e, x = {}) => ({ id: c.randomUUID(), type: 1, folderId: null, organizationId: null, collectionIds: [], name: e(`Item ${n}`), notes: null, login: { username: e(`user${n}`), password: e(`pw-${n}-é`), totp: null, uris: [{ uri: e(`https://site${n}.example`), match: null }] }, fields: [], passwordHistory: [], deletedDate: null, key: null, reprompt: 0, revisionDate: day, creationDate: day, favorite: false, edit: true, viewPassword: true, ...x })
const folders = [{ id: 'f1', name: u('Home/Network') }, { id: 'f0', name: u('Home') }, { id: 'f2', name: u('Empty') }]
const ciphers = Array.from({ length: N }, (_, n) => item(n, u, { folderId: n % 2 ? 'f1' : null }))
ciphers.push(item('shared', o, { organizationId: 'org1', collectionIds: ['col1'] }), item('trashed', u, { deletedDate: day }), item('asks', u, { reprompt: 1 }), item('viewonly', o, { organizationId: 'org1', collectionIds: ['col1'], viewPassword: false }))
const collections = [{ id: 'col1', organizationId: 'org1', name: o('House/Streaming'), readOnly: false, manage: true, externalId: 'ext-1', type: 0 }, { id: 'col2', organizationId: 'org1', name: o('House/Bills'), readOnly: true, manage: false, externalId: null, type: 0 }]
const access = { col1: { groups: [], users: [{ id: 'me1', readOnly: false, hidePasswords: false, manage: true }, { id: 'kim', readOnly: true, hidePasswords: true, manage: false }] }, col2: { groups: [], users: [] } }
if (rich) {
  const own = c.randomBytes(64), w = (v) => enc(own, v), sum = (v) => c.createHash('sha256').update(v).digest('base64')
  ciphers.push(item('keyed', w, { key: enc(user, own), folderId: 'f0', favorite: true, archivedDate: null, notes: w('keep this note'),
    login: { username: w('userK'), password: w('old-pass'), totp: w('JBSWY3DPEHPK3PXP'), passwordRevisionDate: null, autofillOnPageLoad: true, uri: w('https://a.example'), uris: [{ uri: w('https://a.example'), uriChecksum: w(sum('https://a.example')), match: 3 }, { uri: w('https://b.example'), uriChecksum: w(sum('https://b.example')), match: 1 }], fido2Credentials: [{ credentialId: w('cred'), keyType: w('public-key'), keyValue: w('PASSKEY'), rpId: w('a.example'), counter: w('0'), discoverable: w('true'), creationDate: day }] },
    fields: [{ type: 0, name: w('Serial'), value: w('S-1'), linkedId: null }, { type: 1, name: w('PIN'), value: w('pin-secret'), linkedId: null }, { type: 2, name: w('Active'), value: w('true'), linkedId: null }, { type: 3, name: w('Same as user'), value: null, linkedId: 100 }],
    attachments: [{ id: 'att1', url: 'https://files.example/x?sig=LINK', fileName: w('plan.pdf'), key: enc(own, c.randomBytes(64)), size: '10', sizeName: '10 B' }] }),
  item('filed', u, { attachments: [{ id: 'att2', url: 'x', fileName: u('scan.pdf'), key: enc(user, c.randomBytes(64)), size: '1', sizeName: '1 B' }] }), item('oldfile', u, { attachments: [{ id: 'att3', url: 'x', fileName: u('old.pdf'), key: null, size: '1', sizeName: '1 B' }] }), item('partial', u, { name: null, login: null, partialData: '{}' }),
  { ...item('card', u), type: 3, login: null, card: { cardholderName: u('Sam'), brand: u('Visa'), number: u('4111111111111111'), expMonth: u('4'), expYear: u('2030'), code: u('123') } }, { ...item('id', u), type: 4, login: null, identity: { firstName: u('Sam'), lastName: u('Hollis'), title: null, address1: u('1 Lane'), ssn: u('ssn-secret') } }, { ...item('note', u), type: 2, login: null, notes: u('text'), secureNote: { type: 0 } })
}
const sync = () => ({ profile: { key: enc(stretched, user), privateKey: enc(user, rsa.privateKey.export({ type: 'pkcs8', format: 'der' })), organizations: [{ id: 'org1', name: 'Family', type: 2, enabled: true, organizationUserId: 'me1', limitCollectionCreation: false, key: '4.' + c.publicEncrypt({ key: rsa.publicKey, oaepHash: 'sha1' }, orgKey).toString('base64') }] }, folders, collections, ciphers })
const seen = [], state = { twofa: null, newDevice: false, stuck: null, failRename: 0, failSave: 0, noCollections: false, offline: false, rate: 0, refused: 0 }
let burst = []
let ticks = 0
const srv = http.createServer((q, r) => { let b = ''; q.on('data', (d) => (b += d)); q.on('end', () => {
  const send = (code, x) => { r.writeHead(code, { 'content-type': 'application/json' }); r.end(JSON.stringify(x)) }, p = q.url.split('?')[0]; seen.push(q.method + ' ' + p)
  // like Bitwarden, takes only so many writes a second
  if (state.rate && q.method !== 'GET' && p.startsWith('/api/')) { burst = burst.filter((t) => t > Date.now() - 1000); if (burst.length >= state.rate) { state.refused++; r.setHeader('Retry-After', '1'); return send(429, { message: 'Slow down! Too many requests. Try again in 1s.' }) } burst.push(Date.now()) }
  if (state.offline) return send(503, { message: 'offline' })
  if (p.endsWith('/accounts/prelogin')) return send(200, { kdf: 0, kdfIterations: ITER })
  if (p === '/identity/connect/token') { const f = new URLSearchParams(b); if (f.get('grant_type') === 'refresh_token') return send(200, { access_token: token() }); if (f.get('password') !== hash) return send(400, { error: 'invalid_grant', error_description: 'invalid_username_or_password', ErrorModel: { Message: 'Username or password is incorrect. Try again.' } })
    if (state.newDevice && f.get('newDeviceOtp') !== '777777') return send(400, { error: 'device_error', error_description: 'x', ErrorModel: { Message: f.get('newDeviceOtp') ? 'invalid new device otp' : 'new device verification required' } })
    if (state.twofa && f.get('twoFactorToken') !== '123456') return send(400, { error: 'invalid_grant', error_description: 'Two factor required.', TwoFactorProviders: state.twofa, TwoFactorProviders2: { 0: null } }); return send(200, { access_token: token(), refresh_token: 'r', Key: enc(stretched, user) }) }
  if (p === '/api/sync') return send(200, sync())
  let m
  const body = b ? JSON.parse(b) : {}, each = (f) => { if (body.ids.length > 500) return send(400, { message: 'You can only move up to 500 items at a time.' }); for (const x of ciphers) if (body.ids.includes(x.id) && x.id !== state.stuck) f(x); send(200, {}) }
  // ---- the checks the real server makes before it saves an item
  const bad = (x, old) => {
    const E = /^2\.[^|]+\|[^|]+\|[^|]+$/, enc = (v) => v == null || E.test(v)
    if (!x.name || !E.test(x.name)) return 'The Name field is required.'
    if (x.attachments !== undefined) return 'The JSON value could not be converted to Dictionary.'
    if (x.data || (x.login && x.login.uri)) return 'test: old formats were sent back'
    const walk = (v, k = '') => v && typeof v === 'object' ? Object.entries(v).every(([k, v]) => walk(v, k)) : typeof v !== 'string' || /Date$|^(folderId|organizationId|externalId)$/.test(k) || enc(v)
    if (!walk(x)) return 'test: something was not encrypted'
    if (old && x.lastKnownRevisionDate && x.lastKnownRevisionDate !== old.revisionDate) return 'The item cannot be saved because it is out of date.'
    if (old && old.login && old.login.fido2Credentials && !q.headers['bitwarden-client-version']) return 'Cannot edit item. Update to the latest version of Bitwarden and try again.'
  }
  const store = (old, x) => { const { lastKnownRevisionDate, attachments2, ...rest } = x; for (const a of old.attachments || []) if (attachments2 && attachments2[a.id]) Object.assign(a, attachments2[a.id]); Object.assign(old, rest, { revisionDate: new Date(Date.now() + ++ticks * 1000).toISOString() }); return old }
  const stop = () => state.failSave && !--state.failSave
  if (p === '/api/ciphers' && q.method === 'POST') { const e = stop() ? 'no more room' : bad(body); if (e) return send(400, { message: e }); const x = store({ ...item('x', u), id: c.randomUUID() }, body); ciphers.push(x); return send(200, x) }
  if (p === '/api/ciphers/create') { const e = stop() ? 'no more room' : bad(body.cipher) || (!body.collectionIds.length && 'no collection'); if (e) return send(400, { message: e }); const x = store({ ...item('x', o), id: c.randomUUID() }, body.cipher); x.collectionIds = body.collectionIds; ciphers.push(x); return send(200, x) }
  if (p === '/api/ciphers' && q.method === 'DELETE') { for (const id of body.ids) if (id !== state.stuck) ciphers.splice(ciphers.findIndex((x) => x.id === id), 1); return send(200, {}) }
  if ((m = p.match(/^\/api\/ciphers\/([^/]+)\/share$/))) { const x = ciphers.find((x) => x.id === m[1]), e = bad(body.cipher, x) || (x.organizationId && 'not yours'); if (e) return send(400, { message: e }); store(x, body.cipher); x.collectionIds = body.collectionIds; return send(200, x) }
  if ((m = p.match(/^\/api\/ciphers\/([^/]+)$/)) && q.method === 'PUT' && !['move', 'delete', 'restore'].includes(m[1])) { const x = ciphers.find((x) => x.id === m[1]), e = bad(body, x) || ((body.organizationId ?? null) !== x.organizationId && 'Organization mismatch.'); if (e) return send(400, { message: e }); return send(200, store(x, body)) }
  if (p.startsWith('/api/ciphers/') && q.method === 'DELETE') { ciphers.splice(ciphers.findIndex((x) => p.endsWith(x.id)), 1); return send(200, {}) }
  if ((m = p.match(/^\/api\/organizations\/org1\/collections(?:\/([^/]+))?(\/details)?$/))) {
    const n = collections.findIndex((x) => x.id === m[1]), x = collections[n]
    if (q.method === 'POST') { if (state.noCollections) return send(404, { message: 'Resource not found.' }); if (!body.users.some((u) => u.manage)) return send(400, { message: 'At least one member or group must have can manage permission.' }); const id = c.randomUUID(); collections.push({ id, organizationId: 'org1', name: body.name, readOnly: false, manage: true, externalId: null, type: 0 }); access[id] = { groups: body.groups, users: body.users }; return send(200, { id }) }
    if (!x || !x.manage) return send(404, { message: 'Resource not found.' })
    if (m[2]) return send(200, { ...x, ...access[x.id] })
    if (q.method === 'PUT') { if (state.failRename && !--state.failRename) return send(400, { message: 'no' }); x.name = body.name; x.externalId = body.externalId ?? null; for (const k of ['groups', 'users']) if (body[k]) access[x.id][k] = body[k]; return send(200, {}) }
    collections.splice(n, 1); for (const i of ciphers) i.collectionIds = i.collectionIds.filter((c) => c !== x.id); return send(200, {})
  }
  if (p === '/api/ciphers/move') return each((x) => (x.folderId = body.folderId))
  if (p === '/api/ciphers/delete') return each((x) => (x.deletedDate = day))
  if (p === '/api/ciphers/restore') return each((x) => (x.deletedDate = null))
  if (p.endsWith('/partial')) { const x = ciphers.find((x) => p.includes(x.id)); x.favorite = body.favorite; x.folderId = body.folderId; return send(200, x) }
  if (p === '/api/ciphers/bulk-collections') { for (const x of ciphers) if (body.cipherIds.includes(x.id)) x.collectionIds = body.removeCollections ? x.collectionIds.filter((c) => !body.collectionIds.includes(c)) : [...x.collectionIds, ...body.collectionIds]; return send(200, {}) }
  if (p === '/api/folders' && q.method === 'POST') { const f = { id: c.randomUUID(), name: body.name }; folders.push(f); return send(200, f) }
  if (p.startsWith('/api/folders/')) { const n = folders.findIndex((f) => p.endsWith('/' + f.id)); if (q.method === 'DELETE') { const [f] = folders.splice(n, 1); for (const x of ciphers) if (x.folderId === f.id) x.folderId = null } else { if (state.failRename && !--state.failRename) return send(400, { message: 'no' }); folders[n].name = body.name } return send(200, {}) }
  if (p === '/api/folders') return send(200, { data: folders })
  send(404, {}) }) })
const token = () => 'x.' + Buffer.from(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 3600 })).toString('base64url') + '.x'
/** Decrypts an item the way a client would, with its own key or its owner's. */
const open = (x) => { const k = x.organizationId ? orgKey : user, own = x.key ? Buffer.from(decRaw(k, x.key)) : k, go = (v) => typeof v === 'string' && v.startsWith('2.') ? dec(own, v) : Array.isArray(v) ? v.map(go) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, v]) => [k, k === 'key' ? v : go(v)])) : v; return go({ ...x }) }
const seal = (x, v) => { const k = x.organizationId ? orgKey : user; return enc(x.key ? decRaw(k, x.key) : k, v) }
const fileKey = (x, n = 0) => { const k = x.organizationId ? orgKey : user, own = x.key ? decRaw(k, x.key) : k; return decRaw(own, x.attachments[n].key).length }
return { srv, state, seen, ciphers, folders, collections, access, open, seal, fileKey, col: (s) => dec(orgKey, s), EMAIL, PASS, day, plain: (s) => dec(user, s) }
}
