//! Commands that work on the whole vault: reading it, moving many items at once, and changing folders.
use std::{collections::HashMap, io::Read as _};

use anyhow::Context as _;
use rbw::vault::{Edit, Op, Rename};
use serde_json::{json, Value};

use crate::{
    commands::{load_db, save_db, unlock},
    files, sends,
};

/// The server refuses more ids than this in one request.
const MOST: usize = 500;

pub fn list<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v[key].as_array().map_or(&[], Vec::as_slice)
}
pub fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

pub fn raw() -> anyhow::Result<Value> {
    let kept = || -> anyhow::Result<Option<Value>> {
        let raw = load_db()?.raw.map(|r| serde_json::from_str::<Value>(r.get())).transpose()?;
        Ok(raw.filter(|r| r["version"] == rbw::vault::VERSION))
    };
    if let Some(r) = kept()? {
        return Ok(r);
    }
    // saved by an older version
    crate::actions::sync()?;
    kept()?.context("the local copy is incomplete; run rbw sync")
}

fn encrypted<'a>(v: &'a mut Value, out: &mut Vec<&'a mut Value>) {
    match v {
        Value::String(s) if rbw::vault::is_encrypted(s) => out.push(v),
        Value::Array(a) => a.iter_mut().for_each(|v| encrypted(v, out)),
        Value::Object(o) => o.values_mut().for_each(|v| encrypted(v, out)),
        _ => {}
    }
}

/// What a program showing the vault needs to know about parts it can't show.
fn trim(i: &mut Value) {
    let count = |v: &Value| v.as_array().map_or(0, Vec::len);
    i["files"] = count(&i["attachments"]).into();
    // without a key of its own a file is in the format from before 2018
    i["fileList"] = list(i, "attachments").iter().map(|a| json!({ "id": a["id"], "name": a["fileName"], "size": a["size"], "old": a["key"].is_null() })).collect();
    i["passkeys"] = count(&i["login"]["fido2Credentials"]).into();
    i.as_object_mut().map(|o| o.remove("attachments"));
    // Enough to tell which passkey is wanted. The key itself only comes out through `export`.
    let guarded = i["viewPassword"] == false || i["reprompt"].as_u64().unwrap_or(0) != 0;
    let about = |k: &Value| Value::Object(["credentialId", "rpId", "rpName", "userHandle", "userName", "userDisplayName", "counter", "discoverable", "creationDate"].iter().map(|n| ((*n).to_string(), k[*n].clone())).collect());
    i["passkeyList"] = if guarded { json!([]) } else { list(&i["login"], "fido2Credentials").iter().map(about).collect() };
    if let Some(l) = i["login"].as_object_mut() {
        l.remove("fido2Credentials");
        for u in l.get_mut("uris").and_then(Value::as_array_mut).into_iter().flatten().filter_map(Value::as_object_mut) {
            u.remove("uriChecksum");
        }
    }
}

/// Decrypts everything in one request to the agent.
fn read(mut v: Value) -> anyhow::Result<Value> {
    if let Some(items) = v["items"].as_array_mut() {
        items.iter_mut().for_each(trim);
    }
    let sends = v.as_object_mut().and_then(|o| o.remove("sends")).unwrap_or_default();
    let mut v = decrypt(v, false, None)?;
    v["sends"] = sends::read(&sends)?;
    Ok(v)
}

/// The keys worked out from the master password itself, for items that ask for it again. The agent refuses those.
pub struct Checked {
    keys: rbw::locked::Keys,
    orgs: HashMap<String, rbw::locked::Keys>,
}
pub fn check(password: &str) -> anyhow::Result<Checked> {
    let db = load_db()?;
    let missing = || anyhow::anyhow!("the local copy is incomplete");
    let mut buf = rbw::locked::Vec::new();
    buf.extend(password.bytes());
    let email = rbw::config::Config::load()?.email.context("no account is set up")?;
    let (keys, orgs) = rbw::actions::unlock(
        &email, &rbw::locked::Password::new(buf), db.kdf.ok_or_else(missing)?, db.iterations.ok_or_else(missing)?, db.memory, db.parallelism,
        db.protected_key.as_deref().ok_or_else(missing)?, db.protected_private_key.as_deref().ok_or_else(missing)?, &db.protected_org_keys,
    )?;
    Ok(Checked { keys, orgs })
}
impl Checked {
    fn open(&self, g: &rbw::protocol::Group) -> anyhow::Result<Vec<Option<String>>> {
        use rbw::cipherstring::CipherString;
        let keys = match &g.org_id {
            Some(o) => self.orgs.get(o).context("the keys for that organization are missing")?,
            None => &self.keys,
        };
        let own = g.entry_key.as_ref().map(|k| CipherString::new(k)?.decrypt_locked_symmetric(keys).map(rbw::locked::Keys::new)).transpose()?;
        Ok(g.values.iter().map(|v| CipherString::new(v).and_then(|c| c.decrypt_symmetric(keys, own.as_ref())).ok().and_then(|b| String::from_utf8(b).ok())).collect())
    }
}

/// When `strict`, a value that can't be read is an error instead of null.
fn decrypt(mut v: Value, strict: bool, checked: Option<&Checked>) -> anyhow::Result<Value> {
    let mut groups = vec![];
    let mut spots = vec![];
    for (kind, items) in v.as_object_mut().into_iter().flatten() {
        for i in items.as_array_mut().into_iter().flatten() {
            let owned = |k: &str| i[k].as_str().map(ToString::to_string);
            let (org_id, entry_key) = (owned("organizationId"), owned("key"));
            if kind == "items" {
                if i["viewPassword"] == false || (checked.is_none() && i["reprompt"].as_u64().unwrap_or(0) != 0) {
                    rbw::vault::secrets(i).into_iter().for_each(|s| *s = Value::Null);
                }
                i.as_object_mut().map(|o| o.remove("key"));
            }
            let mut found = vec![];
            encrypted(i, &mut found);
            groups.push(rbw::protocol::Group {
                entry_key: if kind == "items" { entry_key } else { None },
                org_id,
                values: found.iter().map(|s| s.as_str().unwrap_or_default().to_string()).collect(),
            });
            spots.push(found);
        }
    }
    let done = match checked {
        Some(c) => groups.iter().map(|g| c.open(g)).collect::<anyhow::Result<Vec<_>>>()?,
        None => crate::actions::decrypt_many(groups)?,
    };
    for (spots, plain) in spots.into_iter().zip(done) {
        for (spot, plain) in spots.into_iter().zip(plain) {
            anyhow::ensure!(plain.is_some() || !strict, "part of an item could not be read, so nothing was copied");
            *spot = plain.map_or(Value::Null, Value::String);
        }
    }
    Ok(v)
}

pub fn call(method: &str, path: &str, body: &Value) -> anyhow::Result<Value> {
    let mut db = load_db()?;
    let (Some(access), Some(refresh)) = (&db.access_token, &db.refresh_token) else {
        anyhow::bail!("not logged in");
    };
    let (token, res) = rbw::actions::call(access, refresh, method, path, body)?;
    if let Some(token) = token {
        db.access_token = Some(token);
        save_db(&db)?;
    }
    Ok(res)
}

pub fn upload(path: &str, name: &str, data: &[u8]) -> anyhow::Result<()> {
    let mut db = load_db()?;
    let (Some(access), Some(refresh)) = (&db.access_token, &db.refresh_token) else {
        anyhow::bail!("not logged in");
    };
    if let (Some(token), ()) = rbw::actions::upload(access, refresh, path, name, data)? {
        db.access_token = Some(token);
        save_db(&db)?;
    }
    Ok(())
}

fn in_batches(ids: &[String], mut f: impl FnMut(&[String]) -> anyhow::Result<()>) -> anyhow::Result<()> {
    ids.chunks(MOST).try_for_each(|c| f(c))
}

fn clean(path: &str) -> anyhow::Result<String> {
    let p = path.split('/').map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>().join("/");
    anyhow::ensure!(!p.is_empty(), "a folder needs a name");
    Ok(p)
}

/// Renames folders, or collections when `org` is given.
fn rename(changes: &[Rename], raw: &Value, org: Option<&str>) -> anyhow::Result<()> {
    let (word, all) = if org.is_some() { ("collection", list(raw, "collections")) } else { ("folder", list(raw, "folders")) };
    let old = |id: &str| all.iter().find(|f| f["id"] == id).map(|f| text(f, "name").to_string());
    let put = |id: &str, name: &str| match org {
        // leaving out who has access means it stays as it is
        Some(org) => call("PUT", &format!("/organizations/{org}/collections/{id}"), &json!({ "name": name, "externalId": all.iter().find(|c| c["id"] == id).map(|c| &c["externalId"]) })).map_err(denied),
        None => call("PUT", &format!("/folders/{id}"), &json!({ "name": name })),
    };
    let mut ready = vec![];
    for c in changes {
        let before = old(&c.id).with_context(|| format!("one of those {word}s is no longer there"))?;
        ready.push((&c.id, before, crate::actions::encrypt(&clean(&c.path)?, org)?));
    }
    for (n, (id, _, name)) in ready.iter().enumerate() {
        if let Err(e) = put(id, name) {
            // the failed one may still have reached the server, so put it back too
            let stuck = ready[..=n].iter().filter(|(id, before, _)| put(id, before).is_err()).count();
            return Err(e.context(match stuck {
                0 => format!("a {word} could not be renamed, so every name was put back"),
                s => format!("a {word} could not be renamed, and {s} could not be put back"),
            }));
        }
    }
    Ok(())
}

fn denied(e: anyhow::Error) -> anyhow::Error {
    // the server hides what it does not allow behind "not found"
    if format!("{e:#}").contains("Resource not found") {
        anyhow::anyhow!("Bitwarden did not allow that. An owner of the organization may need to give you permission")
    } else {
        e
    }
}

/// The current time the way the server writes it.
pub fn now() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let (days, s) = (t / 86400 + 719_468, t % 86400);
    let era = days / 146_097;
    let doe = days % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

/// Clients ignore a website whose checksum is missing or wrong when the item has its own key.
fn checksum(uri: &str) -> String {
    use sha2::Digest as _;
    rbw::base64::encode(sha2::Sha256::digest(uri))
}

const KINDS: [(u64, &str); 8] = [(1, "login"), (2, "secureNote"), (3, "card"), (4, "identity"), (5, "sshKey"), (6, "bankAccount"), (7, "driversLicense"), (8, "passport")];

/// Finds an item that is safe to save. One that arrived incomplete must never be sent back.
pub fn whole<'a>(raw: &'a Value, id: &str) -> anyhow::Result<&'a Value> {
    let i = list(raw, "items").iter().find(|i| i["id"] == id).context("that item is no longer there")?;
    let part = KINDS.iter().find(|k| i["type"] == k.0).map(|k| k.1).context("this kind of item can't be changed here")?;
    anyhow::ensure!(i["partialData"].is_null() && i["name"].as_str().is_some_and(rbw::vault::is_encrypted) && i[part].is_object(), "Bitwarden only sent part of this item, so it can't be changed here");
    Ok(i)
}

/// A request that saves an item as it is.
fn echo(item: &Value) -> Value {
    let mut b = item.clone();
    if let Some(o) = b.as_object_mut() {
        for k in ["id", "attachments", "collectionIds", "edit", "viewPassword", "permissions", "organizationUseTotp", "creationDate", "deletedDate"] {
            o.remove(k);
        }
        let seen = o.remove("revisionDate").unwrap_or_default();
        o.insert("lastKnownRevisionDate".into(), seen);
    }
    b
}

fn edit(e: &Edit, raw: &Value) -> anyhow::Result<()> {
    let old = whole(raw, &e.id)?;
    anyhow::ensure!(old["deletedDate"].is_null(), "restore the item before changing it");
    anyhow::ensure!(old["revisionDate"] == e.revision.as_str(), "this item changed somewhere else in the meantime, so nothing was saved. Open it again to see the new version");
    let mut b = echo(old);
    b["folderId"] = json!(e.folder);
    b["favorite"] = json!(e.favorite);
    // places to fill once everything has been encrypted together
    let mut fill: Vec<(String, String)> = vec![];
    for (at, v) in &e.set {
        let ok = matches!(at.as_str(), "/name" | "/notes") || at.rsplit_once('/').is_some_and(|(p, _)| KINDS.iter().any(|k| p.strip_prefix('/') == Some(k.1)) && b.pointer(p).is_some_and(Value::is_object));
        anyhow::ensure!(ok, "{at} can't be changed");
        let (parent, key) = at.rsplit_once('/').unwrap_or_default();
        b.pointer_mut(parent).context("that part of the item is missing")?[key] = Value::Null;
        if !v.is_empty() {
            fill.push((at.clone(), v.clone()));
        }
    }
    anyhow::ensure!(e.set.get("/name").is_none_or(|n| !n.trim().is_empty()), "an item needs a name");
    if e.set.contains_key("/login/password") {
        b["login"]["passwordRevisionDate"] = json!(now());
    }
    let kept = |list: &Value, from: Option<usize>| match from {
        None => Ok(json!({})),
        Some(n) => list.get(n).cloned().context("the item's lists don't line up any more"),
    };
    if let Some(uris) = &e.uris {
        let mut next = vec![];
        for (n, u) in uris.iter().enumerate() {
            let mut x = kept(&old["login"]["uris"], u.from)?;
            if let Some(uri) = &u.uri {
                fill.push((format!("/login/uris/{n}/uri"), uri.clone()));
                fill.push((format!("/login/uris/{n}/uriChecksum"), checksum(uri)));
                x["uri"] = Value::Null;
                x["uriChecksum"] = Value::Null;
            }
            next.push(x);
        }
        b["login"]["uris"] = json!(next);
    }
    if let Some(fields) = &e.fields {
        let mut next = vec![];
        for (n, f) in fields.iter().enumerate() {
            let mut x = kept(&old["fields"], f.from)?;
            x["type"] = json!(f.kind);
            for (k, v) in [("name", &f.name), ("value", &f.value)] {
                if let Some(v) = v {
                    x[k] = Value::Null;
                    if !v.is_empty() {
                        fill.push((format!("/fields/{n}/{k}"), v.clone()));
                    }
                }
            }
            next.push(x);
        }
        b["fields"] = json!(next);
    }
    if !e.history.is_empty() {
        let mut past: Vec<Value> = e.history.iter().map(|_| json!({ "password": null, "lastUsedDate": now() })).collect();
        fill.extend(e.history.iter().enumerate().take(5).map(|(n, h)| (format!("/passwordHistory/{n}/password"), h.clone())));
        past.extend(list(old, "passwordHistory").iter().cloned());
        past.truncate(5);
        b["passwordHistory"] = json!(past);
    }
    let own = |k: &str| old[k].as_str().map(str::to_string);
    let done = crate::actions::encrypt_many(rbw::protocol::Group { entry_key: own("key"), org_id: own("organizationId"), values: fill.iter().map(|f| f.1.clone()).collect() })?;
    for ((at, _), v) in fill.iter().zip(done) {
        *b.pointer_mut(at).context("that part of the item is missing")? = json!(v);
    }
    call("PUT", &format!("/ciphers/{}", e.id), &b).map(|_| ())
}

const PASSKEY: [&str; 12] = ["credentialId", "keyType", "keyAlgorithm", "keyCurve", "keyValue", "rpId", "rpName", "userHandle", "userName", "userDisplayName", "counter", "discoverable"];

fn remove_passkey(id: &str, revision: &str, index: usize, raw: &Value) -> anyhow::Result<()> {
    let old = whole(raw, id)?;
    anyhow::ensure!(old["deletedDate"].is_null(), "this item is in the trash");
    anyhow::ensure!(old["revisionDate"] == revision, "this item changed somewhere else in the meantime, so nothing was removed");
    let mut all = list(&old["login"], "fido2Credentials").to_vec();
    anyhow::ensure!(index < all.len(), "that passkey is no longer there");
    all.remove(index);
    let mut b = echo(old);
    b["login"]["fido2Credentials"] = if all.is_empty() { Value::Null } else { json!(all) };
    call("PUT", &format!("/ciphers/{id}"), &b).map(|_| ())
}

fn passkey(id: &str, revision: &str, index: Option<usize>, set: &std::collections::BTreeMap<String, String>, username: Option<&str>, raw: &Value) -> anyhow::Result<()> {
    let old = whole(raw, id)?;
    anyhow::ensure!(old["login"].is_object() && old["deletedDate"].is_null(), "a passkey can only be kept in a login that is not in the trash");
    anyhow::ensure!(old["revisionDate"] == revision, "this item changed somewhere else in the meantime, so nothing was saved");
    anyhow::ensure!(set.keys().all(|k| PASSKEY.contains(&k.as_str())), "that part of a passkey can't be changed");
    let mut b = echo(old);
    let mut all = list(&old["login"], "fido2Credentials").to_vec();
    let at = index.unwrap_or(all.len());
    if index.is_none() {
        anyhow::ensure!(["credentialId", "keyValue", "rpId"].iter().all(|k| set.get(*k).is_some_and(|v| !v.is_empty())), "the passkey is incomplete");
        all.push(json!({ "creationDate": now() }));
    }
    anyhow::ensure!(at < all.len(), "that passkey is no longer there");
    let mut fill: Vec<(String, String)> = set.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (format!("/login/fido2Credentials/{at}/{k}"), v.clone())).collect();
    b["login"]["fido2Credentials"] = json!(all);
    if let Some(u) = username.filter(|u| !u.is_empty() && old["login"]["username"].is_null()) {
        fill.push(("/login/username".into(), u.to_string()));
    }
    let own = |k: &str| old[k].as_str().map(str::to_string);
    let done = crate::actions::encrypt_many(rbw::protocol::Group { entry_key: own("key"), org_id: own("organizationId"), values: fill.iter().map(|f| f.1.clone()).collect() })?;
    for ((at, _), v) in fill.iter().zip(done) {
        let (parent, key) = at.rsplit_once('/').unwrap_or_default();
        b.pointer_mut(parent).context("that part of the item is missing")?[key] = json!(v);
    }
    call("PUT", &format!("/ciphers/{id}"), &b).map(|_| ())
}

fn plain<'a>(v: &'a mut Value, out: &mut Vec<&'a mut Value>) {
    match v {
        Value::String(s) if s.is_empty() => *v = Value::Null,
        Value::String(_) => out.push(v),
        Value::Array(a) => a.iter_mut().for_each(|v| plain(v, out)),
        Value::Object(o) => o.iter_mut().filter(|(k, _)| !k.ends_with("Date")).for_each(|(_, v)| plain(v, out)),
        _ => {}
    }
}

/// Encrypts a plain item for the vault, or for an organization.
fn seal(item: &Value, folder: Option<&str>, org: Option<&str>, entry_key: Option<String>) -> anyhow::Result<Value> {
    let kind = item["type"].as_u64().unwrap_or_default();
    let part = KINDS.iter().find(|k| k.0 == kind).map(|k| k.1).context("this kind of item can't be added")?;
    anyhow::ensure!(!text(item, "name").trim().is_empty(), "an item needs a name");
    let mut b = json!({ "name": item["name"], "notes": item["notes"], "fields": item["fields"], "passwordHistory": item["passwordHistory"], part: item[part] });
    if let Some(l) = b["login"].as_object_mut() {
        l.remove("uri");
        for u in l.get_mut("uris").and_then(Value::as_array_mut).into_iter().flatten() {
            u["uriChecksum"] = json!(checksum(text(u, "uri")));
        }
    }
    let mut spots = vec![];
    plain(&mut b, &mut spots);
    let values = spots.iter().map(|s| s.as_str().unwrap_or_default().to_string()).collect();
    let done = crate::actions::encrypt_many(rbw::protocol::Group { entry_key, org_id: org.map(str::to_string), values })?;
    for (spot, v) in spots.into_iter().zip(done) {
        *spot = json!(v);
    }
    if part == "secureNote" {
        b[part] = json!({ "type": 0 });
    }
    b["type"] = json!(kind);
    b["reprompt"] = json!(item["reprompt"].as_u64().unwrap_or(0));
    b["favorite"] = json!(item["favorite"] == true);
    b["folderId"] = json!(folder);
    b["organizationId"] = json!(org);
    Ok(b)
}

fn import(folders: &[rbw::vault::NewFolder], items: &[rbw::vault::NewItem]) -> anyhow::Result<()> {
    anyhow::ensure!(items.len() <= 7000 && folders.len() <= 2000, "Bitwarden takes at most 7,000 items and 2,000 folders in one import");
    let folders = folders.iter().map(|f| Ok(json!({ "id": f.id, "name": crate::actions::encrypt(&clean(&f.path)?, None)? }))).collect::<anyhow::Result<Vec<_>>>()?;
    let ciphers = items.iter().map(|i| seal(&i.item, None, None, None)).collect::<anyhow::Result<Vec<_>>>()?;
    let places: Vec<_> = items.iter().enumerate().filter_map(|(n, i)| Some(json!({ "key": n, "value": i.folder.filter(|f| *f < folders.len())? }))).collect();
    call("POST", "/ciphers/import", &json!({ "folders": folders, "ciphers": ciphers, "folderRelationships": places })).map(|_| ())
}

fn replace(id: &str, revision: &str, item: &Value, raw: &Value) -> anyhow::Result<()> {
    let old = whole(raw, id)?;
    anyhow::ensure!(old["deletedDate"].is_null(), "restore the item before changing it");
    anyhow::ensure!(old["revisionDate"] == revision, "this item changed somewhere else in the meantime, so nothing was saved");
    anyhow::ensure!(old["type"] == item["type"], "an item can't become another kind of item");
    let mut was = old.clone();
    was.as_object_mut().map(|o| o.remove("attachments")); // their keys are not text
    let was = &decrypt(json!({ "items": [was] }), true, None)?["items"][0];
    // what is about to be written over, newest first
    let mut past = vec![];
    let mut lose = |v: String| past.push(json!({ "password": v, "lastUsedDate": now() }));
    let password = text(&was["login"], "password");
    if !password.is_empty() && was["login"]["password"] != item["login"]["password"] {
        lose(password.to_string());
    }
    for f in list(was, "fields").iter().filter(|f| f["type"] == 1 && !text(f, "value").is_empty()) {
        if !list(item, "fields").iter().any(|n| n["name"] == f["name"] && n["value"] == f["value"]) {
            lose(format!("{}: {}", text(f, "name"), text(f, "value")));
        }
    }
    past.extend(list(was, "passwordHistory").iter().cloned());
    past.truncate(5);
    let mut next = item.clone();
    next["passwordHistory"] = json!(past);
    let own = |k: &str| old[k].as_str().map(str::to_string);
    let sealed = seal(&next, None, own("organizationId").as_deref(), own("key"))?;
    let mut b = echo(old);
    let part = KINDS.iter().find(|k| old["type"] == k.0).map(|k| k.1).unwrap_or_default();
    for k in ["name", "notes", "fields", "passwordHistory", part] {
        b[k] = sealed[k].clone();
    }
    call("PUT", &format!("/ciphers/{id}"), &b).map(|_| ())
}

fn share(id: &str, org: &str, cols: &[&String], raw: &Value) -> anyhow::Result<()> {
    let old = whole(raw, id)?;
    anyhow::ensure!(old["organizationId"].is_null(), "that item already belongs to an organization");
    let mut b = echo(old);
    let files = list(old, "attachments");
    anyhow::ensure!(files.iter().all(|a| a["key"].is_string()), "an attached file is stored in an old format. Open the item in Bitwarden and fix the file first");
    if !files.is_empty() {
        b["attachments2"] = files.iter().map(|a| (text(a, "id").to_string(), json!({ "fileName": a["fileName"], "key": a["key"] }))).collect::<serde_json::Map<_, _>>().into();
    }
    {
        let mut spots = vec![];
        if b["key"].is_string() {
            // the contents are locked with the item's own key, so only that key changes hands
            spots.push(&mut b["key"]);
        } else {
            encrypted(&mut b, &mut spots);
        }
        let values = spots.iter().map(|s| s.as_str().unwrap_or_default().to_string()).collect();
        let done = crate::actions::rewrap(rbw::protocol::Group { entry_key: None, org_id: None, values }, org)?;
        for (spot, v) in spots.into_iter().zip(done) {
            *spot = json!(v);
        }
    }
    b["organizationId"] = json!(org);
    call("PUT", &format!("/ciphers/{id}/share"), &json!({ "cipher": b, "collectionIds": cols })).map(|_| ())
}

fn add_collection(org: &str, path: &str, like: Option<&str>, raw: &Value) -> anyhow::Result<Value> {
    let me = list(raw, "organizations").iter().find(|o| o["id"] == org).and_then(|o| o["organizationUserId"].as_str()).context("that organization is not available")?;
    let (mut groups, mut users) = (vec![], vec![]);
    if let Some(like) = like {
        let v = call("GET", &format!("/organizations/{org}/collections/{like}/details"), &Value::Null).map_err(denied)?;
        let who = |k: &str| list(&v, k).iter().map(|x| json!({ "id": x["id"], "readOnly": x["readOnly"], "hidePasswords": x["hidePasswords"], "manage": x["manage"] })).collect::<Vec<_>>();
        groups = who("groups");
        users = who("users");
    }
    users.retain(|u| u["id"] != me);
    users.push(json!({ "id": me, "readOnly": false, "hidePasswords": false, "manage": true }));
    let name = crate::actions::encrypt(&clean(path)?, Some(org))?;
    call("POST", &format!("/organizations/{org}/collections"), &json!({ "name": name, "groups": groups, "users": users })).map_err(denied)
}

fn one(op: &Op, raw: &Value, made: &mut HashMap<String, String>) -> anyhow::Result<()> {
    match op {
        Op::AddFolder { reference, path } => {
            let name = crate::actions::encrypt(&clean(path)?, None)?;
            let res = call("POST", "/folders", &json!({ "name": name }))?;
            let id = res["id"].as_str().context("the server did not return the new folder")?;
            made.insert(reference.clone(), id.to_string());
            Ok(())
        }
        Op::RenameFolders { changes } => rename(changes, raw, None),
        Op::RenameCollections { org, changes } => rename(changes, raw, Some(org)),
        Op::AddCollection { reference, org, path, like } => {
            let res = add_collection(org, path, like.as_deref(), raw)?;
            made.insert(reference.clone(), res["id"].as_str().context("the server did not return the new collection")?.to_string());
            Ok(())
        }
        Op::RemoveCollections { org, ids } => {
            // earlier changes in this batch may have moved items out, so look again
            crate::actions::sync()?;
            let left = list(&crate::vault::raw()?, "items").iter().filter(|i| {
                let c = list(i, "collectionIds");
                !c.is_empty() && c.iter().all(|c| ids.iter().any(|id| c == id.as_str()))
            }).count();
            anyhow::ensure!(left == 0, "{} would be left in no collection, where only an owner could find {}. Move {} to another collection first", plural(left, "item"), if left == 1 { "it" } else { "them" }, if left == 1 { "it" } else { "them" });
            ids.iter().try_for_each(|id| call("DELETE", &format!("/organizations/{org}/collections/{id}"), &Value::Null).map(|_| ()).map_err(denied))
        }
        Op::Purge { ids } => {
            anyhow::ensure!(ids.iter().all(|id| list(raw, "items").iter().any(|i| i["id"] == id.as_str() && !i["deletedDate"].is_null())), "only items in the trash can be deleted for good");
            in_batches(ids, |ids| call("DELETE", "/ciphers", &json!({ "ids": ids })).map(|_| ()))
        }
        Op::Create { reference, item, folder, org, cols } => {
            anyhow::ensure!(org.is_none() || !cols.is_empty(), "a shared item needs a collection");
            let folder = folder.as_ref().map(|f| made.get(f).unwrap_or(f));
            let b = seal(item, folder.map(String::as_str), org.as_deref(), None)?;
            let res = if org.is_some() { call("POST", "/ciphers/create", &json!({ "cipher": b, "collectionIds": cols }))? } else { call("POST", "/ciphers", &b)? };
            made.insert(reference.clone(), res["id"].as_str().context("the server did not return the new item")?.to_string());
            Ok(())
        }
        Op::Import { folders, items } => import(folders, items),
        Op::AddSend { reference, send } => {
            made.insert(reference.clone(), sends::add(send)?);
            Ok(())
        }
        Op::EditSend { id, revision, send } => sends::edit(id, revision, send, raw),
        Op::RemoveSends { ids } => ids.iter().try_for_each(|id| call("DELETE", &format!("/sends/{id}"), &Value::Null).map(|_| ())),
        Op::Edit(e) => edit(e, raw),
        Op::Replace { id, revision, item } => replace(id, revision, item, raw),
        Op::Passkey { id, revision, index, set, username } => passkey(id, revision, *index, set, username.as_deref(), raw),
        Op::RemovePasskey { id, revision, index } => remove_passkey(id, revision, *index, raw),
        Op::Share { ids, org, cols } => {
            anyhow::ensure!(!cols.is_empty(), "a shared item needs a collection");
            let cols: Vec<_> = cols.iter().map(|c| made.get(c).unwrap_or(c)).collect();
            for (n, id) in ids.iter().enumerate() {
                share(id, org, &cols, raw).with_context(|| format!("shared {n} of {}, then stopped", ids.len()))?;
            }
            Ok(())
        }
        Op::RemoveFolders { ids } => ids.iter().try_for_each(|id| call("DELETE", &format!("/folders/{id}"), &Value::Null).map(|_| ())),
        Op::Move { ids, folder } => {
            let folder = folder.as_ref().map(|f| made.get(f).unwrap_or(f));
            in_batches(ids, |ids| call("PUT", "/ciphers/move", &json!({ "ids": ids, "folderId": folder })).map(|_| ()))
        }
        Op::Collections { org, ids, add, remove } => {
            // add first, so an item is never left in no collection
            for (cols, gone) in [(add, false), (remove, true)] {
                let cols: Vec<_> = cols.iter().map(|c| made.get(c).unwrap_or(c)).collect();
                if !cols.is_empty() {
                    in_batches(ids, |ids| {
                        call("POST", "/ciphers/bulk-collections", &json!({ "organizationId": org, "cipherIds": ids, "collectionIds": cols, "removeCollections": gone })).map(|_| ())
                    })?;
                }
            }
            Ok(())
        }
        Op::Favorite { ids, on } => ids.iter().try_for_each(|id| {
            let item = list(raw, "items").iter().find(|i| i["id"] == id.as_str()).context("one of those items is no longer there")?;
            call("PUT", &format!("/ciphers/{id}/partial"), &json!({ "folderId": item["folderId"], "favorite": on })).map(|_| ())
        }),
        Op::Trash { ids } => in_batches(ids, |ids| call("PUT", "/ciphers/delete", &json!({ "ids": ids })).map(|_| ())),
        Op::Restore { ids } => in_batches(ids, |ids| call("PUT", "/ciphers/restore", &json!({ "ids": ids })).map(|_| ())),
        Op::Archive { ids } => in_batches(ids, |ids| call("PUT", "/ciphers/archive", &json!({ "ids": ids })).map(|_| ())),
        Op::Unarchive { ids } => in_batches(ids, |ids| call("PUT", "/ciphers/unarchive", &json!({ "ids": ids })).map(|_| ())),
    }
}

/// The server skips items it will not change without saying so, so look at what it reports afterwards.
fn missed(ops: &[Op], raw: &Value, made: &HashMap<String, String>) -> usize {
    let items: HashMap<&str, &Value> = list(raw, "items").iter().map(|i| (text(i, "id"), i)).collect();
    ops.iter().map(|op| {
        let (ids, bad): (_, Box<dyn Fn(&Value) -> bool>) = match op {
            Op::Move { ids, folder } => {
                let want = folder.as_ref().map(|f| made.get(f).unwrap_or(f).clone());
                (ids, Box::new(move |i| i["folderId"].as_str() != want.as_deref()))
            }
            Op::Trash { ids } => (ids, Box::new(|i| i["deletedDate"].is_null())),
            Op::Restore { ids } => (ids, Box::new(|i| !i["deletedDate"].is_null())),
            Op::Archive { ids } => (ids, Box::new(|i| i["archivedDate"].is_null())),
            Op::Unarchive { ids } => (ids, Box::new(|i| !i["archivedDate"].is_null())),
            Op::Purge { ids } => return ids.iter().filter(|id| items.contains_key(id.as_str())).count(),
            Op::Share { ids, org, .. } => (ids, Box::new(move |i| i["organizationId"] != org.as_str())),
            _ => return 0,
        };
        ids.iter().filter(|id| items.get(id.as_str()).is_none_or(|i| bad(i))).count()
    }).sum()
}

struct Outcome {
    made: HashMap<String, String>,
    error: Option<String>,
}

fn change(ops: &[Op]) -> anyhow::Result<Outcome> {
    let before = raw()?;
    let mut made = HashMap::new();
    let res = ops.iter().try_for_each(|op| one(op, &before, &mut made));
    // after a failure too, so the local copy shows what really happened
    let synced = crate::actions::sync();
    let error = match (res, synced) {
        (Err(e), _) => Some(format!("{e:#}")),
        (_, Err(e)) => Some(format!("the change was made, but the vault could not be refreshed: {e:#}")),
        _ => match missed(ops, &raw()?, &made) {
            0 => None,
            n => Some(format!("Bitwarden left {n} item{} unchanged. You may only have permission to view {}.", if n == 1 { "" } else { "s" }, if n == 1 { "it" } else { "them" })),
        },
    };
    Ok(Outcome { made, error })
}

pub fn input() -> anyhow::Result<zeroize::Zeroizing<String>> {
    let mut s = zeroize::Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut s)?;
    Ok(s)
}

// ---- for other programs

/// With RBW_NO_PROMPT set, a locked vault is an error and no password prompt ever appears.
pub fn ready() -> anyhow::Result<()> {
    if std::env::var_os("RBW_NO_PROMPT").is_some() {
        crate::commands::unlocked()
    } else {
        unlock()
    }
}

/// Prints the decrypted vault as JSON.
pub fn vault() -> anyhow::Result<()> {
    ready()?;
    println!("{}", serde_json::to_string(&read(raw()?)?)?);
    Ok(())
}

/// What `export` reads: a list of ids, or this.
#[derive(serde::Deserialize)]
struct Wanted {
    ids: Vec<String>,
    /// Lets items out that ask for the master password again.
    password: Option<zeroize::Zeroizing<String>>,
    /// Leaves out what can't be read instead of stopping.
    #[serde(default)]
    skip: bool,
}

/// Prints whole items, passkeys included, for copying them to another vault.
pub fn export() -> anyhow::Result<()> {
    ready()?;
    let given = input()?;
    let w: Wanted = match serde_json::from_str::<Vec<String>>(&given) {
        Ok(ids) => Wanted { ids, password: None, skip: false },
        Err(_) => serde_json::from_str(&given).map_err(|_| anyhow::anyhow!("could not read the list"))?,
    };
    let checked = w.password.as_ref().map(|p| check(p)).transpose()?;
    let raw = raw()?;
    let mut items = vec![];
    for id in &w.ids {
        let i = match whole(&raw, id) {
            Err(_) if w.skip => continue,
            i => i?,
        };
        if w.skip && i["viewPassword"] == false {
            continue;
        }
        anyhow::ensure!(i["viewPassword"] != false, "the passwords in one of those items are hidden from you, so it can't be copied");
        anyhow::ensure!(checked.is_some() || i["reprompt"].as_u64().unwrap_or(0) == 0, "one of those items asks for the master password again, so it can't be copied here");
        let mut i = i.clone();
        // files have to be fetched separately, and their keys are not text
        i["files"] = i["attachments"].as_array().map_or(0, Vec::len).into();
        i.as_object_mut().map(|o| o.remove("attachments"));
        items.push(i);
    }
    println!("{}", zeroize::Zeroizing::new(serde_json::to_string(&decrypt(json!({ "items": items }), true, checked.as_ref())?["items"])?).as_str());
    Ok(())
}

/// Saves, adds or removes an attached file, as asked for in JSON on standard input.
pub fn file() -> anyhow::Result<()> {
    ready()?;
    let job: files::Job = serde_json::from_str(&input()?).context("could not read the request")?;
    let error = files::run(&job, &raw()?).err().map(|e| format!("{e:#}"));
    if !matches!(job, files::Job::Save { .. }) {
        crate::actions::sync()?;
    }
    println!("{}", json!({ "made": {}, "error": error }));
    Ok(())
}

/// Reads a JSON list of changes from standard input.
pub fn apply() -> anyhow::Result<()> {
    ready()?;
    let ops: Vec<Op> = serde_json::from_str(&input()?).context("could not read the changes")?;
    let r = change(&ops)?;
    println!("{}", json!({ "made": r.made, "error": r.error }));
    Ok(())
}

/// Unlocks with a password given on standard input instead of a prompt, signing in first if needed.
pub fn open() -> anyhow::Result<()> {
    crate::commands::ensure_agent()?;
    let o: rbw::protocol::Open = serde_json::from_str(&input()?).map_err(|_| anyhow::anyhow!("could not read the request"))?;
    let need = crate::actions::open(o)?;
    println!("{}", json!({ "need": need }));
    Ok(())
}

/// Prints the key that protects this vault. It is worked out from the password here, so the agent never gives it away.
pub fn key() -> anyhow::Result<()> {
    #[derive(serde::Deserialize)]
    struct Given {
        password: zeroize::Zeroizing<String>,
    }
    let g: Given = serde_json::from_str(&input()?).map_err(|_| anyhow::anyhow!("could not read the request"))?;
    let c = check(&g.password)?;
    let raw = zeroize::Zeroizing::new([c.keys.enc_key(), c.keys.mac_key()].concat());
    println!("{}", zeroize::Zeroizing::new(json!({ "key": rbw::base64::encode(&raw[..]) }).to_string()).as_str());
    Ok(())
}

/// Restarts the lock timer, for programs that keep a vault on screen.
pub fn keep_open() -> anyhow::Result<()> {
    crate::commands::unlocked()?;
    crate::actions::decrypt_many(vec![]).map(|_| ())
}

// ---- for people

fn folders_of(v: &Value) -> Vec<(String, String)> {
    let mut f: Vec<_> = list(v, "folders").iter().map(|f| (text(f, "id").to_string(), text(f, "name").to_string())).collect();
    f.sort_by_key(|f| f.1.to_lowercase());
    f
}
fn find<'a>(all: &'a [(String, String)], path: &str) -> Option<&'a (String, String)> {
    all.iter().find(|f| f.1.eq_ignore_ascii_case(path))
}
fn below(path: &str, root: &str) -> bool {
    path == root || path.strip_prefix(root).is_some_and(|r| r.starts_with('/'))
}
fn finish(ops: &[Op], said: &str) -> anyhow::Result<()> {
    if let Some(e) = change(ops)?.error {
        anyhow::bail!(e);
    }
    println!("{said}");
    Ok(())
}
fn plural(n: usize, one: &str) -> String {
    format!("{n} {one}{}", if n == 1 { "" } else { "s" })
}

pub fn folders() -> anyhow::Result<()> {
    unlock()?;
    let v = read(raw()?)?;
    for (id, name) in folders_of(&v) {
        let n = list(&v, "items").iter().filter(|i| i["folderId"] == id.as_str() && i["deletedDate"].is_null()).count();
        println!("{name}\t{n}");
    }
    Ok(())
}

pub fn collections() -> anyhow::Result<()> {
    unlock()?;
    let v = read(raw()?)?;
    for c in list(&v, "collections") {
        let org = list(&v, "organizations").iter().find(|o| o["id"] == c["organizationId"]).map_or("", |o| text(o, "name"));
        let n = list(&v, "items").iter().filter(|i| i["deletedDate"].is_null() && list(i, "collectionIds").contains(&c["id"])).count();
        println!("{org}\t{}\t{n}", text(c, "name"));
    }
    Ok(())
}

pub fn folder_add(path: &str) -> anyhow::Result<()> {
    unlock()?;
    let path = clean(path)?;
    anyhow::ensure!(find(&folders_of(&read(raw()?)?), &path).is_none(), "{path} already exists");
    finish(&[Op::AddFolder { reference: String::new(), path: path.clone() }], &format!("Created {path}"))
}

pub fn folder_rename(from: &str, to: &str) -> anyhow::Result<()> {
    unlock()?;
    let (from, to) = (clean(from)?, clean(to)?);
    let all = folders_of(&read(raw()?)?);
    anyhow::ensure!(from == to || !below(&to, &from), "{from} can't be moved inside itself");
    let (moving, rest): (Vec<_>, Vec<_>) = all.iter().partition(|f| below(&f.1, &from));
    anyhow::ensure!(!moving.is_empty(), "there is no folder called {from}");
    anyhow::ensure!(!rest.iter().any(|f| below(&f.1.to_lowercase(), &to.to_lowercase())), "{to} already exists");
    let changes: Vec<_> = moving.iter().map(|f| Rename { id: f.0.clone(), path: format!("{to}{}", &f.1[from.len()..]) }).collect();
    let said = format!("Renamed {}", plural(changes.len(), "folder"));
    finish(&[Op::RenameFolders { changes }], &said)
}

/// Removes a folder and those inside it. Their items move up to the parent folder.
pub fn folder_remove(path: &str) -> anyhow::Result<()> {
    unlock()?;
    let path = clean(path)?;
    let v = read(raw()?)?;
    let all = folders_of(&v);
    let gone: Vec<_> = all.iter().filter(|f| below(&f.1, &path)).map(|f| f.0.clone()).collect();
    anyhow::ensure!(!gone.is_empty(), "there is no folder called {path}");
    let up = path.rsplit_once('/').and_then(|(p, _)| find(&all, p)).map(|f| f.0.clone());
    let ids: Vec<_> = list(&v, "items").iter().filter(|i| i["folderId"].as_str().is_some_and(|f| gone.iter().any(|g| g == f))).map(|i| text(i, "id").to_string()).collect();
    let said = format!("Removed {} and kept {}", plural(gone.len(), "folder"), plural(ids.len(), "item"));
    let mut ops = vec![];
    if !ids.is_empty() {
        ops.push(Op::Move { ids, folder: up });
    }
    ops.push(Op::RemoveFolders { ids: gone });
    finish(&ops, &said)
}

/// Moves items, given by name or id, or everything in another folder. An empty destination means no folder.
pub fn move_items(to: &str, items: &[String], from: Option<&str>) -> anyhow::Result<()> {
    unlock()?;
    let v = read(raw()?)?;
    let all = folders_of(&v);
    let live: Vec<_> = list(&v, "items").iter().filter(|i| i["deletedDate"].is_null()).collect();
    let mut ids: Vec<String> = vec![];
    if let Some(from) = from {
        let f = find(&all, &clean(from)?).with_context(|| format!("there is no folder called {from}"))?;
        ids.extend(live.iter().filter(|i| i["folderId"] == f.0.as_str()).map(|i| text(i, "id").to_string()));
    }
    for name in items {
        let hits: Vec<_> = live.iter().filter(|i| text(i, "id") == name || text(i, "name").eq_ignore_ascii_case(name)).collect();
        match hits.as_slice() {
            [] => anyhow::bail!("there is no item called {name}; nothing was moved"),
            [i] => ids.push(text(i, "id").to_string()),
            _ => anyhow::bail!("{} are called {name}, so use an id instead; nothing was moved:\n{}", plural(hits.len(), "item"),
                hits.iter().map(|i| format!("  {}  {}", text(i, "id"), text(&i["login"], "username"))).collect::<Vec<_>>().join("\n")),
        }
    }
    ids.sort();
    ids.dedup();
    anyhow::ensure!(!ids.is_empty(), "there is nothing to move");
    let mut ops = vec![];
    let mut place = "No folder".to_string();
    let folder = if to.is_empty() {
        None
    } else {
        place = clean(to)?;
        Some(find(&all, &place).map_or_else(
            || {
                ops.push(Op::AddFolder { reference: "new".into(), path: place.clone() });
                "new".to_string()
            },
            |f| f.0.clone(),
        ))
    };
    let said = format!("Moved {} to {place}", plural(ids.len(), "item"));
    ops.push(Op::Move { ids, folder });
    finish(&ops, &said)
}
