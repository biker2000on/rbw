//! Bitwarden Send: text or a file behind a link. The key is in the link, so the server never has it.
use anyhow::Context as _;
use rbw::{cipherstring::CipherString, locked::Keys, vault::NewSend};
use serde_json::{json, Value};

use crate::{
    files,
    vault::{call, list, text},
};

type Raw = zeroize::Zeroizing<Vec<u8>>;

fn stretch(key: &[u8]) -> anyhow::Result<Keys> {
    let mut out = zeroize::Zeroizing::new([0u8; 64]);
    hkdf::Hkdf::<sha2::Sha256>::new(Some(b"bitwarden-send"), key).expand(b"send", &mut out[..]).map_err(|_| anyhow::anyhow!("the key could not be prepared"))?;
    files::keys(&out[..])
}
fn group(values: Vec<String>) -> rbw::protocol::Group {
    rbw::protocol::Group { entry_key: None, org_id: None, values }
}
fn open_key(s: &Value) -> anyhow::Result<Raw> {
    let k = zeroize::Zeroizing::new(crate::actions::bytes(group(vec![text(s, "key").to_string()]), false)?.pop().unwrap_or_default());
    Ok(zeroize::Zeroizing::new(rbw::base64::decode(k.as_bytes())?))
}
fn link(access: &str, key: &[u8]) -> anyhow::Result<String> {
    let c = rbw::config::Config::load()?;
    let start = if c.base_url.is_none() { "https://send.bitwarden.com/#".to_string() } else { format!("{}/#/send/", c.ui_url()) };
    Ok(format!("{start}{access}/{}", rbw::base64::encode_url_safe_no_pad(key)))
}

pub fn read(sends: &Value) -> anyhow::Result<Value> {
    let mut out = vec![];
    for s in sends.as_array().into_iter().flatten().filter(|s| s["type"].as_u64().is_some_and(|t| t < 2)) {
        // one broken Send must not hide the vault
        let Ok(key) = open_key(s) else { continue };
        let k = stretch(&key)?;
        let plain = |v: &Value| v.as_str().and_then(|v| String::from_utf8(CipherString::new(v).ok()?.decrypt_symmetric(&k, None).ok()?).ok());
        let mut x = json!({ "name": plain(&s["name"]), "notes": plain(&s["notes"]), "text": plain(&s["text"]["text"]), "hidden": s["text"]["hidden"] == true, "file": plain(&s["file"]["fileName"]), "size": s["file"]["size"], "url": link(text(s, "accessId"), &key)?, "byEmail": s["emails"].as_str().is_some_and(|e| !e.is_empty()) });
        for f in ["id", "maxAccessCount", "accessCount", "disabled", "hideEmail", "hasPassword", "expirationDate", "deletionDate", "revisionDate"] {
            x[f] = s[f].clone();
        }
        out.push(x);
    }
    Ok(out.into())
}

fn body(s: &NewSend, key: &[u8]) -> anyhow::Result<Value> {
    anyhow::ensure!(!s.name.trim().is_empty(), "a Send needs a name");
    let k = stretch(key)?;
    let seal = |v: &str| CipherString::encrypt_symmetric(&k, v.as_bytes()).map(|c| c.to_string());
    let some = |v: &str| if v.is_empty() { Ok(None) } else { seal(v).map(Some) };
    let mut b = json!({ "type": u8::from(s.text.is_none()), "name": seal(s.name.trim())?, "notes": some(&s.notes)?, "maxAccessCount": s.max_access, "expirationDate": s.expires, "deletionDate": s.deletes, "disabled": s.disabled, "hideEmail": s.hide_email, "authType": 2 });
    if let Some(t) = &s.text {
        anyhow::ensure!(!t.is_empty(), "there is no text to send");
        let t = seal(t)?;
        anyhow::ensure!(t.len() <= 1000, "that text is too long. Bitwarden takes at most 687 plain letters in a Send");
        b["text"] = json!({ "text": t, "hidden": s.hidden });
    }
    if let Some(p) = s.password.as_ref().filter(|p| !p.is_empty()) {
        let mut h = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha2::Sha256>(p.as_bytes(), key, 100_000, &mut h);
        b["password"] = json!(rbw::base64::encode(h));
        b["authType"] = json!(1);
    }
    Ok(b)
}

pub fn add(s: &NewSend) -> anyhow::Result<String> {
    let mut key = zeroize::Zeroizing::new([0u8; 16]);
    rand::fill(&mut key[..]);
    let file = s.file.as_ref().map(|p| files::load(p)).transpose()?;
    anyhow::ensure!(file.is_some() != s.text.is_some(), "a Send holds either text or a file");
    let mut b = body(s, &key[..])?;
    b["key"] = json!(crate::actions::bytes(group(vec![rbw::base64::encode(&key[..])]), true)?.pop());
    let id = |v: &Value| v["id"].as_str().map(str::to_string).context("the server did not return the new Send");
    let Some((data, name)) = file else { return id(&call("POST", "/sends", &b)?) };
    let k = stretch(&key[..])?;
    let (name, data) = (CipherString::encrypt_symmetric(&k, name.as_bytes())?.to_string(), files::seal(&k, &data)?);
    b["file"] = json!({ "fileName": name });
    b["fileLength"] = json!(data.len());
    let res = call("POST", "/sends/file/v2", &b)?;
    let made = id(&res["sendResponse"])?;
    files::send(&res, &format!("/sends/{made}/file/{}", text(&res["sendResponse"]["file"], "id")), &name, data).map_err(|e| {
        let _ = call("DELETE", &format!("/sends/{made}"), &Value::Null);
        e.context("the file could not be uploaded")
    })?;
    Ok(made)
}

pub fn edit(id: &str, revision: &str, s: &NewSend, raw: &Value) -> anyhow::Result<()> {
    let old = list(raw, "sends").iter().find(|s| s["id"] == id).context("that Send is no longer there")?;
    anyhow::ensure!(old["revisionDate"] == revision, "this Send changed somewhere else in the meantime, so nothing was saved");
    anyhow::ensure!(s.text.is_some() == (old["type"] == 0), "a Send can't change between text and a file");
    let mut b = body(s, &open_key(old)?)?;
    b["key"] = old["key"].clone();
    if old["type"] == 1 {
        b["file"] = json!({ "fileName": old["file"]["fileName"] });
    }
    let had = old["hasPassword"] == true;
    if s.password.is_none() {
        // the way it is protected now has to be named again, or it would be lost
        let mails = old["emails"].as_str().is_some_and(|e| !e.is_empty());
        b["authType"] = json!(if had { 1 } else if mails { 0 } else { 2 });
        b["emails"] = old["emails"].clone();
    } else if had {
        // the server ignores a new password while there is an old one
        call("PUT", &format!("/sends/{id}/remove-password"), &Value::Null)?;
    }
    call("PUT", &format!("/sends/{id}"), &b).map(|_| ())
}
