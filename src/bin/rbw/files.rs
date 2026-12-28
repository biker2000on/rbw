//! Attached files. Each has a key of its own, which is locked with the key of its item.
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use rbw::{cipherstring::CipherString, locked::Keys};
use serde_json::{json, Value};

use crate::vault::{call, list, text, upload, whole};

/// The whole file is held in memory while it is encrypted.
const MOST: u64 = 250 << 20;

#[derive(serde::Deserialize)]
#[serde(tag = "do", rename_all = "camelCase")]
pub enum Job {
    Save { item: String, file: String, to: PathBuf },
    Add { item: String, path: PathBuf },
    Remove { item: String, file: String },
}

pub fn keys(b: &[u8]) -> anyhow::Result<Keys> {
    anyhow::ensure!(b.len() == 64, "that key has the wrong length");
    let mut v = rbw::locked::Vec::new();
    v.extend(b.iter().copied());
    Ok(Keys::new(v))
}

/// The contents and the name of a file someone picked.
pub fn load(path: &Path) -> anyhow::Result<(zeroize::Zeroizing<Vec<u8>>, String)> {
    let name = path.file_name().and_then(|n| n.to_str()).context("that file has no usable name")?;
    let m = std::fs::metadata(path).with_context(|| format!("{name} could not be opened"))?;
    anyhow::ensure!(m.is_file(), "{name} is not a file");
    anyhow::ensure!(m.len() > 0, "{name} is empty");
    anyhow::ensure!(m.len() <= MOST, "{name} is too large. The limit here is 250 MB");
    Ok((zeroize::Zeroizing::new(std::fs::read(path).with_context(|| format!("{name} could not be opened"))?), name.to_string()))
}
pub fn seal(k: &Keys, data: &[u8]) -> anyhow::Result<Vec<u8>> {
    CipherString::encrypt_symmetric(k, data)?.to_bytes().context("the file could not be encrypted")
}

/// Sends the contents where the server said they belong.
pub fn send(res: &Value, own_path: &str, name: &str, data: Vec<u8>) -> anyhow::Result<()> {
    if res["fileUploadType"] == 1 {
        Ok(rbw::api::store(text(res, "url"), data)?)
    } else {
        upload(own_path, name, &data)
    }
}

pub fn run(job: &Job, raw: &Value) -> anyhow::Result<()> {
    let group = |i: &Value, v: String| rbw::protocol::Group { entry_key: i["key"].as_str().map(str::to_string), org_id: i["organizationId"].as_str().map(str::to_string), values: vec![v] };
    match job {
        Job::Save { item, file, to } => {
            let i = whole(raw, item)?;
            let a = list(i, "attachments").iter().find(|a| a["id"] == file.as_str()).context("that file is no longer there")?;
            let key = a["key"].as_str().context("this file is stored in an old format. Open it in Bitwarden instead")?;
            let key = zeroize::Zeroizing::new(crate::actions::bytes(group(i, key.to_string()), false)?.pop().unwrap_or_default());
            let key = keys(&zeroize::Zeroizing::new(rbw::base64::decode(key.as_bytes())?))?;
            let at = call("GET", &format!("/ciphers/{item}/attachment/{file}"), &Value::Null)?;
            let data = rbw::api::fetch(at["url"].as_str().context("Bitwarden did not say where the file is")?)?;
            let plain = zeroize::Zeroizing::new(CipherString::from_bytes(&data)?.decrypt_symmetric(&key, None).context("the file could not be read")?);
            let part = to.with_extension(format!("{}.part", uuid::Uuid::new_v4().simple()));
            std::fs::write(&part, &plain).and_then(|()| std::fs::rename(&part, to)).inspect_err(|_| {
                let _ = std::fs::remove_file(&part);
            }).context("the file could not be saved there")
        }
        Job::Add { item, path } => {
            let i = whole(raw, item)?;
            anyhow::ensure!(i["deletedDate"].is_null(), "restore the item before changing it");
            let (data, name) = load(path)?;
            let mut key = zeroize::Zeroizing::new([0u8; 64]);
            rand::fill(&mut key[..]);
            let done = seal(&keys(&key[..])?, &data)?;
            let locked = crate::actions::bytes(group(i, rbw::base64::encode(&key[..])), true)?.pop().context("the agent returned nothing")?;
            let name = crate::actions::encrypt_many(group(i, name))?.pop().context("the agent returned nothing")?;
            let res = call("POST", &format!("/ciphers/{item}/attachment/v2"), &json!({ "key": locked, "fileName": name, "fileSize": done.len(), "adminRequest": false, "lastKnownRevisionDate": i["revisionDate"] }))?;
            let at = format!("/ciphers/{item}/attachment/{}", res["attachmentId"].as_str().context("the server did not accept the file")?);
            send(&res, &at, &name, done).map_err(|e| {
                // an entry without its contents would only confuse
                let _ = call("DELETE", &at, &Value::Null);
                e.context("the file could not be uploaded")
            })
        }
        Job::Remove { item, file } => call("DELETE", &format!("/ciphers/{item}/attachment/{file}"), &Value::Null).map(|_| ()),
    }
}
