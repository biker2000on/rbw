//! The whole vault as the server sends it, still encrypted, plus batches of changes to it.
//!
//! `db::Entry` leaves out collections, empty folders, favorites, dates and the trash. Programs that show a vault need
//! those, so the parts of the sync response that matter are kept beside the entries.
use serde_json::{json, Value};

const SECRET: [(&str, &[&str]); 4] = [
    ("login", &["password", "totp"]),
    ("card", &["number", "code"]),
    ("identity", &["ssn", "passportNumber", "licenseNumber"]),
    ("sshKey", &["privateKey"]),
];

/// Goes up when `keep` starts keeping more. Older copies are fetched again, because saving an item from a copy that
/// lacks a part of it would erase that part.
pub const VERSION: u64 = 3;

/// Keeps every part of an item, because saving one replaces all of it. Contents stay encrypted.
pub fn keep(sync: &Value) -> Value {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let pick = |v: &Value, keys: &[&str]| {
        Value::Object(
            keys.iter().map(|k| ((*k).to_string(), v[*k].clone())).collect(),
        )
    };
    let mut ciphers = list(&sync["ciphers"]);
    for c in ciphers.iter_mut().filter_map(Value::as_object_mut) {
        // `data` and `login.uri` repeat the item in old formats
        for k in ["data", "object"] {
            c.remove(k);
        }
        if let Some(l) = c.get_mut("login").and_then(Value::as_object_mut) {
            l.remove("uri");
        }
        for a in c.get_mut("attachments").and_then(Value::as_array_mut).into_iter().flatten().filter_map(Value::as_object_mut) {
            a.remove("url"); // a download link that works without signing in
        }
    }
    let mut sends = list(&sync["sends"]);
    for s in sends.iter_mut().filter_map(Value::as_object_mut) {
        s.remove("object");
        let locked = s.remove("password").is_some_and(|p| p.is_string()); // only a hash, but nobody needs it
        s.insert("hasPassword".into(), locked.into());
    }
    json!({
        "version": VERSION,
        "premium": sync["profile"]["premium"] == true || sync["profile"]["premiumFromOrganization"] == true,
        "sends": sends,
        "folders": list(&sync["folders"]).iter().map(|f| pick(f, &["id", "name"])).collect::<Vec<_>>(),
        "collections": list(&sync["collections"]).iter()
            .map(|c| pick(c, &["id", "organizationId", "name", "readOnly", "hidePasswords", "manage", "type", "externalId"])).collect::<Vec<_>>(),
        "organizations": list(&sync["profile"]["organizations"]).iter()
            .map(|o| pick(o, &["id", "name", "type", "enabled", "organizationUserId", "limitCollectionCreation"])).collect::<Vec<_>>(),
        "items": ciphers,
    })
}

/// Every value in an item that its owner would call secret.
pub fn secrets(item: &mut Value) -> Vec<&mut Value> {
    let mut out = vec![];
    let Some(o) = item.as_object_mut() else {
        return out;
    };
    for (k, v) in o.iter_mut() {
        match k.as_str() {
            "fields" => out.extend(
                v.as_array_mut()
                    .into_iter()
                    .flatten()
                    .filter(|f| f["type"] == 1)
                    .filter_map(|f| f.get_mut("value")),
            ),
            "passwordHistory" => out.extend(
                v.as_array_mut()
                    .into_iter()
                    .flatten()
                    .filter_map(|h| h.get_mut("password")),
            ),
            k => {
                if let Some((_, keys)) = SECRET.iter().find(|s| s.0 == k) {
                    out.extend(
                        v.as_object_mut()
                            .into_iter()
                            .flatten()
                            .filter(|(k, _)| keys.contains(&k.as_str()))
                            .map(|(_, v)| v),
                    );
                }
            }
        }
    }
    out
}

pub fn is_encrypted(s: &str) -> bool {
    s.starts_with("2.") && s.contains('|')
}

/// One change. They are applied in order, and a batch stops at the first failure.
#[derive(serde::Deserialize, Debug)]
#[serde(tag = "op", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Op {
    /// `ref` is the caller's own name for the new folder. Later changes in the batch can use it as a folder id.
    AddFolder {
        #[serde(rename = "ref")]
        reference: String,
        path: String,
    },
    /// All of these names change, or none.
    RenameFolders { changes: Vec<Rename> },
    RemoveFolders { ids: Vec<String> },
    Move { ids: Vec<String>, folder: Option<String> },
    Collections {
        org: String,
        ids: Vec<String>,
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    Favorite { ids: Vec<String>, on: bool },
    Trash { ids: Vec<String> },
    Restore { ids: Vec<String> },
    /// Out of sight without being deleted. Bitwarden's cloud only does this for paying accounts.
    Archive { ids: Vec<String> },
    Unarchive { ids: Vec<String> },
    /// Deletes for good. Only takes items that are already in the trash.
    Purge { ids: Vec<String> },
    /// Adds an item given in plain text, in the shape `vault` and `export` print.
    Create {
        #[serde(rename = "ref")]
        reference: String,
        item: Value,
        folder: Option<String>,
        org: Option<String>,
        #[serde(default)]
        cols: Vec<String>,
    },
    Edit(Edit),
    /// Gives an item the contents of another one, as `export` prints it. Its place, favorite mark, files and older
    /// passwords stay, and replaced passwords join the history.
    Replace { id: String, revision: String, item: Value },
    /// Adds a passkey to a login, or changes the values given in `set` on the one at `index`.
    Passkey {
        id: String,
        revision: String,
        index: Option<usize>,
        set: std::collections::BTreeMap<String, String>,
        /// Filled in only when the login has none.
        username: Option<String>,
    },
    /// Takes the passkey at `index` out of a login. There is no way back.
    RemovePasskey { id: String, revision: String, index: usize },
    /// Adds many personal items at once. `folder` counts into `folders`.
    Import { folders: Vec<NewFolder>, items: Vec<NewItem> },
    AddSend {
        #[serde(rename = "ref")]
        reference: String,
        send: NewSend,
    },
    EditSend { id: String, revision: String, send: NewSend },
    RemoveSends { ids: Vec<String> },
    /// Gives personal items to an organization.
    Share { ids: Vec<String>, org: String, cols: Vec<String> },
    /// The new collection opens to the people who can use `like`, or only to its maker.
    AddCollection {
        #[serde(rename = "ref")]
        reference: String,
        org: String,
        path: String,
        like: Option<String>,
    },
    /// All of these names change, or none.
    RenameCollections { org: String, changes: Vec<Rename> },
    /// Refuses when an item would be left in no collection.
    RemoveCollections { org: String, ids: Vec<String> },
}

/// A folder that exists has an `id`. The others are made.
#[derive(serde::Deserialize, Debug)]
pub struct NewFolder {
    pub id: Option<String>,
    pub path: String,
}
#[derive(serde::Deserialize, Debug)]
pub struct NewItem {
    pub item: Value,
    pub folder: Option<usize>,
}
/// Dates are written the way the server writes them.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewSend {
    pub name: String,
    #[serde(default)]
    pub notes: String,
    pub text: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    /// The file to send. It can't be replaced afterwards.
    pub file: Option<std::path::PathBuf>,
    pub max_access: Option<u32>,
    pub expires: Option<String>,
    pub deletes: String,
    /// Nothing leaves it as it was, and an empty one removes it.
    pub password: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub hide_email: bool,
}
impl std::fmt::Debug for NewSend {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("NewSend")
    }
}

/// Changes to one item. Whatever is not mentioned stays exactly as the server has it.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Edit {
    pub id: String,
    /// The revision the changes were made against.
    pub revision: String,
    /// JSON pointers such as `/login/password` to new values. Empty means none.
    #[serde(default)]
    pub set: std::collections::BTreeMap<String, String>,
    /// The complete new lists, when they changed.
    pub uris: Option<Vec<NewUri>>,
    pub fields: Option<Vec<NewField>>,
    /// Replaced secrets to add to the password history.
    #[serde(default)]
    pub history: Vec<String>,
    pub folder: Option<String>,
    pub favorite: bool,
}
impl std::fmt::Debug for Edit {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Edit({})", self.id)
    }
}

/// `from` is the position of the entry this one continues. Missing values are left as they were.
#[derive(serde::Deserialize)]
pub struct NewUri {
    pub from: Option<usize>,
    pub uri: Option<String>,
}
#[derive(serde::Deserialize)]
pub struct NewField {
    pub from: Option<usize>,
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type")]
    pub kind: u64,
}

#[derive(serde::Deserialize, Debug)]
pub struct Rename {
    pub id: String,
    pub path: String,
}
