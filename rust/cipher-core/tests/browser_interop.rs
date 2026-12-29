// SPDX-License-Identifier: GPL-3.0-only
//! Against the Python application's own code, run inside its Flatpak for
//! PyNaCl and pykeepass. Ignored by default, since it needs that installed:
//!
//! `cargo test -p cipher-core --test browser_interop -- --ignored`
//!
//! The scripts and safes are written to a directory of their own under
//! Cargo's temporary directory, which the Flatpak is given access to, as it is
//! to the repository for `gsecrets`.

mod browser_support;
mod features_support;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use browser_support::{block_on, integration, Host};
use cipher_core::{Credentials, KdfSeed, Safe};
use features_support::{entry, new_safe, root};

const SCRIPT: &str = r#"
import json, sys
repository, safe_path = sys.argv[1], sys.argv[2]
sys.path.insert(0, repository)
from nacl.public import Box, PrivateKey, PublicKey
from nacl.utils import random
from pykeepass import PyKeePass
from gsecrets.browser import crypto, store

def send(message):
    print(json.dumps(message), flush=True)
    return json.loads(sys.stdin.readline())

secret = PrivateKey.generate()
id_key = crypto.b64encode(bytes(PrivateKey.generate().public_key))
client = crypto.b64encode(random(24))
nonce = random(24)
reply = send({"action": "change-public-keys", "clientID": client,
              "publicKey": crypto.b64encode(bytes(secret.public_key)),
              "nonce": crypto.b64encode(nonce)})
assert reply["nonce"] == crypto.b64encode(crypto.increment_nonce(nonce))
box = Box(secret, PublicKey(crypto.b64decode(reply["publicKey"])))

def request(action, **payload):
    nonce = random(24)
    payload["action"] = action
    sealed = box.encrypt(json.dumps(payload).encode(), nonce).ciphertext
    reply = send({"action": action, "clientID": client,
                  "message": crypto.b64encode(sealed), "nonce": crypto.b64encode(nonce)})
    if "message" not in reply:
        return reply
    expected = crypto.increment_nonce(nonce)
    assert reply["nonce"] == crypto.b64encode(expected)
    return json.loads(box.decrypt(crypto.b64decode(reply["message"]), expected))

# A pairing this safe already has, made by Python's store.
old_key = crypto.b64encode(bytes(PrivateKey.generate().public_key))
assert request("test-associate", id="Py \"old\"", key=old_key)["errorCode"] == "8"
paired = request("associate", key=crypto.b64encode(bytes(secret.public_key)), idKey=id_key)
assert paired["success"] == "true" and paired["id"].startswith("Browser (2)\u2063 #"), paired
assert request("test-associate", id=paired["id"], key=id_key)["id"] == paired["id"]
found = request("get-logins", url="https://example.com/", keys=[{"id": paired["id"], "key": id_key}])
assert found["entries"][0]["password"] == "secret", found
assert len(request("generate-password")["password"]) == 16
send({"done": id_key})
"#;

/// What Python makes of the associations in a safe, before and after.
const STORE: &str = r#"
import json, sys
sys.path.insert(0, sys.argv[1])
from pykeepass import PyKeePass
from gsecrets.browser import store
db = PyKeePass(sys.argv[2], password="p")
if sys.argv[3] == "add":
    store.set_association(db, "Browser", "cHl0aG9u")
    db.save()
print(json.dumps({"list": store.list_associations(db), "hash": store.database_hash(db),
                  "revoked": store.get_association(db, "Browser")}))
"#;

fn directory() -> PathBuf {
    let directory =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("interop-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn python(directory: &Path, script: &str, arguments: &[&str]) -> Command {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap();
    let path = directory.join(script);
    let mut command = Command::new("flatpak");
    command
        .arg("run")
        .arg(format!("--filesystem={}", repository.display()))
        .arg(format!("--filesystem={}", directory.display()))
        .args(["--command=python3", "io.github.steeb_k.Cipher", "-B"])
        .arg(path)
        .arg(repository)
        .args(arguments);
    command
}

fn open(path: &Path) -> Safe {
    Safe::open(&std::fs::read(path).unwrap(), Credentials::password("p")).unwrap()
}

#[test]
#[ignore = "needs the Cipher Flatpak"]
fn python_and_this_crate_understand_each_other() {
    let directory = directory();
    std::fs::write(directory.join("client.py"), SCRIPT).unwrap();
    std::fs::write(directory.join("store.py"), STORE).unwrap();
    let path = directory.join("interop.kdbx");
    let path_text = path.to_str().unwrap();

    let mut safe = new_safe();
    let top = root(&safe);
    entry(&mut safe, top, "Example", "alice", "https://example.com");
    std::fs::write(&path, safe.serialize(KdfSeed::Keep).unwrap()).unwrap();

    // Python's store writes a pairing.
    let store = |mode: &str| -> serde_json::Value {
        let output = python(&directory, "store.py", &[path_text, mode])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let written = store("add");
    let safe = open(&path);
    assert_eq!(safe.browser_pairing("Browser").as_deref(), Some("cHl0aG9u"));
    assert_eq!(written["hash"], safe.browser_hash().unwrap().as_str());

    // A PyNaCl client talks to the handler.
    let mut host = Host::new(safe);
    let integration = integration();
    let mut connection = integration.connect();
    let mut child = python(&directory, "client.py", &[path_text])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut id_key = None;
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        let message: serde_json::Value = serde_json::from_str(&line).unwrap();
        if let Some(key) = message["done"].as_str() {
            id_key = Some(key.to_owned());
            writeln!(input, "{{}}").unwrap();
            break;
        }
        let reply = block_on(connection.handle(&mut host, line.as_bytes())).unwrap();
        input.write_all(&reply).unwrap();
        writeln!(input).unwrap();
    }
    assert!(child.wait().unwrap().success());
    let id_key = id_key.expect("the client finished");

    // Python's store reads what was written here, revocation included.
    assert!(host.safe_mut().revoke_browser_pairing("Browser"));
    std::fs::write(&path, host.safe_mut().serialize(KdfSeed::Keep).unwrap()).unwrap();
    let after = store("read");
    let list = after["list"].as_object().unwrap();
    assert_eq!(list.len(), 1);
    assert!(list.keys().all(|name| name.starts_with("Browser (2)")));
    assert_eq!(list.values().next().unwrap(), &serde_json::json!(id_key));
    assert!(after["revoked"].is_null());

    std::fs::remove_dir_all(&directory).unwrap();
}
