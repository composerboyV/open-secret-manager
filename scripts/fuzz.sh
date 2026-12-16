#!/bin/sh
# SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
# SPDX-License-Identifier: GPL-3.0-only
# Coverage-guided fuzzing of the parsers that take outside input
# (`fuzz/fuzz_targets/`), with cargo-fuzz and libFuzzer on a nightly
# toolchain:
#
#   rustup toolchain install nightly --profile minimal
#   cargo install cargo-fuzz --locked
#
#   scripts/fuzz.sh [seconds per target | replay] [target ...]
#
# In timed mode (60 seconds if omitted), each target runs one after the other
# starting from inputs made from the frozen fixtures (written to fuzz/seeds,
# not committed) and from what earlier runs found in fuzz/corpus/<target>.
# New inputs are merged down to a minimal corpus in fuzz/corpus/<target>.
# In `replay` mode, every input in fuzz/corpus/<target> and fuzz/seeds/<target>
# is executed once under libFuzzer + ASan (`-runs=0`) without mutating tracked
# corpora, providing a fast regression check for CI and local verification.
# An input that breaks a target is left in fuzz/artifacts/<target>, and the
# script stops there. scripts/check.sh --fuzz runs timed fuzzing.
set -eu
cd "$(dirname "$0")/.."
mode=timed
seconds=${1:-60}
if [ "$seconds" = "replay" ]; then
    mode=replay
else
    case "$seconds" in
        ''|*[!0-9]*)
            echo "Invalid fuzz duration (expected positive integer or 'replay'): $seconds" >&2
            exit 1
            ;;
    esac
    if [ "$seconds" -lt 1 ]; then
        echo "Fuzz duration must be at least 1 second (use 'replay' for -runs=0)" >&2
        exit 1
    fi
fi
[ $# -gt 0 ] && shift
targets=${*:-origin recovery_key invitation peer_messages browser_messages import passkey_options member_messages control_rpc backup vault_file update_verify attachments vault_registry ssh_agent}

python3 - <<'EOF'
import json, os
here = "fuzz/seeds"
def seed(target, name, data):
    os.makedirs(f"{here}/{target}", exist_ok=True)
    with open(f"{here}/{target}/seed-{name}", "wb") as out:
        out.write(data if isinstance(data, bytes) else data.encode())
pairing = json.load(open("crates/vault-peer/fixtures/pairing.json"))
sync = json.load(open("crates/vault-peer/fixtures/sync.json"))
sync_2 = json.load(open("crates/vault-peer/fixtures/sync-2.json"))
messages = json.load(open("crates/browser-link/fixtures/messages.json"))
messages_2 = json.load(open("crates/browser-link/fixtures/messages-2.json"))
for index, text in enumerate(["https://example.com", "https://example.com:8443", "https://bücher.example/login?x=1",
                              "https://user@example.com/", "http://example.com", "https://[::1]:8443", "https://127.0.0.1"]):
    seed("origin", str(index), text)
for vectors in ["crates/vault-core/fixtures/vectors.json", "crates/vault-core/fixtures/vectors-8.json"]:
    for index, key in enumerate(sorted(set(__import__("re").findall(r"OSM-RK1-[A-Za-z0-9_-]+", open(vectors).read())))):
        seed("recovery_key", f"{os.path.basename(vectors)}-{index}", key)
seed("invitation", "frozen", pairing["invitation_text"])
pairing_relay = json.load(open("crates/vault-peer/fixtures/pairing-relay.json"))
seed("invitation", "frozen-v2-relay", pairing_relay["invitation_text"])
for name in ["join_request", "enrollment_grant", "enrollment_grant_with_nothing_optional"]:
    body = bytes.fromhex(pairing[name]["sent"]["body"])
    seed("peer_messages", name, body)
pairing_2 = json.load(open("crates/vault-peer/fixtures/pairing-2.json"))
for name in ["join_commit", "enrollment_grant"]:
    for kind in ["body", "frame"]:
        seed("peer_messages", f"v2-{name}-{kind}", bytes.fromhex(pairing_2[name]["sent"][kind]))
for name in ["join_challenge", "join_reveal"]:
    for kind in ["body", "frame"]:
        seed("peer_messages", f"v2-{name}-{kind}", bytes.fromhex(pairing_2[name][kind]))
pairing_3 = json.load(open("crates/vault-peer/fixtures/pairing-3.json"))
for name in ["join_commit", "enrollment_grant"]:
    for kind in ["body", "frame"]:
        seed("peer_messages", f"v3-{name}-{kind}", bytes.fromhex(pairing_3[name]["sent"][kind]))
for name in ["join_challenge", "join_reveal"]:
    for kind in ["body", "frame"]:
        seed("peer_messages", f"v3-{name}-{kind}", bytes.fromhex(pairing_3[name][kind]))
for prefix, frozen in [("", sync), ("v2-", sync_2)]:
    for name, value in frozen.items():
        if isinstance(value, dict):
            seed("peer_messages", prefix + name, bytes.fromhex(value["body"]))
            seed("peer_messages", f"{prefix}{name}-frame", bytes.fromhex(value["frame"]))
for name, text in messages["from_extension"].items():
    seed("browser_messages", name, text)
for name, text in messages_2["from_extension"].items():
    seed("browser_messages", name, text)
for frozen_file in [
    "crates/browser-link/fixtures/messages-2-passkeys.json",
    "crates/browser-link/fixtures/messages-2-signup.json",
    "crates/browser-link/fixtures/messages-2-identity.json",
    "crates/browser-link/fixtures/messages-3-save.json",
]:
    data = json.load(open(frozen_file))
    for name, text in data["from_extension"].items():
        seed("browser_messages", name, text)
    for name, text in data["to_extension"].items():
        if isinstance(text, str):
            seed("browser_messages", f"resp-{name}", text)
for name, text in messages["to_extension"].items():
    if isinstance(text, str):
        seed("browser_messages", f"resp-{name}", text)
seed("import", "bitwarden", b"\x00" + json.dumps({"encrypted": False, "items": [{"type": 1, "name": "Bank", "notes": "n",
    "login": {"username": "a", "password": "p", "totp": "JBSWY3DPEHPK3PXP", "uris": [{"uri": "https://bank.example"}]},
    "fields": [{"name": "PIN", "value": "1234", "type": 1}]}, {"type": 2, "name": "Note", "notes": "text"}]}).encode())
passkeys = json.load(open("crates/vault-core/fixtures/vectors-passkeys.json"))
frozen_passkey = passkeys["passkey"]
seed("import", "bitwarden-passkey", b"\x00" + json.dumps({"items": [{"type": 1, "name": "Site", "login": {"username": "a",
    "fido2Credentials": [{"credentialId": "1ea5bb16-0f4e-4a35-a7d3-7f8e0c3b1d2a", "keyType": "public-key", "keyAlgorithm": "ECDSA",
    "keyCurve": "P-256", "keyValue": frozen_passkey["key"], "rpId": "example.test", "userHandle": frozen_passkey["user_handle"],
    "userName": "a", "counter": "5", "creationDate": "2024-01-31T10:05:33.123Z"}]}}]}).encode())
creation = {"rp": {"id": "example.test", "name": "Example"}, "user": {"id": "MDEyMzQ1Njc4OTo7PD0-Pw", "name": "a", "displayName": "A"},
            "challenge": "UFFSU1RVVldYWVpbXF1eX2BhYmNkZWZnaGlqa2xtbm8", "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "excludeCredentials": [{"type": "public-key", "id": "oKGio6SlpqeoqaqrrK2urw"}],
            "authenticatorSelection": {"residentKey": "required", "userVerification": "required"}}
request = {"challenge": "cHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo8", "rpId": "example.test",
           "allowCredentials": [{"type": "public-key", "id": "oKGio6SlpqeoqaqrrK2urw"}], "userVerification": "preferred"}
for how in [0, 2]:
    seed("passkey_options", f"creation-{how}", bytes([how]) + json.dumps(creation).encode())
for how in [1, 3]:
    seed("passkey_options", f"request-{how}", bytes([how]) + json.dumps(request).encode())
seed("passkey_options", "passkey", bytes([4]) + json.dumps(passkeys["passkey"]).encode())
seed("import", "chrome", b"\x01name,url,username,password,note\nBank,https://bank.example,a,p,\"multi\nline\"\n")
seed("import", "firefox", b"\x02url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n"
     b"https://bank.example,a,p,,https://bank.example,{x},1,2,3\n")
seed("import", "keepassxc", b"\x03Group,Title,Username,Password,URL,Notes,TOTP\nRoot/Work,Bank,a,p,https://bank.example,n,otpauth://totp/B?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256\n")
seed("import", "1password", b"\x04Title,Url,Username,Password,OTPAuth,Favorite,Tags,Notes\nBank,https://bank.example,a,p,otpauth://totp/B?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA512,true,work;dev,n\n")
seed("import", "fido-cxf", b"\x05" + json.dumps({"version": {"major": 1, "minor": 0}, "accounts": [{"id": "acc1", "collections": [{"id": "col1", "title": "Work", "items": [{"item": "it1"}]}], "items": [{"id": "it1", "title": "Site", "favorite": True, "tags": ["dev"], "scope": {"urls": ["https://example.test"]}, "credentials": [{"type": "basic-auth", "username": {"fieldType": "string", "value": "alice"}, "password": {"fieldType": "concealed-string", "value": "pw"}}, {"type": "totp", "secret": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "algorithm": "sha256", "digits": 6, "period": 30}, {"type": "passkey", "credentialId": frozen_passkey["credential_id"], "rpId": "example.test", "username": "alice", "userDisplayName": "Alice", "userHandle": frozen_passkey["user_handle"], "key": frozen_passkey["key"]}, {"type": "custom-fields", "fields": [{"label": "PIN", "value": "1234"}]}]}]}]}).encode())
seed("import", "totp-sha512", b"\x06otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&digits=8&period=30&algorithm=SHA512")
seed("import", "protonpass-json", b"\x07" + json.dumps({"version": "1.24.0", "encrypted": False, "vaults": {"share1": {"name": "Personal", "items": [{"state": 1, "pinned": True, "data": {"type": "login", "metadata": {"name": "GitHub", "note": "n"}, "content": {"itemEmail": "a@example.test", "itemUsername": "octo", "password": "p", "urls": ["https://github.com"], "totpUri": "otpauth://totp/GH?secret=JBSWY3DPEHPK3PXP"}, "extraFields": [{"fieldName": "PIN", "type": "hidden", "data": {"content": "1234"}}]}}, {"state": 1, "data": {"type": "creditCard", "metadata": {"name": "Visa", "note": ""}, "content": {"cardholderName": "Owner", "number": "4111111111111111", "cardType": 2, "expirationDate": "2029-05", "verificationNumber": "123"}}}]}}}).encode())
seed("import", "protonpass-csv", b"\x08type,name,url,autofillUrls,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,GitHub,https://github.com,,a@example.test,octo,p,n,otpauth://totp/GH?secret=JBSWY3DPEHPK3PXP,1,2,Personal\ncreditCard,Visa,,,,,\"\",\"{\"\"cardholderName\"\":\"\"Owner\"\",\"\"number\"\":\"\"4111111111111111\"\",\"\"cardType\"\":2,\"\"expirationDate\"\":\"\"2029-05\"\",\"\"verificationNumber\"\":\"\"123\"\",\"\"note\"\":\"\"memo\"\"}\",,1,2,Personal\n")
seed("import", "kdbx-v3", b"\x09" + open("crates/vault-core/fixtures/kdbx/v3-aes-salsa20.kdbx", "rb").read())
seed("import", "kdbx-v4", b"\x09" + open("crates/vault-core/fixtures/kdbx/v4-argon2id-chacha20.kdbx", "rb").read())
seed("import", "kdbx-v4-keyfile", b"\x09" + open("crates/vault-core/fixtures/kdbx/v4-argon2d-keyfile.kdbx", "rb").read() + b"\x00" + open("crates/vault-core/fixtures/kdbx/sample.keyx", "rb").read())
for frozen in ["crates/vault-peer/fixtures/members.json", "crates/vault-peer/fixtures/pairing-replies.json"]:
    for name, value in json.load(open(frozen)).items():
        if isinstance(value, dict) and "body" in value:
            seed("member_messages", f"{os.path.basename(frozen)}-{name}", bytes.fromhex(value["body"]))
control = json.load(open("crates/vault-membership/fixtures/vectors.json"))
for index, reply in enumerate(control["stored_and_sent"]["replies"]):
    seed("control_rpc", f"reply-{index}", reply)
for name, request in control["requests"].items():
    entry = json.loads(request["as_log_entry"])
    if "Request" in entry:
        seed("control_rpc", f"submit-{name}", json.dumps({"Submit": entry["Request"]}))
control_pq = json.load(open("crates/vault-membership/fixtures/pq.json"))
for name in ["enroll_voting_pq", "enroll_without_vote_pq", "register_pq_key", "rotate_key"]:
    entry = json.loads(control_pq[name]["as_log_entry"])
    if "Request" in entry:
        seed("control_rpc", f"submit-pq-{name}", json.dumps({"Submit": entry["Request"]}))
seed("backup", "format-8", open("crates/vault-core/fixtures/format-8/backup.json", "rb").read())
for format in range(1, 9):
    seed("vault_file", f"format-{format}", open(f"crates/vault-core/fixtures/format-{format}/vault.sqlite3", "rb").read())
import base64
for name in [
    "Open-Secret-Manager-0.4.0-macos-arm64.dmg.sigstore.json",
    "Open-Secret-Manager-0.4.0-linux-amd64.deb.sigstore.json",
    "Open-Secret-Manager-0.4.0-windows-x64-setup.exe.sigstore.json",
]:
    raw = open(f"crates/update-verify/fixtures/{name}", "rb").read()
    seed("update_verify", name, raw)
    bundle = json.loads(raw)
    cert_b64 = bundle.get("verificationMaterial", {}).get("certificate", {}).get("rawBytes")
    if cert_b64:
        seed("update_verify", f"cert-{name}.der", base64.b64decode(cert_b64))
seed("update_verify", "desktop-manifest", json.dumps({
    "schemaVersion": 1, "platform": "desktop", "version": "0.4.0", "tag": "desktop-v0.4.0",
    "commit": "b486b9ce917e7b35f5a433a0a9fdbb19877fd10b", "releasedAt": "2026-12-12T00:00:00Z",
    "artifacts": [{"name": "Open-Secret-Manager-0.4.0-macos-arm64.dmg", "target": "macos-arm64",
                   "sha256": "27729bcac86ddb4f2b07b44a188024038e2ec34282f4facdd3b57fb1cb9f6bc4", "size": 1000}],
}))
seed("update_verify", "android-manifest", json.dumps({
    "schemaVersion": 1, "platform": "android", "version": "0.5.0", "tag": "android-v0.5.0",
    "commit": "b486b9ce917e7b35f5a433a0a9fdbb19877fd10b", "releasedAt": "2026-12-12T00:00:00Z",
    "androidSigningCertSha256": "1726c748a013359d39e88118230519f0868ae805ec1f9d86e28cb5d5470fb9e2",
    "artifacts": [
        {"name": "Open-Secret-Manager-0.5.0-android-arm64.apk", "target": "android-arm64-apk", "sha256": "0" * 64, "size": 1000},
        {"name": "apk-contents.sha256", "target": "android-apk-contents", "sha256": "1" * 64, "size": 100},
    ],
}))
seed("update_verify", "manifest-sig", json.dumps({
    "schemaVersion": 1, "algorithm": "ed25519+ml-dsa-65", "keyId": "f237ce5adafd7d75",
    "manifestSha256": "2" * 64,
    "ed25519SignatureBase64": base64.b64encode(b"\x00" * 64).decode(),
    "mlDsa65SignatureBase64": base64.b64encode(b"\x00" * 3309).decode(),
}))
att_vec = json.load(open("crates/vault-core/fixtures/vectors-attachments.json"))
seed("attachments", "descriptor", b"\x00" + json.dumps(att_vec["sample_blob"]["descriptor"]).encode())
seed("attachments", "filename-ok", b"\x01recovery-codes.txt")
seed("attachments", "filename-traversal", b"\x01../../etc/passwd")
seed("attachments", "mime-pdf", b"\x02application/pdf")
seed("attachments", "blob-sample", b"\x03" + bytes.fromhex(att_vec["sample_blob"]["osmblob_hex"]))
seed("attachments", "blob-empty", b"\x03" + bytes.fromhex(att_vec["empty_blob"]["osmblob_hex"]))
seed("attachments", "decrypt-sample", b"\x04" + bytes.fromhex(att_vec["sample_blob"]["osmblob_hex"]))
seed("vault_registry", "valid-two-slots", b"\x00" + json.dumps({
    "schemaVersion": 1,
    "slots": [
        {"slotId": "default", "name": "Personal", "badgeColor": "cobalt", "createdAt": 1700000000, "order": 0},
        {"slotId": "0123456789abcdef", "name": "Work", "badgeColor": "amber", "createdAt": 1700000001, "order": 1},
    ],
}).encode())
seed("vault_registry", "traversal-slot", b"\x00" + json.dumps({
    "schemaVersion": 1,
    "slots": [{"slotId": "../../etc", "name": "Evil", "badgeColor": "cobalt", "createdAt": 0, "order": 0}],
}).encode())
seed("vault_registry", "name-bidi", b"\x01" + "Work\u202eVault".encode())
seed("vault_registry", "slot-id-valid", b"\x020123456789abcdef")
seed("vault_registry", "color-valid", b"\x03emerald")
seed("ssh_agent", "req-identities", b"\x00\x0b")
seed("ssh_agent", "req-sign-empty", b"\x00\x0d\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
seed("ssh_agent", "sshsig-git", b"\x01SSHSIG\x00\x00\x00\x03git\x00\x00\x00\x00\x00\x00\x00\x06sha512\x00\x00\x00\x04abcd")
seed("ssh_agent", "pem-header", b"\x02-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")
EOF

# Generate a streaming OSM-BACKUP5 binary seed (with an encrypted attachment)
# that opens with the format-8 fixture recovery key so `backup` reaches v5 frames.
case " $targets " in
    *" backup "*)
        cargo +nightly run --locked -q -p osm-vault-core --example seed_backup_v5 -- \
            fuzz/seeds/backup/seed-format-8-v5.osmbackup
        ;;
esac

# libFuzzer starts itself again to cut a corpus down, by a command line it
# does not quote, so that is done here with paths relative to the
# repository, which has a space in its path on the machine this was
# written on (cargo fuzz cmin fails there, and leaves the corpus empty).
host=$(rustc +nightly -vV | sed -n 's/^host: //p')
sysroot=$(rustc +nightly --print sysroot)
export DYLD_FALLBACK_LIBRARY_PATH="$sysroot/lib/rustlib/$host/lib"
export LD_LIBRARY_PATH="$sysroot/lib/rustlib/$host/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

mkdir -p fuzz/target
for target in $targets; do
    mkdir -p "fuzz/corpus/$target"
    before=$(ls "fuzz/corpus/$target" | wc -l | tr -d ' ')
    log="fuzz/target/run-$target.log"
    fuzz_rc=0
    if [ "$mode" = "replay" ]; then
        echo "== $target, ASan corpus replay ($before corpus inputs)"
        replay_dir="fuzz/target/replay-$target"
        rm -rf "$replay_dir"
        mkdir -p "$replay_dir"
        cargo +nightly fuzz run "$target" "$replay_dir" "fuzz/corpus/$target" "fuzz/seeds/$target" --fuzz-dir fuzz -- \
            -runs=0 -print_final_stats=1 >"$log" 2>&1 || fuzz_rc=$?
        rm -rf "$replay_dir"
    else
        echo "== $target, $seconds seconds"
        cargo +nightly fuzz run "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" --fuzz-dir fuzz -- \
            -max_total_time="$seconds" -print_final_stats=1 >"$log" 2>&1 || fuzz_rc=$?
    fi
    grep -E "^#[0-9]+[[:space:]]+(INITED|DONE)|^stat::number_of_executed_units|^stat::peak_rss|^==[0-9]+== ERROR|panicked|SUMMARY|Test unit written|^Done" "$log" || true
    if [ "$fuzz_rc" -ne 0 ] || ls "fuzz/artifacts/$target"/* >/dev/null 2>&1; then
        echo "$target failed (exit $fuzz_rc); tail of $log:" >&2
        tail -n 60 "$log" >&2
        if ls "fuzz/artifacts/$target"/* >/dev/null 2>&1; then
            echo "$target broke on what is in fuzz/artifacts/$target" >&2
        fi
        exit 1
    fi
    if [ "$mode" = "replay" ]; then
        continue
    fi
    rm -rf "fuzz/corpus/.$target"
    mkdir "fuzz/corpus/.$target"
    "./fuzz/target/$host/release/$target" -merge=1 "fuzz/corpus/.$target" "fuzz/corpus/$target" \
        >"fuzz/target/merge-$target.log" 2>&1 || {
        echo "cutting down the corpus of $target failed: see fuzz/target/merge-$target.log" >&2
        exit 1
    }
    rm -rf "fuzz/corpus/$target"
    mv "fuzz/corpus/.$target" "fuzz/corpus/$target"
    echo "corpus: $before inputs before, $(ls "fuzz/corpus/$target" | wc -l | tr -d ' ') after"
done
