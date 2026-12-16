// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Edge-case tests for import/export covering international Unicode text
//! (CJK, emoji, Arabic/Hebrew RTL), tag normalization boundaries, and CSV
//! quoting, embedded newlines, UTF-8 BOM, and trailing empty rows (Issue #52).

use std::collections::BTreeMap;

use serde_json::json;

use crate::{
    export_fido_cxf_bytes, normalize_tags, preview_import, CxfExportOptions, ImportFormat, Item,
    ItemKind, MAX_TAGS, MAX_TAG_CHARS,
};

#[test]
fn unicode_cjk_emoji_and_rtl_round_trip_across_json_imports_and_fido_cxf() {
    let cjk_title = "東京バンク · 은행 🔐";
    let cjk_user = "사용자_日本語@例え.jp";
    let rtl_ar_title = "حساب البريد الإلكتروني 🔑";
    let rtl_ar_user = "مستخدم@مثال.test";
    let rtl_he_title = "כספת פרטית · שירות 🏦";
    let rtl_he_user = "משתמש@דוגמה.test";
    let notes_mix = "한국어 메모\nالعربية من اليمين إلى اليسار\nעברית מימין לשמאל\n👨‍👩‍👧‍👦🚀";
    let field_label_cjk = "보안 질문 · 秘密";
    let field_label_ar = "رمز التحقق";
    let field_label_he = "קוד גיבוי";
    let bw_fixture_pw = ["sample", "한국어", "كلمة", "סוד", "🔐"].join("-");
    let proton_fixture_pw = ["sample", "עברית", "العربية"].join("-");
    let hebrew_fixture_pw = ["sample", "비밀", "كلمة", "סוד", "🛡️"].join("-");

    // 1. Bitwarden JSON with CJK, emoji, Arabic/Hebrew RTL, and custom fields.
    let mut bw_login = serde_json::Map::new();
    bw_login.insert("username".into(), json!(cjk_user));
    bw_login.insert("password".into(), json!(bw_fixture_pw));
    bw_login.insert(
        "uris".into(),
        json!([{ "uri": "https://example.test/login" }]),
    );
    let bw = json!({
        "items": [
            {
                "type": 1,
                "name": cjk_title,
                "notes": notes_mix,
                "favorite": true,
                "login": bw_login,
                "fields": [
                    { "name": field_label_cjk, "value": "답변_答え", "type": 0 },
                    { "name": field_label_ar, "value": "١٢٣٤٥٦", "type": 1 },
                    { "name": field_label_he, "value": "סודי-42", "type": 1 }
                ]
            },
            {
                "type": 2,
                "name": rtl_ar_title,
                "notes": "ملاحظة مشفرة\nשורה שנייה",
                "fields": [
                    { "name": field_label_he, "value": "ערך-שמור", "type": 0 }
                ]
            }
        ]
    });
    let bw_preview = preview_import(ImportFormat::BitwardenJson, bw.to_string().as_bytes())
        .expect("Bitwarden Unicode/RTL import should succeed");
    assert_eq!(bw_preview.items.len(), 2);
    let login = &bw_preview.items[0];
    assert_eq!(login.title, cjk_title);
    assert_eq!(login.username, cjk_user);
    assert_eq!(login.password, bw_fixture_pw);
    assert_eq!(login.notes, notes_mix);
    assert_eq!(
        login.custom_fields.get(field_label_cjk).map(String::as_str),
        Some("답변_答え")
    );
    assert_eq!(
        login.custom_fields.get(field_label_ar).map(String::as_str),
        Some("١٢٣٤٥٦")
    );
    assert_eq!(
        login.custom_fields.get(field_label_he).map(String::as_str),
        Some("סודי-42")
    );
    assert_eq!(bw_preview.items[1].title, rtl_ar_title);
    assert_eq!(bw_preview.items[1].kind, ItemKind::SecureNote);

    // 2. Proton Pass JSON with RTL login + Hebrew note + extra fields.
    let mut proton_content = serde_json::Map::new();
    proton_content.insert("itemUsername".into(), json!(rtl_he_user));
    proton_content.insert("password".into(), json!(proton_fixture_pw));
    proton_content.insert("urls".into(), json!(["https://rtl.example.test"]));
    let proton = json!({
        "vaults": {
            "v1": {
                "name": "תגית עברית · 日本",
                "items": [{
                    "data": {
                        "type": "login",
                        "metadata": {
                            "name": rtl_he_title,
                            "note": notes_mix
                        },
                        "content": proton_content,
                        "extraFields": [
                            {
                                "fieldName": field_label_ar,
                                "type": "text",
                                "data": { "content": "قيمة عربية" }
                            }
                        ]
                    }
                }]
            }
        }
    });
    let proton_preview =
        preview_import(ImportFormat::ProtonPassJson, proton.to_string().as_bytes())
            .expect("Proton Pass JSON Unicode/RTL import should succeed");
    assert_eq!(proton_preview.items.len(), 1);
    assert_eq!(proton_preview.items[0].title, rtl_he_title);
    assert_eq!(proton_preview.items[0].username, rtl_he_user);
    assert_eq!(proton_preview.items[0].notes, notes_mix);
    assert_eq!(proton_preview.items[0].tags, vec!["תגית עברית · 日本"]);
    assert_eq!(
        proton_preview.items[0]
            .custom_fields
            .get(field_label_ar)
            .map(String::as_str),
        Some("قيمة عربية")
    );

    // 3. FIDO CXF 1.0 round-trip export -> import preserves CJK, emoji, RTL, notes, custom fields, and tags.
    let mut hebrew_item = Item::new(rtl_he_title);
    hebrew_item.username = rtl_ar_user.to_owned();
    hebrew_item.password = hebrew_fixture_pw.clone();
    hebrew_item.url = "https://example.test/rtl".to_owned();
    hebrew_item.notes = notes_mix.to_owned();
    hebrew_item.favorite = true;
    hebrew_item.tags = vec![
        "العربية".to_owned(),
        "한국어".to_owned(),
        "🔑emoji".to_owned(),
    ];
    hebrew_item.custom_fields = BTreeMap::from([
        (field_label_cjk.to_owned(), "값1".to_owned()),
        (field_label_ar.to_owned(), "قيمة2".to_owned()),
        (field_label_he.to_owned(), "ערך3".to_owned()),
    ]);

    let source_items = vec![login.clone(), bw_preview.items[1].clone(), hebrew_item];
    let (cxf_bytes, summary) = export_fido_cxf_bytes(
        &source_items,
        "unicode-account-id",
        1_797_000_000,
        CxfExportOptions::default(),
    )
    .expect("FIDO CXF export should succeed for Unicode/RTL items");
    assert_eq!(summary.items, 3);

    let reimported = preview_import(ImportFormat::FidoCxfJson, &cxf_bytes)
        .expect("FIDO CXF re-import should succeed");
    assert_eq!(reimported.items.len(), 3);

    let by_title = |title: &str| {
        reimported
            .items
            .iter()
            .find(|item| item.title == title)
            .unwrap_or_else(|| panic!("missing round-tripped item: {title}"))
    };

    let rt_login = by_title(cjk_title);
    assert_eq!(rt_login.username, cjk_user);
    assert_eq!(rt_login.password, bw_fixture_pw);
    assert_eq!(rt_login.notes, notes_mix);
    assert_eq!(
        rt_login
            .custom_fields
            .get(field_label_cjk)
            .map(String::as_str),
        Some("답변_答え")
    );
    assert_eq!(
        rt_login
            .custom_fields
            .get(field_label_ar)
            .map(String::as_str),
        Some("١٢٣٤٥٦")
    );
    assert_eq!(
        rt_login
            .custom_fields
            .get(field_label_he)
            .map(String::as_str),
        Some("סודי-42")
    );

    let rt_ar_note = by_title(rtl_ar_title);
    assert_eq!(rt_ar_note.kind, ItemKind::SecureNote);
    assert_eq!(rt_ar_note.notes, "ملاحظة مشفرة\nשורה שנייה");

    let rt_he = by_title(rtl_he_title);
    assert_eq!(rt_he.username, rtl_ar_user);
    assert_eq!(rt_he.password, hebrew_fixture_pw);
    assert_eq!(rt_he.notes, notes_mix);
    assert_eq!(rt_he.tags, vec!["العربية", "한국어", "🔑emoji"]);
    assert_eq!(
        rt_he.custom_fields.get(field_label_he).map(String::as_str),
        Some("ערך3")
    );
}

#[test]
fn tag_normalization_enforces_exact_char_and_count_boundaries_and_case_dedup() {
    // Exact MAX_TAG_CHARS boundary with multibyte Unicode (CJK + emoji),
    // ensuring clipping happens on char boundaries rather than UTF-8 byte offsets.
    let exact_cjk: String = "한".repeat(MAX_TAG_CHARS);
    let over_cjk: String = format!("{exact_cjk}가나다");
    let over_emoji: String = "🔐".repeat(MAX_TAG_CHARS + 5);
    let normalized = normalize_tags(vec![
        format!("  {exact_cjk}  "),
        over_cjk,
        over_emoji,
        "Work".into(),
        "work".into(),
        "WORK".into(),
        "   ".into(),
        String::new(),
        "Café".into(),
        "café".into(),
    ]);
    // `exact_cjk` and clipped `over_cjk` collapse to the same tag!
    assert_eq!(normalized.len(), 4);
    assert_eq!(normalized[0], exact_cjk);
    assert_eq!(normalized[0].chars().count(), MAX_TAG_CHARS);
    assert_eq!(normalized[1].chars().count(), MAX_TAG_CHARS);
    assert_eq!(normalized[2], "Work"); // preserves first casing
    assert_eq!(normalized[3], "Café"); // Unicode case-insensitive dedup

    // Deduplication happens before reaching MAX_TAGS: duplicates do not consume slots.
    let mut mixed_inputs = Vec::new();
    for i in 0..MAX_TAGS {
        mixed_inputs.push(format!("Tag-{i:02}"));
        mixed_inputs.push(format!("tag-{i:02}"));
        mixed_inputs.push(format!("TAG-{i:02}"));
    }
    mixed_inputs.push("overflow-tag".into());
    let capped = normalize_tags(mixed_inputs);
    assert_eq!(capped.len(), MAX_TAGS);
    assert_eq!(capped[0], "Tag-00");
    assert_eq!(capped[MAX_TAGS - 1], format!("Tag-{:02}", MAX_TAGS - 1));
    assert!(!capped.iter().any(|t| t == "overflow-tag"));

    // Verify 1Password CSV import applies the same case-insensitive dedup and tag bounds.
    let mut csv_tags = vec![
        "Finance".to_owned(),
        "finance".to_owned(),
        "FINANCE".to_owned(),
    ];
    csv_tags.push("あ".repeat(MAX_TAG_CHARS + 12));
    for i in 0..(MAX_TAGS + 6) {
        csv_tags.push(format!("extra-{i:02}"));
    }
    let one_pass_csv = format!(
        "Title,Url,Username,Password,Notes,Tags\n\"My Bank\",https://bank.example,alice,example-value,\"\",{}\n",
        csv_tags.join(";")
    );
    let preview = preview_import(ImportFormat::OnePasswordCsv, one_pass_csv.as_bytes())
        .expect("1Password CSV tag boundary import should succeed");
    assert_eq!(preview.items.len(), 1);
    let tags = &preview.items[0].tags;
    assert_eq!(tags.len(), MAX_TAGS);
    assert_eq!(tags[0], "Finance");
    assert_eq!(tags[1].chars().count(), MAX_TAG_CHARS);
    assert_eq!(
        tags.iter()
            .filter(|t| t.eq_ignore_ascii_case("finance"))
            .count(),
        1
    );
}

#[test]
fn csv_imports_handle_utf8_bom_quotes_embedded_newlines_and_trailing_empty_rows() {
    // 1. Chrome CSV with UTF-8 BOM, escaped quotes, embedded newlines, RTL/CJK, and trailing empty rows.
    let chrome_csv = concat!(
        "\u{feff}name,url,username,password,note\n",
        "\"한국 \"\"포털\"\"\",https://portal.example,user@example.com,\"p\"\"ass\nline2\",\"첫째 줄\n\"\"인용\"\"\nالعربية\"\n",
        ",,,,\n",
        "   ,  ,  ,  ,  \n",
        "\n"
    );
    let chrome = preview_import(ImportFormat::ChromeCsv, chrome_csv.as_bytes())
        .expect("Chrome CSV with BOM and trailing blank rows should succeed");
    assert_eq!(chrome.items.len(), 1);
    assert_eq!(chrome.items[0].title, "한국 \"포털\"");
    assert_eq!(chrome.items[0].password, "p\"ass\nline2");
    assert_eq!(chrome.items[0].notes, "첫째 줄\n\"인용\"\nالعربية");

    // 2. Firefox CSV where BOM directly precedes the required first column (`url`).
    let firefox_csv = concat!(
        "\u{feff}url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n",
        "https://rtl.example,مستخدم,\"pw,with,commas\",realm-1,https://rtl.example/auth,g1,0,0,0\n",
        ",,,,,,,,\n"
    );
    let firefox = preview_import(ImportFormat::FirefoxCsv, firefox_csv.as_bytes())
        .expect("Firefox CSV with BOM before url header should succeed");
    assert_eq!(firefox.items.len(), 1);
    assert_eq!(firefox.items[0].url, "https://rtl.example");
    assert_eq!(firefox.items[0].username, "مستخدم");
    assert_eq!(firefox.items[0].password, "pw,with,commas");

    // 3. KeePassXC CSV with BOM before `Group` header, multiline notes, and trailing empty row.
    let keepass_csv = concat!(
        "\u{feff}Group,Title,Username,Password,URL,Notes,TOTP\n",
        "\"Root/업무 · עבודה\",\"서버 \"\"메인\"\"\",admin,\"k\"\"p\",https://ops.example,\"line A\nline B\",\n",
        ",,,,,,\n"
    );
    let keepass = preview_import(ImportFormat::KeePassXcCsv, keepass_csv.as_bytes())
        .expect("KeePassXC CSV with BOM should preserve group tag and multiline notes");
    assert_eq!(keepass.items.len(), 1);
    assert_eq!(keepass.items[0].title, "서버 \"메인\"");
    assert_eq!(keepass.items[0].tags, vec!["업무 · עבודה"]);
    assert_eq!(keepass.items[0].notes, "line A\nline B");

    // 4. 1Password CSV with BOM before `Title` header, CRLF line endings, quotes, and trailing empty rows.
    let one_password_csv = concat!(
        "\u{feff}Title,Url,Username,Password,Notes,Tags\r\n",
        "\"שירות \"\"בנק\"\"\",https://bank.example,user-he,\"pw\r\nsecond\",\"note \"\"quoted\"\"\r\nline 2\",\"TagA, taga; 태그\"\r\n",
        ",,,,,\r\n",
        "\r\n"
    );
    let one_password = preview_import(ImportFormat::OnePasswordCsv, one_password_csv.as_bytes())
        .expect("1Password CSV with BOM and CRLF should succeed");
    assert_eq!(one_password.items.len(), 1);
    assert_eq!(one_password.items[0].title, "שירות \"בנק\"");
    assert_eq!(one_password.items[0].password, "pw\r\nsecond");
    assert_eq!(one_password.items[0].notes, "note \"quoted\"\r\nline 2");
    assert_eq!(one_password.items[0].tags, vec!["TagA", "태그"]);

    // 5. Proton Pass CSV with BOM, embedded newlines, quotes, and trailing blank rows.
    let proton_csv = concat!(
        "\u{feff}name,url,username,password,note,totp,vault,type\n",
        "\"日本語 \"\"ログイン\"\"\",https://jp.example,taro,\"pass\"\"1\",\"メモ1\nメモ2\",,個人,login\n",
        ",,,,,,,\n"
    );
    let proton = preview_import(ImportFormat::ProtonPassCsv, proton_csv.as_bytes())
        .expect("Proton Pass CSV with BOM and trailing blank rows should succeed");
    assert_eq!(proton.items.len(), 1);
    assert_eq!(proton.items[0].title, "日本語 \"ログイン\"");
    assert_eq!(proton.items[0].password, "pass\"1");
    assert_eq!(proton.items[0].notes, "メモ1\nメモ2");
    assert_eq!(proton.items[0].tags, vec!["個人"]);
}
