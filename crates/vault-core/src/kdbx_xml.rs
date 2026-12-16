// SPDX-FileCopyrightText: 2026 Open Secret Manager contributors
// SPDX-License-Identifier: GPL-3.0-only
//! Strict, bounded, zero-dependency XML reader for KeePass `.kdbx` payloads
//! and XML keyfiles (Issue #57).
//!
//! Security properties:
//! - Rejects `<!DOCTYPE>` and `<!ENTITY>` declarations fail-closed (no XXE or
//!   billion-laughs entity expansion).
//! - Enforces hard limits on nesting depth (`MAX_XML_DEPTH`), element count
//!   (`MAX_XML_ELEMENTS`), attributes per element (`MAX_XML_ATTRS`), and input
//!   length.
//! - Decodes only the five predefined XML entities (`&amp;`, `&lt;`, `&gt;`,
//!   `&quot;`, `&apos;`) and valid Unicode numeric character references.
//! - Zeroizes decoded text payloads in [`XmlNode::Drop`] so decrypted KDBX
//!   secrets do not linger in freed heap memory.

use zeroize::Zeroize;

use crate::{Error, Result};

/// Maximum nested element depth permitted in a KDBX XML document.
pub(crate) const MAX_XML_DEPTH: usize = 64;
/// Maximum total elements permitted in a KDBX XML document.
pub(crate) const MAX_XML_ELEMENTS: usize = 500_000;
/// Maximum attributes permitted on a single XML element.
const MAX_XML_ATTRS: usize = 32;

/// Parsed XML element tree with zeroizing text storage.
#[derive(Debug)]
pub(crate) struct XmlNode {
    pub(crate) name: String,
    pub(crate) attrs: Vec<(String, String)>,
    pub(crate) text: String,
    pub(crate) children: Vec<XmlNode>,
}

impl Drop for XmlNode {
    fn drop(&mut self) {
        self.text.zeroize();
        for (_, value) in &mut self.attrs {
            value.zeroize();
        }
    }
}

impl XmlNode {
    pub(crate) fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub(crate) fn child(&self, name: &str) -> Option<&XmlNode> {
        self.children.iter().find(|child| child.name == name)
    }

    pub(crate) fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).map(|child| child.text.as_str())
    }
}

/// Parses a single UTF-8 XML document into a bounded [`XmlNode`] tree.
pub(crate) fn parse_xml(input: &str) -> Result<XmlNode> {
    let trimmed = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut parser = XmlParser {
        src: trimmed.as_bytes(),
        pos: 0,
        elements: 0,
    };
    let root = parser.parse_document()?;
    Ok(root)
}

struct XmlParser<'a> {
    src: &'a [u8],
    pos: usize,
    elements: usize,
}

impl<'a> XmlParser<'a> {
    fn err(&self, message: &'static str) -> Error {
        Error::InvalidImport(message.into())
    }

    fn rest(&self) -> &'a [u8] {
        &self.src[self.pos..]
    }

    fn starts_with(&self, prefix: &[u8]) -> bool {
        self.rest().starts_with(prefix)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn skip_misc(&mut self) -> Result<()> {
        loop {
            self.skip_ws();
            if self.starts_with(b"<?") {
                self.skip_processing_instruction()?;
            } else if self.starts_with(b"<!--") {
                self.skip_comment()?;
            } else if self.starts_with(b"<!") {
                return Err(self.err("XML DOCTYPE and entity declarations are not permitted"));
            } else {
                return Ok(());
            }
        }
    }

    fn skip_processing_instruction(&mut self) -> Result<()> {
        self.pos += 2; // "<?"
        let Some(end) = find_bytes(self.rest(), b"?>") else {
            return Err(self.err("unterminated XML processing instruction"));
        };
        self.pos += end + 2;
        Ok(())
    }

    fn skip_comment(&mut self) -> Result<()> {
        self.pos += 4; // "<!--"
        let Some(end) = find_bytes(self.rest(), b"-->") else {
            return Err(self.err("unterminated XML comment"));
        };
        if find_bytes(&self.rest()[..end], b"--").is_some() {
            return Err(self.err("malformed XML comment"));
        }
        self.pos += end + 3;
        Ok(())
    }

    fn parse_document(&mut self) -> Result<XmlNode> {
        self.skip_misc()?;
        if !self.starts_with(b"<") || self.starts_with(b"</") {
            return Err(self.err("expected XML root element"));
        }
        let root = self.parse_element(0)?;
        self.skip_misc()?;
        if self.pos != self.src.len() {
            return Err(self.err("unexpected trailing content after XML root element"));
        }
        Ok(root)
    }

    fn parse_name(&mut self) -> Result<String> {
        let start = self.pos;
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if is_name_byte(b, self.pos == start) {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(self.err("invalid XML name"));
        }
        let name = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in XML name"))?;
        Ok(name.to_owned())
    }

    fn parse_attr_value(&mut self) -> Result<String> {
        if self.pos >= self.src.len() {
            return Err(self.err("unterminated XML attribute"));
        }
        let quote = self.src[self.pos];
        if quote != b'"' && quote != b'\'' {
            return Err(self.err("XML attribute value must be quoted"));
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.src.len() && self.src[self.pos] != quote {
            if self.src[self.pos] == b'<' {
                return Err(self.err("invalid '<' inside XML attribute"));
            }
            self.pos += 1;
        }
        if self.pos >= self.src.len() {
            return Err(self.err("unterminated XML attribute value"));
        }
        let raw = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| self.err("invalid UTF-8 in XML attribute"))?;
        self.pos += 1; // closing quote
        unescape_xml(raw)
    }

    fn parse_element(&mut self, depth: usize) -> Result<XmlNode> {
        if depth >= MAX_XML_DEPTH {
            return Err(self.err("XML nesting depth exceeds limit"));
        }
        self.elements += 1;
        if self.elements > MAX_XML_ELEMENTS {
            return Err(self.err("XML element count exceeds limit"));
        }

        // Consume '<'
        if self.pos >= self.src.len() || self.src[self.pos] != b'<' {
            return Err(self.err("expected XML start tag"));
        }
        self.pos += 1;
        let name = self.parse_name()?;
        let mut attrs = Vec::new();
        let self_closing = loop {
            self.skip_ws();
            if self.starts_with(b"/>") {
                self.pos += 2;
                break true;
            }
            if self.starts_with(b">") {
                self.pos += 1;
                break false;
            }
            if attrs.len() >= MAX_XML_ATTRS {
                return Err(self.err("XML element has too many attributes"));
            }
            let attr_name = self.parse_name()?;
            self.skip_ws();
            if self.pos >= self.src.len() || self.src[self.pos] != b'=' {
                return Err(self.err("expected '=' in XML attribute"));
            }
            self.pos += 1;
            self.skip_ws();
            let attr_value = self.parse_attr_value()?;
            attrs.push((attr_name, attr_value));
        };

        if self_closing {
            return Ok(XmlNode {
                name,
                attrs,
                text: String::new(),
                children: Vec::new(),
            });
        }

        let mut text = String::new();
        let mut children = Vec::new();

        loop {
            if self.pos >= self.src.len() {
                return Err(self.err("unclosed XML element"));
            }
            if self.starts_with(b"</") {
                self.pos += 2;
                let close_name = self.parse_name()?;
                self.skip_ws();
                if self.pos >= self.src.len() || self.src[self.pos] != b'>' {
                    return Err(self.err("malformed XML closing tag"));
                }
                self.pos += 1;
                if close_name != name {
                    return Err(self.err("mismatched XML closing tag"));
                }
                break;
            } else if self.starts_with(b"<!--") {
                self.skip_comment()?;
            } else if self.starts_with(b"<![CDATA[") {
                self.pos += 9;
                let Some(end) = find_bytes(self.rest(), b"]]>") else {
                    return Err(self.err("unterminated XML CDATA section"));
                };
                let cdata = std::str::from_utf8(&self.rest()[..end])
                    .map_err(|_| self.err("invalid UTF-8 in XML CDATA"))?;
                text.push_str(cdata);
                self.pos += end + 3;
            } else if self.starts_with(b"<?") {
                self.skip_processing_instruction()?;
            } else if self.starts_with(b"<!") {
                return Err(self.err("XML DOCTYPE and entity declarations are not permitted"));
            } else if self.starts_with(b"<") {
                let child = self.parse_element(depth + 1)?;
                children.push(child);
            } else {
                let start = self.pos;
                while self.pos < self.src.len() && self.src[self.pos] != b'<' {
                    self.pos += 1;
                }
                let raw = std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| self.err("invalid UTF-8 in XML text"))?;
                let decoded = unescape_xml(raw)?;
                text.push_str(&decoded);
            }
        }

        Ok(XmlNode {
            name,
            attrs,
            text,
            children,
        })
    }
}

fn is_name_byte(b: u8, first: bool) -> bool {
    if b.is_ascii_alphabetic() || b == b'_' || b == b':' || b >= 0x80 {
        return true;
    }
    !first && (b.is_ascii_digit() || b == b'-' || b == b'.')
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn unescape_xml(raw: &str) -> Result<String> {
    if !raw.contains('&') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            return Err(Error::InvalidImport("unterminated XML entity".into()));
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with('#') => {
                let digits = &entity[1..];
                let code = if let Some(hex) = digits
                    .strip_prefix('x')
                    .or_else(|| digits.strip_prefix('X'))
                {
                    if hex.is_empty() || hex.len() > 8 {
                        return Err(Error::InvalidImport(
                            "invalid hexadecimal XML character reference".into(),
                        ));
                    }
                    u32::from_str_radix(hex, 16).map_err(|_| {
                        Error::InvalidImport("invalid hexadecimal XML character reference".into())
                    })?
                } else {
                    if digits.is_empty() || digits.len() > 10 {
                        return Err(Error::InvalidImport(
                            "invalid numeric XML character reference".into(),
                        ));
                    }
                    digits.parse::<u32>().map_err(|_| {
                        Error::InvalidImport("invalid numeric XML character reference".into())
                    })?
                };
                let ch = char::from_u32(code).ok_or_else(|| {
                    Error::InvalidImport("invalid Unicode scalar in XML character reference".into())
                })?;
                out.push(ch);
            }
            _ => {
                return Err(Error::InvalidImport("unsupported XML entity".into()));
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}
