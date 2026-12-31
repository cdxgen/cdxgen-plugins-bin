//! Cuts a source file of a dependency down to what its items declare.
//!
//! Only the signatures of a dependency are needed to know the type of an
//! expression, but most of a source file is comments and function bodies.
//! Leaving them out before the file is parsed makes the parse several times
//! faster. The result is still Rust: a body becomes `{}` and the value of a
//! constant becomes `0`.

use crate::HashSet;

/// Attributes that say whether, where or as what an item exists.
const KEPT_ATTRIBUTES: &[&str] = &[
    "cfg",
    "cfg_attr",
    "macro_export",
    "macro_use",
    "path",
    "proc_macro",
    "proc_macro_attribute",
    "proc_macro_derive",
];

#[derive(Debug, Default)]
pub(crate) struct ScannedSource {
    pub(crate) text: String,
    /// Where the text can be cut, between items that are in no other.
    cuts: Vec<usize>,
    /// The names after `fn`, in the items and in the bodies of the macros.
    pub(crate) functions: HashSet<String>,
    /// The functions that a `macro_rules!` body writes, and the types it
    /// implements traits for.
    pub(crate) generated: HashSet<String>,
}

impl ScannedSource {
    /// The text in pieces that can be parsed on their own, which takes less
    /// memory than the tokens of a large file.
    pub(crate) fn pieces(&self) -> Vec<&str> {
        let starts = std::iter::once(&0).chain(&self.cuts).copied();
        let ends = self.cuts.iter().copied().chain([self.text.len()]);
        starts
            .zip(ends)
            .map(|(start, end)| &self.text[start..end])
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    /// White space or a comment.
    Space,
    Word,
    /// A string, a character, a lifetime or a number.
    Literal,
    Punct(u8),
}

struct Scanner<'t> {
    text: &'t str,
    bytes: &'t [u8],
    at: usize,
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

impl Scanner<'_> {
    fn byte(&self, offset: usize) -> u8 {
        self.bytes.get(self.at + offset).copied().unwrap_or(0)
    }

    /// Moves past the next token.
    fn next(&mut self) -> Option<Token> {
        let first = *self.bytes.get(self.at)?;
        match first {
            b'/' if self.byte(1) == b'/' => {
                self.at = self.text[self.at..]
                    .find('\n')
                    .map_or(self.bytes.len(), |end| self.at + end);
                Some(Token::Space)
            }
            b'/' if self.byte(1) == b'*' => {
                self.block_comment();
                Some(Token::Space)
            }
            _ if first.is_ascii_whitespace() => {
                while self.byte(0).is_ascii_whitespace() {
                    self.at += 1;
                }
                Some(Token::Space)
            }
            b'"' => {
                self.string();
                Some(Token::Literal)
            }
            b'\'' => {
                self.character_or_lifetime();
                Some(Token::Literal)
            }
            _ if is_word(first) => {
                let start = self.at;
                while is_word(self.byte(0)) {
                    self.at += 1;
                }
                let word = &self.text[start..self.at];
                let is_prefix = matches!(word, "r" | "b" | "c" | "br" | "cr");
                match self.byte(0) {
                    b'"' if is_prefix && word.ends_with('r') => self.raw_string(),
                    b'"' if is_prefix => self.string(),
                    b'#' if is_prefix && word.ends_with('r') => {
                        if !self.raw_string_ahead() {
                            // A raw identifier.
                            self.at += 1;
                            while is_word(self.byte(0)) {
                                self.at += 1;
                            }
                            return Some(Token::Word);
                        }
                        self.raw_string();
                    }
                    b'\'' if word == "b" => self.character_or_lifetime(),
                    _ if first.is_ascii_digit() => {}
                    _ => return Some(Token::Word),
                }
                Some(Token::Literal)
            }
            _ => {
                self.at += 1;
                Some(Token::Punct(first))
            }
        }
    }

    fn block_comment(&mut self) {
        let mut depth = 0usize;
        while self.at < self.bytes.len() {
            match (self.byte(0), self.byte(1)) {
                (b'/', b'*') => {
                    depth += 1;
                    self.at += 2;
                }
                (b'*', b'/') => {
                    depth -= 1;
                    self.at += 2;
                    if depth == 0 {
                        return;
                    }
                }
                _ => self.at += 1,
            }
        }
    }

    fn string(&mut self) {
        self.at += 1;
        while self.at < self.bytes.len() {
            match self.byte(0) {
                b'\\' => self.at += 2,
                b'"' => {
                    self.at += 1;
                    return;
                }
                _ => self.at += 1,
            }
        }
        self.at = self.bytes.len();
    }

    fn raw_string_ahead(&self) -> bool {
        let mut offset = 0;
        while self.byte(offset) == b'#' {
            offset += 1;
        }
        self.byte(offset) == b'"'
    }

    fn raw_string(&mut self) {
        let mut hashes = 0;
        while self.byte(0) == b'#' {
            hashes += 1;
            self.at += 1;
        }
        self.at += 1;
        while self.at < self.bytes.len() {
            let closes = self.byte(0) == b'"' && (1..=hashes).all(|at| self.byte(at) == b'#');
            self.at += 1;
            if closes {
                self.at += hashes;
                return;
            }
        }
    }

    fn character_or_lifetime(&mut self) {
        self.at += 1;
        if self.byte(0) == b'\\' {
            self.at += 2;
            while self.at < self.bytes.len() && self.byte(0) != b'\'' {
                self.at += 1;
            }
            self.at += 1;
            return;
        }
        let width = self.text[self.at..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
        if self.byte(width) == b'\'' {
            self.at += width + 1;
        } else {
            while is_word(self.byte(0)) {
                self.at += 1;
            }
        }
    }

    /// The next token that is not a space, without moving to it.
    fn peek(&mut self) -> Option<(Token, usize)> {
        let start = self.at;
        let found = loop {
            let from = self.at;
            match self.next() {
                Some(Token::Space) => {}
                Some(token) => break Some((token, from)),
                None => break None,
            }
        };
        self.at = start;
        found
    }

    /// Moves past the group that the last token opened.
    fn skip_group(&mut self) {
        let mut depth = 1usize;
        while depth > 0 {
            match self.next() {
                Some(Token::Punct(b'{' | b'(' | b'[')) => depth += 1,
                Some(Token::Punct(b'}' | b')' | b']')) => depth -= 1,
                Some(_) => {}
                None => return,
            }
        }
    }

    /// Moves past the arguments of a type, whose `<` was the last token.
    fn skip_arguments(&mut self) {
        let mut depth = 1usize;
        let mut before = Token::Space;
        while depth > 0 {
            let Some(token) = self.next() else {
                return;
            };
            match token {
                Token::Punct(b'{' | b'(' | b'[') => self.skip_group(),
                Token::Punct(b'<') => depth += 1,
                Token::Punct(b'>') if before != Token::Punct(b'-') => depth -= 1,
                _ => {}
            }
            before = token;
        }
    }

    /// Moves past the next `;` outside of any group, or to the end of the group
    /// around, which can take the place of the `;` in a macro.
    fn skip_to_semicolon(&mut self) {
        loop {
            let start = self.at;
            match self.next() {
                Some(Token::Punct(b'{' | b'(' | b'[')) => self.skip_group(),
                Some(Token::Punct(b'}' | b')' | b']')) => {
                    self.at = start;
                    return;
                }
                Some(Token::Punct(b';')) | None => return,
                _ => {}
            }
        }
    }
}

/// What the scan is in the middle of.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Within {
    Items,
    /// The signature of a function, with the depth of its parentheses.
    Signature(usize),
    /// The type of a constant, with the depth of its brackets.
    Constant(usize),
    /// The type of an alias, with the depth of its angle brackets.
    Alias(usize),
}

/// How deep the arguments of an alias are kept. Those that `typenum` writes
/// for its numbers go down to 64 and take longer to parse than all else.
const DEEPEST_ARGUMENT: usize = 6;

/// How long a piece of the text is at least.
const PIECE_BYTES: usize = 32 * 1024;

pub(crate) fn scan_source(text: &str) -> ScannedSource {
    let mut scanner = Scanner {
        text,
        bytes: text.as_bytes(),
        at: 0,
    };
    let mut scanned = ScannedSource {
        text: String::with_capacity(text.len() / 3),
        ..ScannedSource::default()
    };
    if text.starts_with("#!") && !text.starts_with("#![") {
        scanner.at = text.find('\n').unwrap_or(text.len());
    }
    let mut within = Within::Items;
    let mut before = Token::Punct(b';');
    // How many groups are open, and whether an attribute was read whose item
    // follows.
    let mut depth = 0usize;
    let mut has_attribute = false;
    loop {
        let start = scanner.at;
        let Some(token) = scanner.next() else {
            break;
        };
        let written = &text[start..scanner.at];
        let last_cut = scanned.cuts.last().copied().unwrap_or(0);
        if depth == 0
            && within == Within::Items
            && !has_attribute
            && matches!(before, Token::Punct(b';' | b'}'))
            && matches!(token, Token::Word | Token::Punct(b'#'))
            && scanned.text.len() - last_cut >= PIECE_BYTES
        {
            scanned.cuts.push(scanned.text.len());
        }
        match token {
            Token::Space => {
                scanned.text.push(' ');
                continue;
            }
            Token::Word if within == Within::Items => match written {
                "fn" => {
                    if let Some((Token::Word, from)) = scanner.peek() {
                        scanned.functions.insert(word_at(text, from).to_string());
                        within = Within::Signature(0);
                    }
                }
                "const" | "static" if starts_constant(&mut scanner, before) => {
                    within = Within::Constant(0);
                }
                "type" => within = Within::Alias(0),
                "macro_rules" if scanner.byte(0) == b'!' => {
                    read_macro(&mut scanner, start, &mut scanned);
                    has_attribute = false;
                    before = Token::Punct(b';');
                    continue;
                }
                _ => {}
            },
            Token::Punct(b'#') if matches!(scanner.byte(0), b'[' | b'!') => {
                let inner = usize::from(scanner.byte(0) == b'!');
                if scanner.byte(inner) == b'[' {
                    scanner.at += inner + 1;
                    let name = scanner
                        .peek()
                        .map(|(_, from)| word_at(text, from))
                        .unwrap_or_default();
                    scanner.skip_group();
                    if KEPT_ATTRIBUTES.contains(&name) {
                        scanned.text.push_str(&text[start..scanner.at]);
                        has_attribute = true;
                    }
                    continue;
                }
            }
            Token::Punct(byte) => match (&mut within, byte) {
                (Within::Signature(depth), b'(' | b'[') => *depth += 1,
                (Within::Signature(depth), b')' | b']') => *depth = depth.saturating_sub(1),
                (Within::Signature(0), b';') => within = Within::Items,
                (Within::Signature(0), b'{') => {
                    scanner.skip_group();
                    scanned.text.push_str("{}");
                    has_attribute = false;
                    within = Within::Items;
                    before = Token::Punct(b'}');
                    continue;
                }
                (Within::Constant(depth), b'(' | b'[' | b'<') => *depth += 1,
                (Within::Constant(depth), b')' | b']') => *depth = depth.saturating_sub(1),
                (Within::Constant(depth), b'>') if before != Token::Punct(b'-') => {
                    *depth = depth.saturating_sub(1);
                }
                (Within::Alias(DEEPEST_ARGUMENT), b'<') => {
                    scanner.skip_arguments();
                    scanned.text.push_str("<_>");
                    before = Token::Punct(b'>');
                    continue;
                }
                (Within::Alias(depth), b'<') => *depth += 1,
                (Within::Alias(depth), b'>') if before != Token::Punct(b'-') => {
                    *depth = depth.saturating_sub(1);
                }
                (Within::Alias(_), b';' | b'{' | b'}') => within = Within::Items,
                (Within::Constant(0), b';') => within = Within::Items,
                (Within::Constant(0), b'=') => {
                    scanner.skip_to_semicolon();
                    scanned.text.push_str("= 0;");
                    has_attribute = false;
                    within = Within::Items;
                    before = Token::Punct(b';');
                    continue;
                }
                _ => {}
            },
            _ => {}
        }
        match token {
            Token::Punct(b'{' | b'(' | b'[') => depth += 1,
            Token::Punct(b'}' | b')' | b']') => depth = depth.saturating_sub(1),
            _ => {}
        }
        scanned.text.push_str(written);
        has_attribute = false;
        before = token;
    }
    scanned
}

fn word_at(text: &str, from: usize) -> &str {
    let word = &text[from..];
    let end = word
        .bytes()
        .position(|byte| !is_word(byte))
        .unwrap_or(word.len());
    &word[..end]
}

/// Whether the `const` or `static` that was read begins an item, not a
/// parameter, a pointer or a `const fn`.
fn starts_constant(scanner: &mut Scanner<'_>, before: Token) -> bool {
    if matches!(before, Token::Punct(b'<' | b',' | b'*' | b'(' | b'\'')) {
        return false;
    }
    let start = scanner.at;
    let mut is_constant = false;
    while let Some((Token::Word, from)) = scanner.peek() {
        let name = word_at(scanner.text, from);
        if matches!(name, "fn" | "unsafe" | "async" | "extern") {
            break;
        }
        scanner.at = from + name.len();
        if name != "mut" {
            is_constant = matches!(scanner.peek(), Some((Token::Punct(b':'), _)));
            break;
        }
    }
    scanner.at = start;
    is_constant
}

/// Leaves the body of a `macro_rules!` item out, unless it puts a `cfg` on what
/// it is given, and notes the functions it writes.
fn read_macro(scanner: &mut Scanner<'_>, start: usize, scanned: &mut ScannedSource) {
    scanner.at += 1;
    let mut name_end = scanner.at;
    while let Some(token) = scanner.next() {
        if token == Token::Word {
            name_end = scanner.at;
        }
        if let Token::Punct(open @ (b'{' | b'(' | b'[')) = token {
            let body = scanner.at;
            scanner.skip_group();
            if open != b'{'
                && let Some((Token::Punct(b';'), from)) = scanner.peek()
            {
                scanner.at = from + 1;
            }
            let end = scanner.at;
            let mut inside = Scanner {
                text: &scanner.text[..end],
                bytes: &scanner.bytes[..end],
                at: body,
            };
            loop {
                let from = inside.at;
                let Some(token) = inside.next() else {
                    break;
                };
                let word = &inside.text[from..inside.at];
                if token == Token::Word
                    && matches!(word, "fn" | "for")
                    && let Some((Token::Word, from)) = inside.peek()
                {
                    let name = word_at(inside.text, from).to_string();
                    if word == "fn" {
                        scanned.functions.insert(name.clone());
                    }
                    scanned.generated.insert(name);
                }
            }
            if scanner.text[body..end].contains("cfg(") {
                scanned.text.push_str(&scanner.text[start..end]);
            } else {
                scanned.text.push_str(&scanner.text[start..name_end]);
                scanned.text.push_str(" {}");
            }
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_arguments_of_an_alias_are_left_out() {
        let scanned = scan_source(
            "type A = a<b<c<d<e<f<g<h<i>, fn() -> j>, [k; 2]>>>>>>; type B<T> = Vec<T>; fn c() {}",
        );
        assert_eq!(
            scanned.text,
            "type A = a<b<c<d<e<f<g<_>, [k; 2]>>>>>>; type B<T> = Vec<T>; fn c() {}"
        );
    }

    #[test]
    fn a_long_text_is_cut_between_items() {
        let item = "#[cfg(unix)] mod a { use b::{c, d}; struct E {} fn f() { ; } }\n\
                    use g::{h, i}; #[cfg(unix)] #[path = \"x.rs\"] mod j;\n";
        let text = item.repeat(2000);
        let scanned = scan_source(&text);
        let pieces = scanned.pieces();
        assert!(pieces.len() > 3, "{} pieces", pieces.len());
        assert_eq!(pieces.concat(), scanned.text);
        let mut modules = 0;
        for piece in pieces {
            for item in syn::parse_file(piece).expect("whole items").items {
                if let syn::Item::Mod(module) = item {
                    modules += 1;
                    let inline = module.content.is_some();
                    assert_eq!(module.attrs.len(), if inline { 1 } else { 2 });
                }
            }
        }
        assert_eq!(modules, 4000);
    }

    #[test]
    fn bodies_comments_and_values_are_left_out() {
        let scanned = scan_source(
            "//! docs\n#[inline] #[cfg(unix)] pub const fn a<'a>(x: &'a [u8; 2]) -> char { if x { '}' } else { '\\'' } }\n\
             /* { /* nested */ */ const T: [&str; 2] = [r#\"\"}\"#, \"\\\"}\"];\n\
             struct S<const N: usize>(*const u8);\n\
             trait R { const K: u8; fn b(&self) -> Option<fn(u8) -> u8>; }\n\
             macro_rules! m { ($n:ident) => { fn made() {} fn $n() {} } }\nfn c() {}",
        );
        let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(
            words(&scanned.text),
            "#[cfg(unix)] pub const fn a<'a>(x: &'a [u8; 2]) -> char {} \
             const T: [&str; 2] = 0; struct S<const N: usize>(*const u8); \
             trait R { const K: u8; fn b(&self) -> Option<fn(u8) -> u8>; } macro_rules! m {} fn c() {}"
        );
        assert!(syn::parse_file(&scanned.text).is_ok());
        assert!(scanned.generated.contains("made") && scanned.functions.contains("b"));
    }
}
