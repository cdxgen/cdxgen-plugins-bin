//! Cuts a source file of a dependency down to what its items declare.
//!
//! Only the signatures of a dependency are needed to know the type of an
//! expression, but most of a source file is comments and function bodies.
//! Leaving them out before the file is parsed makes the parse several times
//! faster. The result is still Rust: a body becomes `{}` and the value of a
//! constant becomes `0`.

use crate::item_model::PLAIN_ATTRIBUTES;
use crate::{HashMap, HashSet};

/// Attributes that say whether, where or as what an item exists.
const KEPT_ATTRIBUTES: &[&str] = &[
    "cfg",
    "cfg_attr",
    "derive",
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
    /// The functions that an `impl` block inside of a body writes, and the types
    /// it is for.
    pub(crate) generated: HashSet<String>,
    /// What each `macro_rules!` item writes, by its name.
    pub(crate) macros: HashMap<String, HashSet<String>>,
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
pub(crate) enum Token {
    /// White space or a comment.
    Space,
    Word,
    /// A string, a character, a lifetime or a number.
    Literal,
    Punct(u8),
}

pub(crate) struct Scanner<'t> {
    text: &'t str,
    bytes: &'t [u8],
    at: usize,
}

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

impl<'t> Scanner<'t> {
    pub(crate) fn new(text: &'t str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            at: 0,
        }
    }

    /// Where the next token starts.
    pub(crate) fn at(&self) -> usize {
        self.at
    }

    fn byte(&self, offset: usize) -> u8 {
        self.bytes.get(self.at + offset).copied().unwrap_or(0)
    }

    /// Moves past the next token, and never past the end of the text.
    pub(crate) fn next(&mut self) -> Option<Token> {
        let token = self.read_token();
        // An escape or a quote that the text ends in counts as whole.
        self.at = self.at.min(self.bytes.len());
        token
    }

    fn read_token(&mut self) -> Option<Token> {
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
    let mut scanner = Scanner::new(text);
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
                    } else if inner == 0
                        && matches!(before, Token::Punct(b';' | b'}' | b'{'))
                        && !name.is_empty()
                        && !PLAIN_ATTRIBUTES.contains(&name)
                    {
                        // A macro on an item, which may add to it.
                        scanned.text.push_str("#[");
                        scanned.text.push_str(name);
                        scanned.text.push(']');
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
                    let body = scanner.at;
                    scanner.skip_group();
                    note_blocks(&text[body..scanner.at], &mut scanned);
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
                    let value = scanner.at;
                    scanner.skip_to_semicolon();
                    note_blocks(&text[value..scanner.at], &mut scanned);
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

/// Notes the functions of the `impl` blocks in a body that is left out, as in
/// `const _: () = { impl A { fn b() {} } };`.
fn note_blocks(body: &str, scanned: &mut ScannedSource) {
    if body.contains("impl") {
        note_names(body, &mut scanned.functions, &mut scanned.generated);
    }
}

/// What stands for a function whose name a macro puts together, as in
/// `fn [<get_ $name>]()`.
pub(crate) const COMPUTED_NAME: &str = "fn[]";

/// What stands for a `let` whose pattern a macro is given.
pub(crate) const GIVEN_PATTERN: &str = "let$";

/// What a macro writes, as far as its text tells: the names after `fn`, those
/// between `impl` and its block, and the macros it invokes, each with a `!`.
pub(crate) fn names_in_macro(text: &str) -> HashSet<String> {
    let mut names = HashSet::default();
    note_names(text, &mut HashSet::default(), &mut names);
    names
}

/// Notes the functions of a text. `names` gets what the text writes, without the
/// functions of traits, as these are found by the name of the trait.
fn note_names(text: &str, functions: &mut HashSet<String>, names: &mut HashSet<String>) {
    let mut scanner = Scanner::new(text);
    let mut in_impl = false;
    let mut has_trait = false;
    let mut depth = 0usize;
    // The depth outside of the `impl` block of a trait.
    let mut around_trait = None;
    let mut in_pattern = false;
    loop {
        let from = scanner.at;
        let Some(token) = scanner.next() else {
            return;
        };
        let word = &text[from..scanner.at];
        match token {
            Token::Word if word == "impl" => in_impl = true,
            Token::Word if word == "fn" => {
                if let Some((Token::Word, from)) = scanner.peek() {
                    let name = word_at(text, from).to_string();
                    if around_trait.is_none() {
                        names.insert(name.clone());
                    }
                    functions.insert(name);
                } else if let Some((Token::Punct(b'['), _)) = scanner.peek() {
                    names.insert(COMPUTED_NAME.to_string());
                }
            }
            Token::Word if in_impl => {
                // `for<'a>` belongs to a bound.
                has_trait |=
                    word == "for" && !matches!(scanner.peek(), Some((Token::Punct(b'<'), _)));
                names.insert(word.to_string());
            }
            Token::Word if word == "let" => in_pattern = true,
            Token::Word if !BEFORE_NOT.contains(&word) && invokes_macro(&mut scanner) => {
                names.insert(format!("{word}!"));
            }
            Token::Punct(b'$') if in_pattern => {
                names.insert(GIVEN_PATTERN.to_string());
            }
            Token::Punct(b'=') => in_pattern = false,
            Token::Punct(b'{') => {
                in_pattern = false;
                if in_impl && has_trait && around_trait.is_none() {
                    around_trait = Some(depth);
                }
                depth += 1;
                in_impl = false;
                has_trait = false;
            }
            Token::Punct(b'}') => {
                depth = depth.saturating_sub(1);
                if around_trait.is_some_and(|around| depth <= around) {
                    around_trait = None;
                }
            }
            Token::Punct(b';') => {
                in_pattern = false;
                in_impl = false;
                has_trait = false;
            }
            _ => {}
        }
    }
}

/// Words that a negation can follow, as in `if !(a)`.
const BEFORE_NOT: &[&str] = &["break", "if", "in", "match", "return", "while"];

/// Whether the word that was read is the name of an invoked macro.
fn invokes_macro(scanner: &mut Scanner<'_>) -> bool {
    let Some((Token::Punct(b'!'), mark)) = scanner.peek() else {
        return false;
    };
    let start = std::mem::replace(&mut scanner.at, mark + 1);
    let next = scanner.peek();
    scanner.at = start;
    matches!(next, Some((Token::Punct(b'(' | b'[' | b'{'), _)))
}

/// Leaves the body of a `macro_rules!` item out, unless it puts a `cfg` on what
/// it is given, and notes the functions it writes.
fn read_macro(scanner: &mut Scanner<'_>, start: usize, scanned: &mut ScannedSource) {
    scanner.at += 1;
    let mut name_end = scanner.at;
    let mut name = "";
    loop {
        let from = scanner.at;
        let Some(token) = scanner.next() else {
            return;
        };
        if token == Token::Word {
            name_end = scanner.at;
            name = &scanner.text[from..name_end];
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
            let names = scanned.macros.entry(name.to_string()).or_default();
            note_names(&scanner.text[body..end], &mut scanned.functions, names);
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
        assert!(scanned.macros["m"].contains("made"));
        assert!(scanned.functions.contains("made") && scanned.functions.contains("b"));
    }

    /// What a scan of any text has to hold: it ends, and its pieces are the
    /// whole result.
    fn check_scan(text: &str) {
        let scanned = scan_source(text);
        assert_eq!(scanned.pieces().concat(), scanned.text);
    }

    #[test]
    fn a_text_that_ends_anywhere_is_scanned() {
        let sources = [
            "fn a(x: &'a u8) -> char { '\\'' } const B: char = '\\u{1F600}'; static C: &str = \"\\\"é\";",
            "macro_rules! m { ($x:ident) => { fn $x() { '\\é' } #[cfg(unix)] impl A for B {} } }",
            "#![allow(x)] #[path = \"é.rs\"] mod r#type; type T<'a> = V<V<V<V<V<V<V<V<é>>>>>>>>; /* /* é */ */ // é",
            "const _: () = { impl A { pub fn b() { r##\"\"#\"## } } }; b'\\'' br#\"é\"# c\"\\\" 'é' '\\",
            "#!/usr/bin/env é\nuse a::{b, c}; static mut D: [u8; 2] = [b'a', b'\\n']; r#\"",
        ];
        for source in sources {
            for (end, _) in source.char_indices() {
                check_scan(&source[..end]);
            }
            for (start, _) in source.char_indices() {
                check_scan(&source[start..]);
            }
            check_scan(source);
        }
    }

    #[test]
    fn a_text_of_random_parts_is_scanned() {
        let parts = [
            "'",
            "\\",
            "\"",
            "r",
            "b",
            "#",
            "!",
            "é",
            "\u{1F600}",
            "/*",
            "*/",
            "//",
            "\n",
            "{",
            "}",
            "(",
            ")",
            "[",
            "]",
            "<",
            ">",
            ";",
            "=",
            "->",
            " fn ",
            " const ",
            " type ",
            " impl ",
            " for ",
            "macro_rules!",
            " a",
            ":",
            "\0",
            " cfg(",
            "static ",
            ",",
        ];
        // A fixed generator, so that a failure can be repeated.
        let mut state = 1u64;
        let mut random = move |below: usize| {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize % below
        };
        for _ in 0..20_000 {
            let length = random(24);
            let text: String = (0..length).map(|_| parts[random(parts.len())]).collect();
            check_scan(&text);
            let bytes: Vec<u8> = (0..length).map(|_| random(256) as u8).collect();
            check_scan(&String::from_utf8_lossy(&bytes));
        }
    }
}
