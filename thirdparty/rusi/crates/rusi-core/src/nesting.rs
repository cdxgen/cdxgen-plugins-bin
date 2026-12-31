//! How deep the parts of a source file are inside each other.
//!
//! `syn` parses code recursively, and rusi reads what it parsed in the same way,
//! so code that is nested deeper than the stack allows would end the process.
//! The depth is estimated from the tokens before the parse, and code above the
//! limit is not read. The estimate is never lower than the real depth.

use proc_macro2::{Delimiter, TokenStream, TokenTree};

use crate::analysis_stack_size;
use crate::source_scan::{Scanner, Token};

/// The levels of a group in parentheses, brackets, braces or angles. The parser
/// needs more of the stack for it than for an operator or a call of a chain.
const GROUP: usize = 4;

/// The part of the stack that is there for one level. Code without
/// optimizations needs more.
const BYTES_PER_LEVEL: usize = if cfg!(debug_assertions) {
    24 * 1024
} else {
    4 * 1024
};

/// Words that an expression can come after, so that a chain of them nests.
const PREFIXES: &[&str] = &["break", "for", "if", "match", "return", "while", "yield"];

/// The depth of the tokens so far.
#[derive(Default)]
struct Nesting {
    /// The levels in each open group before the next group in it.
    groups: Vec<Level>,
    here: Level,
    around: usize,
    deepest: usize,
}

/// What nests in one group since the last token that ends an expression.
#[derive(Default, Clone, Copy)]
struct Level {
    levels: usize,
    /// The `<` without a `>`, whose arguments a comma does not end.
    open_angles: usize,
    /// Whether a `|` was not followed by another one, as in the parameters of a
    /// closure.
    in_bars: bool,
    /// The last token, if it is a mark.
    last: u8,
    is_after_block: bool,
}

impl Nesting {
    fn open(&mut self) {
        // One more call or index of the same value, as in `a[0][1]`.
        if self.here.last == b')' {
            self.here.levels += 1;
        }
        self.around += self.here.levels + GROUP;
        self.groups.push(std::mem::take(&mut self.here));
        self.note();
    }

    fn close(&mut self, is_block: bool) {
        self.here = self.groups.pop().unwrap_or_default();
        self.around = self.around.saturating_sub(self.here.levels + GROUP);
        self.here.last = if is_block { 0 } else { b')' };
        self.here.is_after_block = is_block;
    }

    fn word(&mut self, word: &str) {
        // A statement or an item ends with its block.
        if self.here.is_after_block && !matches!(word, "else" | "as") {
            self.here = Level::default();
        }
        self.here.last = 0;
        self.here.is_after_block = false;
        if PREFIXES.contains(&word) {
            self.add(2);
        } else if word == "as" {
            self.add(1);
        }
    }

    fn mark(&mut self, mark: u8) {
        let last = std::mem::replace(&mut self.here.last, mark);
        let is_after_block = std::mem::take(&mut self.here.is_after_block);
        match mark {
            b';' => self.here = Level::default(),
            b'#' if is_after_block => self.here = Level::default(),
            b',' if !self.here.in_bars => self.here.levels = self.here.open_angles * GROUP,
            // The body of a `match` arm.
            b'>' if last == b'=' => self.here = Level::default(),
            // What a function returns.
            b'>' if last == b'-' => self.add(GROUP),
            b'>' => {
                self.here.open_angles = self.here.open_angles.saturating_sub(1);
            }
            b',' | b':' | b'#' | b'$' | b'\'' => {}
            b'<' => {
                self.here.open_angles += 1;
                self.add(GROUP);
            }
            b'|' => {
                self.here.in_bars = !self.here.in_bars;
                self.add(2);
            }
            b'&' => self.add(2),
            _ => self.add(1),
        }
    }

    fn add(&mut self, levels: usize) {
        self.here.levels += levels;
        self.note();
    }

    fn note(&mut self) {
        self.deepest = self.deepest.max(self.around + self.here.levels);
    }

    fn tokens(&mut self, tokens: TokenStream) {
        let mut open = vec![(tokens.into_iter(), Delimiter::None)];
        while let Some((tokens, delimiter)) = open.last_mut() {
            match tokens.next() {
                Some(TokenTree::Group(group)) => {
                    self.open();
                    open.push((group.stream().into_iter(), group.delimiter()));
                }
                Some(TokenTree::Ident(ident)) => self.word(&ident.to_string()),
                Some(TokenTree::Punct(punct)) => {
                    self.mark(u8::try_from(punct.as_char()).unwrap_or(b'#'));
                }
                Some(TokenTree::Literal(_)) => self.word(""),
                None => {
                    let is_block = *delimiter == Delimiter::Brace;
                    open.pop();
                    if !open.is_empty() {
                        self.close(is_block);
                    }
                }
            }
        }
    }

    fn text(&mut self, text: &str) {
        let mut scanner = Scanner::new(text);
        let mut start = 0;
        while let Some(token) = scanner.next() {
            match token {
                Token::Space => {}
                Token::Word => self.word(&text[start..scanner.at()]),
                Token::Literal => self.word(""),
                Token::Punct(b'(' | b'[' | b'{') => self.open(),
                Token::Punct(mark @ (b')' | b']' | b'}')) => self.close(mark == b'}'),
                Token::Punct(mark) => self.mark(mark),
            }
            start = scanner.at();
        }
    }
}

fn limit() -> usize {
    analysis_stack_size() / BYTES_PER_LEVEL
}

/// Whether the source text is nested deeper than rusi can read.
pub(crate) fn is_too_deep(text: &str) -> bool {
    let mut nesting = Nesting::default();
    nesting.text(text);
    nesting.deepest > limit()
}

/// Whether the tokens that a macro wrote are nested deeper than rusi can read.
pub(crate) fn are_too_deep(tokens: &TokenStream) -> bool {
    let mut nesting = Nesting::default();
    nesting.tokens(tokens.clone());
    nesting.deepest > limit()
}

/// Parses a source file that is not nested too deeply.
pub(crate) fn parse_file(text: &str) -> Result<syn::File, &'static str> {
    if is_too_deep(text) {
        return Err("the code is nested too deeply");
    }
    syn::parse_file(text).map_err(|_| "the code is not valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn depth(text: &str) -> usize {
        let mut nesting = Nesting::default();
        nesting.text(text);
        let of_text = nesting.deepest;
        let mut nesting = Nesting::default();
        nesting.tokens(text.parse().expect("tokens"));
        assert_eq!(nesting.deepest, of_text, "{text}");
        of_text
    }

    #[test]
    fn code_beside_other_code_is_not_nested() {
        for repeated in [
            "a + b; ",
            "|a, b| a + b, ",
            "Vec<u8>, ",
            "if a & b { c() } ",
            "fn f(a: &u8) -> Vec<u8> { a.b(c)?.d[0] } ",
            "#[a(b = 1)] mod x { struct S; } ",
            "Some(a) | None => { b } ",
            "'a' | 'b' => c, ",
            "m! { a } ",
        ] {
            let twice = depth(&repeated.repeat(3));
            assert_eq!(depth(&repeated.repeat(100)), twice, "{repeated}");
        }
    }

    #[test]
    fn code_inside_of_other_code_is_nested() {
        for (open, close) in [
            ("(", ")"),
            ("{", "}"),
            ("f(a, ", ")"),
            ("!", ""),
            ("& ", ""),
            ("a + ", ""),
            ("a = ", ""),
            ("|a, b| ", ""),
            ("V<u8, ", ">"),
            ("fn(u8) -> ", ""),
            ("return ", ""),
            ("if a {} else ", ""),
            ("if ", "{}"),
            ("", ".a()"),
            ("", ".a"),
            ("", "()"),
            ("", "[0]"),
            ("", "?"),
            ("", " as u8"),
        ] {
            let nested = |count| depth(&format!("{}a{}", open.repeat(count), close.repeat(count)));
            assert!(nested(300) >= nested(100) + 200, "{open}{close}");
        }
    }
}
