//! Property tests for macro matching and transcription.

use proc_macro2::TokenStream;
use proptest::prelude::*;

use super::scope::parse_rules;
use super::{MAX_EXPANSION_TOKENS, MAX_MATCH_STEPS, MacroDefinition, expand_with_budget};

fn definition(matcher: &str, transcriber: &str) -> Option<MacroDefinition> {
    let source = format!("macro_rules! m {{ {matcher} => {{ {transcriber} }} }}");
    let item: syn::ItemMacro = syn::parse_str(&source).ok()?;
    let rules = parse_rules(&item.mac.tokens)?;
    Some(MacroDefinition {
        name: "m".to_string(),
        module_path: Vec::new(),
        file_path: "src/lib.rs".to_string(),
        line: 1,
        column: 0,
        exported: false,
        edition_2021: true,
        block: None,
        rules,
    })
}

fn tokens(source: &str) -> Option<TokenStream> {
    source.parse().ok()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn random_macro_rules_match_and_transcribe_without_panicking(
        template in 0usize..6,
        extra in prop::collection::vec(
            prop::sample::select(vec!["x", "y", "1", "\"s\"", "+", "-", "=>", ",", "(1)", "{x}"]),
            0..6,
        ),
        invocation in prop::collection::vec(
            prop::sample::select(vec!["x", "y", "1", "\"s\"", "+", "-", "=>", ",", "(1)", "{x}"]),
            0..10,
        ),
    ) {
        let extra = extra.join(" ");
        let (matcher, transcriber) = match template {
            0 => ("($a:tt)".to_string(), format!("$a {extra}")),
            1 => ("($a:tt, $b:tt)".to_string(), format!("$a $b {extra}")),
            2 => ("($($a:tt)*)".to_string(), format!("$($a)* {extra}")),
            3 => ("($a:ident)".to_string(), format!("$a {extra}")),
            4 => ("()".to_string(), extra.clone()),
            _ => ("($a:expr)".to_string(), format!("$a {extra}")),
        };
        let def = definition(&matcher, &transcriber).expect("generated rule parses");
        let input = tokens(&invocation.join(" ")).expect("generated invocation lexes");
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            expand_with_budget(&def, "krate", input.clone(), "1", MAX_MATCH_STEPS)
        }));
        prop_assert!(first.is_ok(), "expansion panicked for {matcher} / {transcriber}");
        let first = first.unwrap();
        let second = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            expand_with_budget(&def, "krate", input, "1", MAX_MATCH_STEPS)
        }))
        .expect("second expansion must not panic");
        match (first, second) {
            (Ok(left), Ok(right)) => {
                prop_assert_eq!(left.tokens.to_string(), right.tokens.to_string());
                prop_assert_eq!(left.renamed, right.renamed);
                prop_assert_eq!(left.steps, right.steps);
                prop_assert!(left.tokens.into_iter().count() <= MAX_EXPANSION_TOKENS);
            }
            (Err(left), Err(right)) => prop_assert_eq!(left, right),
            _ => prop_assert!(false, "expansion was not deterministic"),
        }
    }
}

#[test]
fn malformed_rules_are_rejected_without_panicking() {
    let result = std::panic::catch_unwind(|| definition("($a:tt", "x"));
    assert!(result.is_ok(), "parsing a malformed rule must not panic");
    assert!(result.unwrap().is_none(), "a malformed rule is rejected");

    let def = definition("($a:tt)", "$missing").expect("rule parses");
    let input = tokens("x").expect("lexes");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        expand_with_budget(&def, "krate", input, "1", MAX_MATCH_STEPS)
    }))
    .expect("unknown metavariables must not panic");
    assert!(result.is_ok());
}

#[test]
fn comma_separated_rule_shapes_expand() {
    let def = definition("($a:tt, $b:tt)", "$a $b").expect("rule parses");
    let input = tokens("x, y").expect("lexes");
    let result = expand_with_budget(&def, "krate", input, "1", MAX_MATCH_STEPS)
        .expect("comma-separated invocation matches");
    assert!(result.tokens.to_string().contains('x'));
    assert!(result.tokens.to_string().contains('y'));
}
