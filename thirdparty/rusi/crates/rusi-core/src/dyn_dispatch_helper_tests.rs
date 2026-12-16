use super::*;

#[test]
fn top_level_plus_ignores_nested_bounds() {
    assert_eq!(top_level_plus("Store + Send"), Some(6));
    assert_eq!(top_level_plus("Store"), None);
    // The `+` sits inside the wrapper's arguments, not at top level.
    assert_eq!(top_level_plus("Box < dyn Error + Send >"), None);
    assert_eq!(top_level_plus("Fn() -> Box<dyn E + Send>"), None);
}

#[test]
fn matched_parens_strip_only_balanced_pairs() {
    assert_eq!(
        strip_matched_parens("(dyn Store + Send)"),
        Some("dyn Store + Send")
    );
    assert_eq!(strip_matched_parens("(a) + (b)"), None);
    assert_eq!(strip_matched_parens("Store"), None);
}

#[test]
fn container_elements_reduce_to_the_dispatching_type() {
    assert_eq!(
        container_element_type_of("Vec<Box<dyn Store>>").as_deref(),
        Some("Store")
    );
    // Token-stream spacing.
    assert_eq!(
        container_element_type_of("Vec < Box < dyn Store > >").as_deref(),
        Some("Store")
    );
    // A map's element is its value.
    assert_eq!(
        container_element_type_of("HashMap<String, Box<dyn Handler>>").as_deref(),
        Some("Handler")
    );
    assert_eq!(
        container_element_type_of("std::collections::HashMap<String, Box<dyn Handler>>").as_deref(),
        Some("Handler")
    );
    // Slices and arrays.
    assert_eq!(
        container_element_type_of("&[Box<dyn Store>]").as_deref(),
        Some("Store")
    );
    assert_eq!(
        container_element_type_of("[Handler; 3]").as_deref(),
        Some("Handler")
    );
    // Pairs: the value half dispatches.
    assert_eq!(
        container_element_type_of("Vec<(String, Box<dyn Handler>)>").as_deref(),
        Some("Handler")
    );
    // Plain elements pass through.
    assert_eq!(
        container_element_type_of("Vec<Client>").as_deref(),
        Some("Client")
    );
    // A bare type has no statically visible element.
    assert_eq!(container_element_type_of("Grid"), None);
    // A non-container generic owns no dispatchable element.
    assert_eq!(container_element_type_of("PhantomData<Client>"), None);
}

#[test]
fn for_loop_iterables_reduce_to_dotted_paths() {
    let parse = |text: &str| syn::parse_str::<syn::Expr>(text).unwrap();
    assert_eq!(
        for_loop_iterable_path(&parse("&self.handlers")).as_deref(),
        Some("self.handlers")
    );
    assert_eq!(
        for_loop_iterable_path(&parse("shapes")).as_deref(),
        Some("shapes")
    );
    assert_eq!(
        for_loop_iterable_path(&parse("batch.iter()")).as_deref(),
        Some("batch")
    );
    assert_eq!(
        for_loop_iterable_path(&parse("&self.handlers.into_iter()")).as_deref(),
        Some("self.handlers")
    );
    // Iterator adaptors change the element: no path, no binding.
    assert_eq!(for_loop_iterable_path(&parse("xs.map(f)")), None);
    assert_eq!(for_loop_iterable_path(&parse("0..n")), None);
}

#[test]
fn loop_patterns_name_the_dispatching_variable() {
    let parse = |text: &str| {
        let block = syn::parse_str::<syn::Block>(&format!("{{ let {text} = (); }}")).unwrap();
        match &block.stmts[0] {
            syn::Stmt::Local(local) => local.pat.clone(),
            other => unreachable!("expected a local, got {other:?}"),
        }
    };
    assert_eq!(
        loop_pattern_ident(&parse("handler")).as_deref(),
        Some("handler")
    );
    assert_eq!(loop_pattern_ident(&parse("&item")).as_deref(), Some("item"));
    assert_eq!(loop_pattern_ident(&parse("mut h")).as_deref(), Some("h"));
    // A map's tuple pattern binds the value half.
    assert_eq!(
        loop_pattern_ident(&parse("(_name, node)")).as_deref(),
        Some("node")
    );
}

#[test]
fn object_safety_violations_are_detected_per_method() {
    let parse = |text: &str| syn::parse_str::<syn::ItemTrait>(text).unwrap();
    let reasons = non_object_safety_reasons(&parse(
        "trait Plugin { \
                 fn register(&self) -> Self; \
                 fn load<T>(&self, raw: T); \
                 fn consume(self); \
             }",
    ));
    assert_eq!(reasons.len(), 3, "{reasons:?}");

    // `where Self: Sized` excuses the method, as it does for rustc.
    let reasons = non_object_safety_reasons(&parse(
        "trait Mixed { fn sized_only(&self) -> Self where Self: Sized; fn fine(&self); }",
    ));
    assert!(reasons.is_empty(), "{reasons:?}");

    // An object-safe trait stays clean.
    let reasons =
        non_object_safety_reasons(&parse("trait Reporter { fn report(&self, line: String); }"));
    assert!(reasons.is_empty(), "{reasons:?}");

    // `Self::Assoc` is not `Self`: this is `Iterator`, and
    // `dyn Iterator<Item = u32>` exists.
    let reasons = non_object_safety_reasons(&parse(
        "trait Feed { type Item; fn next_item(&mut self) -> Option<Self::Item>; }",
    ));
    assert!(reasons.is_empty(), "{reasons:?}");

    // A type whose name merely contains `Self` is not `Self`.
    let reasons =
        non_object_safety_reasons(&parse("trait Renderer { fn render(&self) -> MySelfish; }"));
    assert!(reasons.is_empty(), "{reasons:?}");

    // But `Self` inside a wrapper still needs a size the caller lacks.
    for output in ["Self", "Box<Self>", "Vec<Self>", "Result<Self, Error>"] {
        let reasons = non_object_safety_reasons(&parse(&format!(
            "trait Dup {{ fn dup(&self) -> {output}; }}"
        )));
        assert_eq!(
            reasons.len(),
            1,
            "`-> {output}` is a violation: {reasons:?}"
        );
    }
}

#[test]
fn returns_self_reads_tokens_not_substrings() {
    assert!(returns_self_type("Self"));
    assert!(returns_self_type("Box < Self >"));
    assert!(returns_self_type("Result < Self , Error >"));
    // Associated items and lookalike names are not `Self`.
    assert!(!returns_self_type("Option < Self :: Item >"));
    assert!(!returns_self_type("Self :: Output"));
    assert!(!returns_self_type("MySelfish"));
    assert!(!returns_self_type("SelfDescribing"));
    assert!(!returns_self_type("String"));
}

#[test]
fn only_dyn_spelled_types_read_as_trait_objects() {
    assert!(type_text_is_trait_object("& dyn Plugin"));
    assert!(type_text_is_trait_object("Box < dyn Error + Send >"));
    // `impl Trait` dispatches statically — it must not read as `dyn`.
    assert!(!type_text_is_trait_object("& impl Plugin"));
    assert!(!type_text_is_trait_object("Client"));
}
