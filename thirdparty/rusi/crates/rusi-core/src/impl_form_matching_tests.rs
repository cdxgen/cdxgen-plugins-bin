use super::name_facts_of;

#[test]
fn an_impl_form_name_declares_the_type_it_implements_for() {
    let name = "context_impl_app::<impl ToJson<ApiCtx> for fakeuuid::Uuid>::to_json";
    let facts = name_facts_of(name);
    assert!(facts.declares_and_ends_with("Uuid", "to_json"));
    assert!(facts.declares_and_ends_with("fakeuuid::Uuid", "to_json"));
    assert!(!facts.declares_and_ends_with("Product", "to_json"));
    assert!(!facts.declares_and_ends_with("Uuid", "pair"));
}

#[test]
fn a_plain_qualified_name_matches_by_segment_as_before() {
    let facts = name_facts_of("context_impl_app::MyUuid::to_json");
    assert!(facts.declares_and_ends_with("MyUuid", "to_json"));
}
