use super::resolve_package_purl;

fn empty_purls() -> crate::HashMap<String, String> {
    crate::HashMap::with_hasher(Default::default())
}

#[test]
fn a_workspace_crate_carries_its_purl() {
    assert_eq!(
        resolve_package_purl("dep_helper_lib::run_command", &empty_purls()),
        "pkg:cargo/dep-helper-lib"
    );
}

#[test]
fn a_standard_library_root_carries_no_purl() {
    assert_eq!(
        resolve_package_purl("std::process::Command::new", &empty_purls()),
        ""
    );
}

#[test]
fn a_bare_standard_library_type_carries_no_purl() {
    // A standard-library type named without its `std::` root is not a
    // crate.
    assert_eq!(
        resolve_package_purl("String::from_utf8_lossy", &empty_purls()),
        ""
    );
    assert_eq!(resolve_package_purl("Vec::push", &empty_purls()), "");
}

#[test]
fn a_qualified_self_is_not_a_crate() {
    // The compiler backend prints a deref through a standard-library type
    // as a qualified self, whose first segment names no crate.
    assert_eq!(
        resolve_package_purl(
            "<std::vec::Vec<u8> as std::ops::Deref>::deref",
            &empty_purls()
        ),
        ""
    );
    assert_eq!(
        resolve_package_purl(
            "<std::string::String as std::ops::Deref>::deref",
            &empty_purls()
        ),
        ""
    );
}

#[test]
fn a_known_purl_wins_over_the_inference() {
    let purls = [(
        "context_impl_tojson".to_string(),
        "pkg:cargo/context-impl-tojson@0.1.0".to_string(),
    )]
    .into_iter()
    .collect();
    assert_eq!(
        resolve_package_purl("context_impl_tojson::ToJson::to_json", &purls),
        "pkg:cargo/context-impl-tojson@0.1.0"
    );
}
