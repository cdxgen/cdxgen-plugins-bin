use super::bare_type_token;

#[test]
fn plain_paths_reduce_to_the_last_segment() {
    assert_eq!(bare_type_token("Client").as_deref(), Some("Client"));
    assert_eq!(bare_type_token("db::Client").as_deref(), Some("Client"));
}

#[test]
fn references_and_mut_are_stripped() {
    assert_eq!(bare_type_token("&Client").as_deref(), Some("Client"));
    assert_eq!(bare_type_token("&mut Client").as_deref(), Some("Client"));
    // The token stream renders types with spaces around punctuation.
    assert_eq!(
        bare_type_token("& mut db :: Client").as_deref(),
        Some("Client")
    );
}

#[test]
fn deref_transparent_wrappers_are_peeled() {
    // Previously these produced a concatenated nonsense token like
    // `ArcClient`, which matched no impl at all.
    assert_eq!(bare_type_token("Arc<Client>").as_deref(), Some("Client"));
    assert_eq!(
        bare_type_token("Box<db::Client>").as_deref(),
        Some("Client")
    );
    // `Arc` is peeled, `Mutex` is not: `arc_mutex.lock()` is
    // `Mutex::lock`, not a method of the guarded type.
    assert_eq!(
        bare_type_token("&mut Arc<Mutex<Client>>").as_deref(),
        Some("Mutex")
    );
    assert_eq!(
        bare_type_token("Pin<Box<Client>>").as_deref(),
        Some("Client")
    );
    // `Cow<'a, T>`: the pointee is the last non-lifetime argument.
    assert_eq!(
        bare_type_token("Cow<'a, Client>").as_deref(),
        Some("Client")
    );
}

#[test]
fn containers_with_their_own_methods_are_not_peeled() {
    // `vec.push(..)` is `Vec::push`, not a method of the element type.
    assert_eq!(bare_type_token("Vec<Client>").as_deref(), Some("Vec"));
    assert_eq!(bare_type_token("Option<Client>").as_deref(), Some("Option"));
    assert_eq!(
        bare_type_token("HashMap<String, Client>").as_deref(),
        Some("HashMap")
    );
}

#[test]
fn generic_types_keep_their_head() {
    assert_eq!(bare_type_token("Sink<String>").as_deref(), Some("Sink"));
    assert_eq!(bare_type_token("Wrapper<'a>").as_deref(), Some("Wrapper"));
}

#[test]
fn primitives_and_non_types_are_rejected() {
    assert_eq!(bare_type_token("u32"), None);
    assert_eq!(bare_type_token("bool"), None);
    assert_eq!(bare_type_token(""), None);
    assert_eq!(bare_type_token("&str"), None);
}

#[test]
fn trait_objects_reduce_to_the_trait() {
    assert_eq!(bare_type_token("&dyn Store").as_deref(), Some("Store"));
    assert_eq!(bare_type_token("impl Store").as_deref(), Some("Store"));
}

#[test]
fn trait_object_bounds_after_plus_do_not_stop_the_reduction() {
    // The vtable belongs to the principal trait; auto-trait bounds add no
    // entries, so `dyn Error + Send + Sync` dispatches like `dyn Error`.
    assert_eq!(
        bare_type_token("&dyn Store + Send + Sync").as_deref(),
        Some("Store")
    );
    // The common error-plumbing spelling, wrapped and qualified.
    assert_eq!(
        bare_type_token("Box<dyn std::error::Error + Send + Sync>").as_deref(),
        Some("Error")
    );
    // Parenthesized trait objects — the token stream's rendering of
    // `&(dyn Store + Send)`.
    assert_eq!(
        bare_type_token("& (dyn Store + Send + Sync)").as_deref(),
        Some("Store")
    );
    // A lifetime bound is dropped the same way.
    assert_eq!(
        bare_type_token("Box<dyn Store + 'static>").as_deref(),
        Some("Store")
    );
    // A `+` nested inside generic arguments is not top level: the wrapper
    // peels to the inner object, whose own principal trait is the answer.
    assert_eq!(
        bare_type_token("Arc<(dyn Auditor + Send) + Send + Sync>").as_deref(),
        Some("Auditor")
    );
}
