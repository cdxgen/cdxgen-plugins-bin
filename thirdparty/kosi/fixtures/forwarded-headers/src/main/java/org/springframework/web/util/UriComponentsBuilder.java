package org.springframework.web.util;

// A framework DECLARATION, not an implementation. The real body derives the
// string from request state the stub does not model, and a fabricated body
// is now READ as truth: a computed summary outranks the unknown-call
// passthrough, so `return ""` here would refute the pack's source model at
// every call site that flows through it. Declared without a body, the
// method stays opaque, which is how the runtime behaves for this fixture.
public abstract class UriComponentsBuilder {
    public abstract String toUriString();
}
