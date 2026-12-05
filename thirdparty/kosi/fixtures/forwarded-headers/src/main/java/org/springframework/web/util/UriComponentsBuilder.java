// The accessor has no body, so it stays opaque to the analysis, as it is at
// runtime. A fabricated body would be read as truth and would override the
// pack's source model at every call site.
package org.springframework.web.util;

public abstract class UriComponentsBuilder {
    public abstract String toUriString();
}
