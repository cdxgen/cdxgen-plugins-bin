// Java as Spring declares it: the factories are static methods of the class,
// so the callee is ServletUriComponentsBuilder.fromCurrentRequest. The pack
// births the source at the call site, so a matched call never reads the
// factory body and the class stays abstract.
package org.springframework.web.servlet.support;

import org.springframework.web.util.UriComponentsBuilder;

public abstract class ServletUriComponentsBuilder extends UriComponentsBuilder {
    public static ServletUriComponentsBuilder fromCurrentContextPath() { return null; }
    public static ServletUriComponentsBuilder fromCurrentRequest() { return null; }
    public static ServletUriComponentsBuilder fromCurrentRequestUri() { return null; }
    public static ServletUriComponentsBuilder fromCurrentServletPath() { return null; }
}
