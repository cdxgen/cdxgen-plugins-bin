package demo.sub;

public abstract class Base<T> { protected final T value; protected Base(T value) { this.value = value; built(); } private void built() {} public final String run() { return pre() + step(value) + post(); } protected String pre() { return "<"; } protected abstract String step(T t); String post() { return hiddenPost(); } private String hiddenPost() { return ">"; } protected static String helper() { return helped(); } private static String helped() { return "h"; } public class Part { public String part() { return parted(); } } protected String parted() { return "part"; } }
