package demo;
import java.util.function.*;
class J {
  static int viaRef(Shape<String> s) { ToIntFunction<String> f = s::area; IntSupplier g = s::base; Function<Shape<String>, String> h = Shape::getTag; h.apply(s); return f.applyAsInt("k") + g.getAsInt(); }
  static int meters(Shape<Integer> m) { return m.area(2); }
}
