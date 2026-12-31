package demo
// VarBranch
interface IVarBranch { fun decode(): Int; fun next(): IVarBranch = this }
private class JVarBranch : IVarBranch { override fun decode() = 1 }
private class YVarBranch : IVarBranch { override fun decode() = liveVarBranch(); private fun liveVarBranch() = t() }
private fun mkVarBranch(): IVarBranch = YVarBranch()
private fun goVarBranch(b: Boolean) { var c: IVarBranch = JVarBranch(); if (b) c = mkVarBranch(); c.decode() }
// IfExpr
interface IIfExpr { fun decode(): Int; fun next(): IIfExpr = this }
private class JIfExpr : IIfExpr { override fun decode() = 1 }
private class YIfExpr : IIfExpr { override fun decode() = liveIfExpr(); private fun liveIfExpr() = t() }
private fun mkIfExpr(): IIfExpr = YIfExpr()
private fun goIfExpr(b: Boolean) { val c = if (b) mkIfExpr() else JIfExpr(); c.decode() }
// Elvis
interface IElvis { fun decode(): Int; fun next(): IElvis = this }
private class JElvis : IElvis { override fun decode() = 1 }
private class YElvis : IElvis { override fun decode() = liveElvis(); private fun liveElvis() = t() }
private fun mkElvis(): IElvis? = YElvis()
private fun goElvis(b: Boolean) { val c = mkElvis() ?: JElvis(); c.decode() }
// Try
interface ITry { fun decode(): Int; fun next(): ITry = this }
private class JTry : ITry { override fun decode() = 1 }
private class YTry : ITry { override fun decode() = liveTry(); private fun liveTry() = t() }
private fun mkTry(): ITry = YTry()
private fun goTry(b: Boolean) { val c = try { mkTry() } catch (e: Exception) { JTry() }; c.decode() }
// When
interface IWhen { fun decode(): Int; fun next(): IWhen = this }
private class JWhen : IWhen { override fun decode() = 1 }
private class YWhen : IWhen { override fun decode() = liveWhen(); private fun liveWhen() = t() }
private fun mkWhen(): IWhen = YWhen()
private fun goWhen(b: Boolean) { val c = when (b) { true -> mkWhen(); else -> JWhen() }; c.decode() }
// Wrap
interface IWrap { fun decode(): Int; fun next(): IWrap = this }
private class JWrap : IWrap { override fun decode() = 1 }
private class YWrap : IWrap { override fun decode() = liveWrap(); private fun liveWrap() = t() }
private fun IWrap.wrapWrap(): IWrap = YWrap()
private fun goWrap(b: Boolean) { JWrap().wrapWrap().decode() }
// WrapMember
interface IWrapMember { fun decode(): Int; fun next(): IWrapMember = this }
private class JWrapMember : IWrapMember { override fun decode() = 1 }
private class YWrapMember : IWrapMember { override fun decode() = liveWrapMember(); private fun liveWrapMember() = t() }
private fun goWrapMember(b: Boolean) { val c = KWrapMember().next(); c.decode() }
private class KWrapMember : IWrapMember { override fun decode() = 1; override fun next(): IWrapMember = YWrapMember() }
// Chain
interface IChain { fun decode(): Int; fun next(): IChain = this }
private class JChain : IChain { override fun decode() = 1 }
private class YChain : IChain { override fun decode() = liveChain(); private fun liveChain() = t() }
private fun goChain(b: Boolean) { val c: IChain = KChain(); c.next().decode() }
private class KChain : IChain { override fun decode() = 1; override fun next(): IChain = YChain() }
// Captured
interface ICaptured { fun decode(): Int; fun next(): ICaptured = this }
private class JCaptured : ICaptured { override fun decode() = 1 }
private class YCaptured : ICaptured { override fun decode() = liveCaptured(); private fun liveCaptured() = t() }
private fun goCaptured(b: Boolean) { var c: ICaptured = JCaptured(); listOf(1).forEach { c = YCaptured() }; c.decode() }
// CapturedLocalFun
interface ICapturedLocalFun { fun decode(): Int; fun next(): ICapturedLocalFun = this }
private class JCapturedLocalFun : ICapturedLocalFun { override fun decode() = 1 }
private class YCapturedLocalFun : ICapturedLocalFun { override fun decode() = liveCapturedLocalFun(); private fun liveCapturedLocalFun() = t() }
private fun goCapturedLocalFun(b: Boolean) { var c: ICapturedLocalFun = JCapturedLocalFun(); fun set() { c = YCapturedLocalFun() }; set(); c.decode() }
// Loop
interface ILoop { fun decode(): Int; fun next(): ILoop = this }
private class JLoop : ILoop { override fun decode() = 1 }
private class YLoop : ILoop { override fun decode() = liveLoop(); private fun liveLoop() = t() }
private fun goLoop(b: Boolean) { var c: ILoop = KLoop(); for (i in 0..1) { c.decode(); c = c.next() } }
private class KLoop : ILoop { override fun decode() = 1; override fun next(): ILoop = YLoop() }
// Let
interface ILet { fun decode(): Int; fun next(): ILet = this }
private class JLet : ILet { override fun decode() = 1 }
private class YLet : ILet { override fun decode() = liveLet(); private fun liveLet() = t() }
private fun goLet(b: Boolean) { JLet().let { mkLet() }.decode() }
private fun mkLet(): ILet = YLet()
// With
interface IWith { fun decode(): Int; fun next(): IWith = this }
private class JWith : IWith { override fun decode() = 1 }
private class YWith : IWith { override fun decode() = liveWith(); private fun liveWith() = t() }
private fun goWith(b: Boolean) { with(JWith()) { mkWith() }.decode() }
private fun mkWith(): IWith = YWith()
// Param
interface IParam { fun decode(): Int; fun next(): IParam = this }
private class JParam : IParam { override fun decode() = 1 }
private class YParam : IParam { override fun decode() = liveParam(); private fun liveParam() = t() }
private fun goParam(b: Boolean) { useParam(YParam()) }
private fun useParam(p: IParam = JParam()) { p.decode() }
// ParamNull
interface IParamNull { fun decode(): Int; fun next(): IParamNull = this }
private class JParamNull : IParamNull { override fun decode() = 1 }
private class YParamNull : IParamNull { override fun decode() = liveParamNull(); private fun liveParamNull() = t() }
private fun goParamNull(b: Boolean) { useParamNull(YParamNull()) }
private fun useParamNull(p: IParamNull?) { val c = p ?: JParamNull(); c.decode() }
// ListGet
interface IListGet { fun decode(): Int; fun next(): IListGet = this }
private class JListGet : IListGet { override fun decode() = 1 }
private class YListGet : IListGet { override fun decode() = liveListGet(); private fun liveListGet() = t() }
private fun goListGet(b: Boolean) { val l = mutableListOf<IListGet>(JListGet()); l.add(mkListGet()); l[1].decode(); }
private fun mkListGet(): IListGet = YListGet()
// MapGet
interface IMapGet { fun decode(): Int; fun next(): IMapGet = this }
private class JMapGet : IMapGet { override fun decode() = 1 }
private class YMapGet : IMapGet { override fun decode() = liveMapGet(); private fun liveMapGet() = t() }
private fun goMapGet(b: Boolean) { val l = mapOf(1 to mkMapGet(), 2 to JMapGet()); (l[1] ?: JMapGet()).decode(); }
private fun mkMapGet(): IMapGet = YMapGet()
// FieldVar
interface IFieldVar { fun decode(): Int; fun next(): IFieldVar = this }
private class JFieldVar : IFieldVar { override fun decode() = 1 }
private class YFieldVar : IFieldVar { override fun decode() = liveFieldVar(); private fun liveFieldVar() = t() }
private var fFieldVar: IFieldVar = JFieldVar()
private fun goFieldVar(b: Boolean) { fFieldVar = mkFieldVar(); fFieldVar.decode(); }
private fun mkFieldVar(): IFieldVar = YFieldVar()
// Lateinit
interface ILateinit { fun decode(): Int; fun next(): ILateinit = this }
private class JLateinit : ILateinit { override fun decode() = 1 }
private class YLateinit : ILateinit { override fun decode() = liveLateinit(); private fun liveLateinit() = t() }
private class HLateinit { var f: ILateinit = JLateinit(); fun s() { f.decode() } }
private fun goLateinit(b: Boolean) { val h = HLateinit(); h.f = mkLateinit(); h.f.decode() }
private fun mkLateinit(): ILateinit = YLateinit()
// Cast
interface ICast { fun decode(): Int; fun next(): ICast = this }
private class JCast : ICast { override fun decode() = 1 }
private class YCast : ICast { override fun decode() = liveCast(); private fun liveCast() = t() }
private fun goCast(b: Boolean) { val c: Any = JCast(); val d = pickCast(c) as ICast; d.decode() }
private fun pickCast(a: Any): Any = YCast()
// Assign2
interface IAssign2 { fun decode(): Int; fun next(): IAssign2 = this }
private class JAssign2 : IAssign2 { override fun decode() = 1 }
private class YAssign2 : IAssign2 { override fun decode() = liveAssign2(); private fun liveAssign2() = t() }
private fun goAssign2(b: Boolean) { var c: IAssign2 = JAssign2(); c = mkAssign2(); c.decode() }
private fun mkAssign2(): IAssign2 = YAssign2()
fun main() { J.main(); goVarBranch(true); goIfExpr(true); goElvis(true); goTry(true); goWhen(true); goWrap(true); goWrapMember(true); goChain(true); goCaptured(true); goCapturedLocalFun(true); goLoop(true); goLet(true); goWith(true); goParam(true); goParamNull(true); goListGet(true); goMapGet(true); goFieldVar(true); goLateinit(true); goCast(true); goAssign2(true) }
