// Built with: xcrun swiftc -O -emit-library -o librel.dylib rel.swift (Swift 6.4.4).
import Darwin
public final class Box { public var v: Int = 0; public init() {} }
@inline(never) public func touch(_ b: Box) { b.v += 1 }
@inline(never) public func doubleRelease(_ b: Box) {
  let u = Unmanaged.passUnretained(b)
  u.release()
  touch(b)
  u.release()
}
@inline(never) public func copyName(_ dst: UnsafeMutablePointer<CChar>, _ src: UnsafePointer<CChar>) {
  _ = strcpy(dst, src)
}
