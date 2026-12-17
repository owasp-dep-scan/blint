import Darwin

public struct E: Error { let code: Int }

@inline(never)
public func mayThrow(_ v: Int) throws -> Int {
    if v > 10 { throw E(code: v) }
    return v &+ 1
}

@inline(never)
public func copyIt(_ d: UnsafeMutableRawPointer, _ s: UnsafeRawPointer, _ n: Int) {
    memcpy(d, s, n)
}

@inline(never)
public func lengthOf(_ p: UnsafePointer<CChar>) -> Int {
    strlen(p)
}

@inline(never)
public func codeOf(_ e: Error) -> Int {
    e._code
}
