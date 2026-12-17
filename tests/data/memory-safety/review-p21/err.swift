public struct E: Error { let code: Int }

@inline(never)
public func mayThrow(_ v: Int) throws -> Int {
    if v > 10 { throw E(code: v) }
    return v &+ 1
}

@inline(never)
public func caller(_ v: Int, _ p: UnsafeMutablePointer<UInt8>) -> Int {
    do {
        return try mayThrow(v)
    } catch {
        p[v] = 1
        return -1
    }
}
