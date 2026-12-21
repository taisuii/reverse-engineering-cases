"""Custom Python ports for the 52 novel bundle2 handlers."""


def build(v):
    G = lambda i: v.G[i]
    UNDEF = v.UNDEF

    def pk(k):
        return k if isinstance(k, str) else v._tostr(k)

    def h4(c, g, t):
        key = G(g)
        w = v.xdec(key, t)
        c.EF[-1] = v._jsadd(c.EF[-1], w)

    def h13(c, t):
        u = c.EF[-1]
        w = v.xdec(u, t)
        d = c.EF[-2]
        v._call_with_this(v.js_get(d, w), d, [])
        del c.EF[-2:]

    def h14(c, g, t, D):
        j = c.EF[-1]
        c.M.El(g, j)
        s = len(c.EF) - 1
        c.EF[s] = []
        c.EF[s + 1] = t
        c.EF[s + 2] = c.M.J(D)

    def h24(c, t, D):
        P = c.EF[-2]; o = c.EF[-1]
        x = v._call_with_this(P, UNDEF, [o, t, D])
        j = c.EF[-4]; n = c.EF[-3]
        v._obj_defineProperty(j, n, {'writable': True, 'configurable': True, 'enumerable': True, 'value': x})
        c.EF[-4] = j
        del c.EF[-3:]

    def h29(c, s, g, t):
        M = v.xdec(G(s), g)
        vv = c.EF[-1]
        d = v.js_get(vv, M)
        c.M.El(t, d)
        c.EF.pop()

    def h36(c, g, t, D):
        n = c.M.J(g)
        k = G(t)
        o = c.EF[-2]; j = c.EF[-1]
        v._obj_defineProperty(o, j, {'writable': True, 'configurable': True, 'enumerable': True, 'value': n})
        s = len(c.EF) - 2
        c.EF[s] = o; c.EF[s + 1] = k; c.EF[s + 2] = c.M.J(D)

    def h37(c, g, t, D):
        n = v._call_with_this(v.HOST['Number'], UNDEF, [c.M.J(g)])
        c.EF.extend([n, D, t])

    def h38(c, D):
        j = c.EF[-2]; n = c.EF[-1]
        g = v._int32(v._int32(j) & v._int32(n))
        x = c.EF[-4]; s = c.EF[-3]
        v._obj_defineProperty(x, s, {'writable': True, 'configurable': True, 'enumerable': True, 'value': g})
        c.M.El(D, x)
        c.EF[-4] = []
        del c.EF[-3:]

    def h47(c, s, g, t):
        L = G(s); z = G(g); W = t
        if L not in v.HOST:
            raise v.VMError('ReferenceError: ' + L + ' is not defined.')
        kk = v.HOST[L]
        M = v.xdec(z, W)
        c.EF.append(v._construct(kk, [M]))

    def h51(c, t, D):
        o = t
        j = G(D)
        n = c.EF[-2]; x = c.EF[-1]
        v._obj_defineProperty(n, x, {'writable': True, 'configurable': True, 'enumerable': True, 'value': o})
        g = len(c.EF) - 2
        c.EF[g] = n; c.EF[g + 1] = j

    def h62(c, D):
        n = c.EF[-3]; x = c.EF[-2]; s = c.EF[-1]
        v._obj_defineProperty(n, x, {'writable': True, 'configurable': True, 'enumerable': True, 'value': s})
        t = len(c.EF) - 3
        c.EF[t] = n; c.EF[t + 1] = D; c.EF[t + 2] = []

    def h65(c, g, t, D):
        j = c.M.J(g)
        o = c.EF[-1]
        n = v._call_with_this(o, UNDEF, [j])
        c.M.El(t, n)
        c.EF[-1] = c.M.J(D)

    def h69(c, g, t, D):
        o = c.M.J(g); j = c.M.J(t)
        n = v._call_with_this(o, UNDEF, [j])
        c.M.El(D, n)

    def h70(c, t, D):
        o = c.EF[-2]; j = c.EF[-1]
        n = v._int32(v._int32(o) | v._int32(j))
        c.M.El(t, n)
        g = len(c.EF) - 2
        c.EF[g] = []; c.EF[g + 1] = D

    def h71(c, t, D):
        j = G(t)
        x = c.EF[-1]
        s = v.js_get(x, j)
        c.M.El(D, s)
        c.EF.pop()

    def h72(c, t, D):
        j = c.M.J(t)
        P = c.EF[-1]
        n = v._int32(v._int32(P) ^ v._int32(j))
        o = c.EF[-2]
        x = v._call_with_this(o, UNDEF, [n])
        c.M.El(D, x)
        del c.EF[-2:]

    def h75(c, g, t):
        dct = {}
        w = v.xdec(G(g), t)
        c.EF.append(dct); c.EF.append(w)

    def h78(c, s, g, t):
        M = v.xdec(G(s), g)
        d = c.M.J(t)
        c.EF.append(v._jsadd(M, d))

    def h81(c):
        v._obj_defineProperty(c.EF[-3], c.EF[-2], {'configurable': True, 'enumerable': True, 'get': c.EF[-1]})
        del c.EF[-2:]

    def h83(c, t, D):
        n = c.EF[-1]
        c.M.El(t, n)
        x = c.M.J(D)
        g = len(c.EF) - 1
        c.EF[g] = x; c.EF[g + 1] = x

    def h88(c, t, D):
        A = c.EF[-4]; u = c.EF[-3]; k = c.EF[-2]; P = c.EF[-1]
        n = v._call_with_this(A, UNDEF, [u, k, P])
        o = c.EF[-6]; j = c.EF[-5]
        v._obj_defineProperty(o, j, {'writable': True, 'configurable': True, 'enumerable': True, 'value': n})
        s = len(c.EF) - 6
        c.EF[s] = o; c.EF[s + 1] = t; c.EF[s + 2] = c.M.J(D)
        del c.EF[-3:]

    def h100(c, t, D):
        u = c.EF[-3]; k = c.EF[-2]; P = c.EF[-1]
        n = v._call_with_this(u, UNDEF, [k, P, t])
        o = c.EF[-5]; j = c.EF[-4]
        v._obj_defineProperty(o, j, {'writable': True, 'configurable': True, 'enumerable': True, 'value': n})
        s = len(c.EF) - 5
        c.EF[s] = o; c.EF[s + 1] = D
        del c.EF[-3:]

    def h103(c, t, D):
        j = c.M.J(t); n = c.M.J(D)
        v._call_with_this(j, UNDEF, [n])

    def h107(c, g, t, D):
        P = c.EF[-2]; o = c.EF[-1]
        j = v.js_get(P, pk(o))
        c.M.El(g, j)
        n = c.M.J(t)
        s = len(c.EF) - 2
        c.EF[s] = n; c.EF[s + 1] = c.M.J(D)

    def h108(c, s, g, t):
        u = c.EF[-1]
        M = v.xdec(u, s)
        vv = c.EF[-2]
        d = v.js_get(vv, M)
        c.M.El(g, d)
        c.EF[-2] = c.M.J(t)
        c.EF.pop()

    def h110(c, t, D):
        x = c.M.J(D)
        s = v._int32(v._int32(t) & v._int32(x))
        j = c.EF[-2]; n = c.EF[-1]
        v._obj_defineProperty(j, n, {'writable': True, 'configurable': True, 'enumerable': True, 'value': s})
        c.EF[-2] = j
        c.EF.pop()

    def h117(c, x, s, g, t):
        d1 = v.xdec(G(x), s)
        d2 = v.xdec(G(g), t)
        c.EF.append(d1); c.EF.append(d2)

    def h119(c, g, t):
        d = v.xdec(G(g), t)
        W = c.EF[-1]
        w = v._call_with_this(v.HOST['RegExp'], UNDEF, [d, W])
        vv = c.EF[-3]; M = c.EF[-2]
        v._obj_defineProperty(vv, M, {'writable': True, 'configurable': True, 'enumerable': True, 'value': w})
        c.EF[-3] = vv
        del c.EF[-2:]

    def h122(c, g, t, D):
        n = c.M.J(D)
        c.EF.append(g)
        c.EF.append(v._int32(v._int32(t) & v._int32(n)))

    def h123(c, g, t):
        z = G(g); W = t
        vv = c.EF[-2]; M = c.EF[-1]
        d = v.js_get(vv, M)
        dec = v.xdec(z, W)
        c.EF[-2] = d
        c.EF[-1] = dec

    def h125(c, g, t, D):
        c.M.El(t, g)
        c.EF.append(D)

    def h133(c, g, t, D):
        n = c.M.J(g)
        j = c.EF[-1]
        x = v.js_get(j, n)
        c.M.El(t, x)
        c.EF[-1] = c.M.J(D)

    def h138(c, g, t, D):
        n = c.M.J(g)
        x = v._jsadd(n, t)
        c.M.El(D, x)

    def h139(c, s, g, t):
        key = c.EF[-1]
        dec = v.xdec(key, s)
        M = c.M.J(g)
        W = c.EF[-2]
        v._obj_defineProperty(W, dec, {'writable': True, 'configurable': True, 'enumerable': True, 'value': M})
        k = len(c.EF) - 2
        c.EF[k] = W
        c.EF[k + 1] = G(t)

    def h144(c, t, D):
        k = G(D)
        P = c.EF[-2]; o = c.EF[-1]
        x = v._call_with_this(v.HOST['RegExp'], UNDEF, [o, P])
        j = c.EF[-4]; n = c.EF[-3]
        v._obj_defineProperty(j, n, {'writable': True, 'configurable': True, 'enumerable': True, 'value': x})
        g = len(c.EF) - 4
        c.EF[g] = j; c.EF[g + 1] = t; c.EF[g + 2] = k
        c.EF.pop()

    def h146(c, g, t):
        key = c.EF[-1]
        M = v.xdec(key, g)
        z = c.EF[-2]
        d = v._call_with_this(v.HOST['RegExp'], UNDEF, [M, z])
        W = c.EF[-4]; vv = c.EF[-3]
        v._obj_defineProperty(W, vv, {'writable': True, 'configurable': True, 'enumerable': True, 'value': d})
        P = len(c.EF) - 4
        c.EF[P] = W; c.EF[P + 1] = t
        del c.EF[-2:]

    def h147(c, g, t, D):
        n = c.M.J(t)
        c.EF.append(g); c.EF.append(n); c.EF.append(D)

    def h150(c, D):
        x = G(D)
        g = v._typeof(c.EF[-1])
        c.EF[-1] = v._jseq(g, x)

    def h159(c, s, g, t):
        dct = {}
        dec = v.xdec(G(g), t)
        c.EF.append(dct); c.EF.append(G(s)); c.EF.append(dec)

    def h167(c, s, g, t, D):
        o = c.M.J(g); j = c.M.J(t)
        c.EF.extend([s, o, j, D])

    def h169(c, t, D):
        x = c.M.J(D)
        c.EF.extend([t, x, x])

    def h171(c, g, t, D):
        k = G(g); o = G(D)
        n = c.M.J(t)
        j = c.EF[-1]
        v._obj_defineProperty(j, k, {'writable': True, 'configurable': True, 'enumerable': True, 'value': n})
        s = len(c.EF) - 1
        c.EF[s] = j
        c.EF[s + 1] = o

    def h172(c, t, D):
        n = c.M.J(t); x = c.M.J(D)
        P = c.EF[-3]; o = c.EF[-2]; j = c.EF[-1]
        r = v._call_with_this(P, UNDEF, [o, j, n, x])
        c.EF[-3] = r
        del c.EF[-2:]

    def h176(c, t, D):
        s = c.M.J(D)
        x = c.EF[-1]
        v._obj_defineProperty(x, pk(t), {'writable': True, 'configurable': True, 'enumerable': True, 'value': s})
        c.EF[-1] = x

    def h183(c, t, D):
        P = G(D)
        o = c.EF[-3]; j = c.EF[-2]; n = c.EF[-1]
        v.js_set(o, pk(j), n)
        x = c.M.J(t)
        g = len(c.EF) - 3
        c.EF[g] = x; c.EF[g + 1] = P
        c.EF.pop()

    def h184(c, t, D):
        P = c.EF[-2]; o = c.EF[-1]
        n = v._int32(v._int32(P) ^ v._int32(o))
        j = c.EF[-3]
        x = v._call_with_this(j, UNDEF, [n])
        c.M.El(t, x)
        c.EF[-3] = c.M.J(D)
        del c.EF[-2:]

    def h186(c, s, g, t):
        M = v.xdec(G(s), g)
        d = c.M.J(t)
        vv = c.EF[-1]
        v.js_set(vv, M, d)
        c.EF.pop()

    def h190(c, D):
        x = G(D)
        s = c.EF[-1]
        t = len(c.EF) - 1
        c.EF[t] = s
        c.EF[t + 1] = v.js_get(s, x)

    def h191(c, D):
        j = c.EF[-2]; n = c.EF[-1]
        s = v.js_get(j, pk(n))
        x = c.EF[-3]
        g = v._int32(v._int32(x) ^ v._int32(s))
        c.M.El(D, g)
        c.EF[-3] = g
        del c.EF[-2:]

    def h198(c, s, g, t, D):
        P = c.EF[-1]; c.M.El(s, P)
        o = c.EF[-2]; c.M.El(g, o)
        j = c.M.J(t)
        x = len(c.EF) - 2
        c.EF[x] = j; c.EF[x + 1] = c.M.J(D)

    def h199(c, g, t, D):
        n = c.EF[-1]
        x = v.js_get(n, pk(g))
        c.M.El(t, x)
        c.EF[-1] = c.M.J(D)

    def h200(c, s, g, t, D):
        P = c.EF[-1]; c.M.El(s, P)
        o = c.M.J(g); j = c.M.J(t)
        x = len(c.EF) - 1
        c.EF[x] = o; c.EF[x + 1] = j; c.EF[x + 2] = c.M.J(D)

    return {
        4: h4, 13: h13, 14: h14, 24: h24, 29: h29, 36: h36, 37: h37, 38: h38, 47: h47,
        51: h51, 62: h62, 65: h65, 69: h69, 70: h70, 71: h71, 72: h72, 75: h75, 78: h78,
        81: h81, 83: h83, 88: h88, 100: h100, 103: h103, 107: h107, 108: h108, 110: h110,
        117: h117, 119: h119, 122: h122, 123: h123, 125: h125, 133: h133, 138: h138,
        139: h139, 144: h144, 146: h146, 147: h147, 150: h150, 159: h159, 167: h167,
        169: h169, 171: h171, 172: h172, 176: h176, 183: h183, 184: h184, 186: h186,
        190: h190, 191: h191, 198: h198, 199: h199, 200: h200,
    }
