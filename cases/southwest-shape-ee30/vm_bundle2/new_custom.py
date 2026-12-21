"""Custom Python ports for the 63 live-build handlers unmatched by static signature."""

def build(v):
    G = lambda i: v.G[i]
    UNDEF = v.UNDEF

    def n0(c, A, f, K, x):
        hstr = G(f)
        vv = v.xdec(hstr, K)
        Lstr = G(x)
        c.EF.append(A); c.EF.append(vv); c.EF.append(Lstr)

    def n1(c, x, o):
        f = c.M.J(x)
        c.EF.append(v._call_with_this(v.js_get(f, G(o)), f, []))

    def n3(c, o):
        A = c.EF[-3]; f = c.EF[-2]; K = c.EF[-1]
        v.js_set(A, f, K)
        c.M.El(o, A)
        c.EF[-3] = []
        del c.EF[-2:]

    def n5(c, f, K, x):
        L = G(K)
        t = c.M.J(f)
        A = v.xdec(L, x)
        c.EF.append(t); c.EF.append(t); c.EF.append(A)

    def n7(c, x, o):
        V = c.M.J(x)
        y = c.EF[-4]
        A = v._call_with_this(y, UNDEF, [c.EF[-3], c.EF[-2], c.EF[-1], V])
        c.M.El(o, A)
        del c.EF[-4:]

    def n8(c, K, x):
        kstr = G(K)
        I = c.EF[-3]; t = c.EF[-2]; a = c.EF[-1]
        v.js_set(I, t, a)
        f = v.xdec(kstr, x)
        c.EF[-2] = f
        c.EF.pop()

    def n12(c, K, x):
        I = G(K)
        a = v.xdec(I, x)
        c.EF.append(a); c.EF.append([])

    def n14(c, K, x, o):
        c.M.El(K, c.EF[-1])
        c.M.El(x, c.EF[-2])
        c.EF[-2] = c.M.J(o)
        c.EF.pop()

    def n19(c, K, x, o):
        c.M.El(K, c.EF[-1])
        V = c.M.J(x)
        c.EF[-1] = V
        c.EF.append(G(o))

    def n20(c, f, K, x, o):
        c.M.El(f, c.EF[-1])
        V = c.M.J(K)
        c.M.El(x, V)
        c.EF[-1] = c.M.J(o)

    def n25(c, o):
        A = c.M.J(o)
        f = (A is not None) and (A is not UNDEF)
        c.EF.append(f); c.EF.append(f)

    def n32(c, K, x):
        kstr = G(K)
        t = v.xdec(kstr, x)
        I = c.EF[-1]
        a2 = v._construct(I, [t])
        raise v._VMThrow(a2)

    def n33(c, x, o):
        h = c.EF[-3]; V = c.EF[-2]; A = c.EF[-1]
        v.js_set(h, V, A)
        K = len(c.EF) - 3
        c.EF[K] = h; c.EF[K+1] = x; c.EF[K+2] = o

    def n37(c, K, x):
        L = G(K)
        a = v.xdec(L, x)
        t = c.EF[-1]
        v.js_set(t, a, None)
        c.EF[-1] = t

    def n38(c, f, K, x):
        L = G(K)
        t = c.M.J(f)
        a = v.xdec(L, x)
        c.EF.append(v._call_with_this(v.js_get(t, a), t, []))

    def n42(c, K, x, o):
        h = c.M.J(K); V = c.M.J(x)
        c.M.El(o, v.js_get(h, V))

    def n43(c, o):
        f = c.M.J(o)
        c.EF.append(f is None or f is UNDEF)

    def n58(c):
        vv = c.EF[-1]
        t = v._typeof(vv)
        if t == 'object' or t == 'function':
            c.EF[-1] = v._obj_create(vv)
        else:
            c.EF[-1] = {}

    def n59(c, x, o):
        f = c.M.J(x)
        c.EF.append(v._int32(v._int32(f) & v._int32(o)))

    def n60(c, f, K, x, o):
        c.M.El(K, c.M.J(f))
        c.M.El(o, c.M.J(x))

    def n61(c, o):
        E = c.EF[-3]; h = c.EF[-2]; V = c.EF[-1]
        v.js_set(E, h, V)
        A = c.EF[-5]; f = c.EF[-4]
        v.js_set(A, f, E)
        x = len(c.EF) - 5
        c.EF[x] = A; c.EF[x+1] = o
        del c.EF[-3:]

    def n75(c, x, o):
        V = G(o); A = c.M.J(x)
        c.EF[-1] = A
        c.EF.append(V)

    def n78(c, x, o):
        h = c.M.J(x); V = c.M.J(o)
        A = v.js_get(h, V)
        c.EF.append(A); c.EF.append(A)

    def n83(c, K, x, o):
        V = c.EF[-1]
        v.js_set(V, K, x)
        c.EF[-1] = V
        c.EF.append(o)

    def n85(c, K, x):
        A = c.EF[-1]
        t = v.xdec(A, K)
        I = c.EF[-2]
        a = v.js_get(I, t)
        n = len(c.EF) - 2
        c.EF[n] = a
        c.EF.append(c.M.J(x))

    def n89(c, f, K, x):
        L = G(K)
        A = v.xdec(L, x)
        c.EF.append([]); c.EF.append(f); c.EF.append(A)

    def n93(c, K, x):
        I = G(K)
        vv = v.xdec(I, x)
        a = c.EF[-1]
        c.EF[-1] = v.js_get(a, vv)

    def n94(c, K, x, o):
        y = c.EF[-4]; n = c.EF[-3]; E = c.EF[-2]; h = c.EF[-1]
        V = v._call_with_this(y, UNDEF, [n, E, h, K])
        c.M.El(x, V)
        c.EF[-4] = c.M.J(o)
        del c.EF[-3:]

    def n95(c, K, x, o):
        c.EF.append(G(K)); c.EF.append(c.M.J(x)); c.EF.append(G(o))

    def n99(c, x, o):
        f = c.M.J(x)
        c.EF.append(v.js_get(f, G(o)))

    def n100(c, K, x, o):
        c.M.El(K, c.EF[-1])
        c.M.El(x, c.EF[-2])
        c.EF[-2] = o
        c.EF.pop()

    def n112(c, K, x, o):
        c.EF.append(c.M.J(K)); c.EF.append(c.M.J(x)); c.EF.append(c.M.J(o))

    def n115(c, x, o):
        h = c.EF[-1]
        f = v._int32(v._int32(h) & v._int32(x))
        V = c.EF[-3]; A = c.EF[-2]
        v.js_set(V, A, f)
        c.M.El(o, V)
        del c.EF[-3:]

    def n119(c):
        c.EF[-1] = v._tostr(c.EF[-1])

    def n120(c, x, o):
        h = c.EF[-2]; V = c.EF[-1]
        A = v._call_with_this(h, UNDEF, [V])
        c.M.El(x, A)
        c.EF[-2] = c.M.J(o)
        c.EF.pop()

    def n121(c, f, K, x, o):
        A = len(c.EF)
        c.EF[A] = f; c.EF[A+1] = K; c.EF[A+2] = x; c.EF[A+3] = o

    def n122(c, K, x, o):
        h = c.EF[-2]; V = c.EF[-1]
        A = v.m(c.vm, int(K), int(V), int(h), c.M)
        c.M.El(x, A)
        c.EF[-2] = c.M.J(o)
        c.EF.pop()

    def n124(c, x, o):
        c.M.El(x, c.EF[-1])
        f = c.M.J(o)
        c.EF[-1] = (f is None or f is UNDEF)

    def n128(c, x, o):
        E = G(x); V = c.EF[-1]
        A = v.js_get(V, E)
        c.EF[-1] = A
        c.EF.append(c.M.J(o))

    def n135(c, x, o):
        E = c.EF[-2]; h = c.EF[-1]
        V = v._int32(v._int32(E) & v._int32(h))
        A = c.M.J(x)
        c.EF[-2] = V
        c.EF[-1] = v._uint32(A) >> (v._uint32(o) & 31)

    def n136(c, K, x, o):
        vv = c.EF[-5]; s = c.EF[-4]; O = c.EF[-3]; y = c.EF[-2]; n = c.EF[-1]
        E = v._call_with_this(vv, UNDEF, [s, O, y, n])
        c.M.El(K, E)
        h = c.M.J(x)
        A = len(c.EF) - 5
        c.EF[A] = h
        c.EF[A+1] = c.M.J(o)
        del c.EF[-3:]

    def n139(c, K, x, o):
        E = c.EF[-1]
        h = v.js_get(E, K)
        V = c.M.J(x)
        c.EF[-1] = h
        c.EF.append(V); c.EF.append(o)

    def n140(c, K, x, o):
        E = c.M.J(K); h = c.M.J(x)
        c.EF.append(v.js_get(E, h))
        c.EF.append(c.M.J(o))

    def n142(c, K, x, o):
        c.M.El(K, c.EF[-1])
        V = c.M.J(x)
        c.EF[-1] = V
        c.EF.append(o)

    def n144(c, x, o):
        n = c.EF[-2]; E = c.EF[-1]
        f = v._int32(v._int32(n) & v._int32(E))
        h = c.EF[-4]; V = c.EF[-3]
        v.js_set(h, V, f)
        c.M.El(x, h)
        A = c.EF[-5]
        c.M.El(o, A)
        del c.EF[-5:]

    def n146(c, x, o):
        f = []
        v.js_set(f, x, o)
        c.EF.append(f)

    def n147(c):
        v._obj_defineProperty(c.EF[-3], c.EF[-2], {'configurable': True, 'enumerable': True, 'set': c.EF[-1]})
        del c.EF[-2:]

    def n150(c, f, K, x):
        V = c.EF[-1]
        t = v.xdec(V, f)
        L = c.EF[-3]; I = c.EF[-2]
        v.js_set(L, I, t)
        y = len(c.EF) - 3
        c.EF[y] = L; c.EF[y+1] = K; c.EF[y+2] = G(x)

    def n152(c, K, x, o):
        E = c.EF[-3]; h = c.EF[-2]; V = c.EF[-1]
        v.js_set(E, h, V)
        c.M.El(K, E)
        A = c.EF[-4]
        c.M.El(x, A)
        c.EF[-4] = c.M.J(o)
        del c.EF[-3:]

    def n157(c, K, x, o):
        c.EF.append(c.M.J(K)); c.EF.append(c.M.J(x)); c.EF.append(o)

    def n158(c, x, o):
        V = c.M.J(x); h = c.EF[-1]
        A = v._call_with_this(h, UNDEF, [V])
        c.M.El(o, A)
        c.EF.pop()

    def n159(c, A, f, K, x):
        L = c.M.J(A); I = c.M.J(f)
        h = G(K)
        V = v.xdec(h, x)
        c.EF.append(L); c.EF.append(I); c.EF.append(V)

    def n160(c, f, K, x):
        k = c.EF[-3]; L = c.EF[-2]; I = c.EF[-1]
        v.js_set(k, L, I)
        t = c.M.J(f)
        Gs = G(K)
        A = v.xdec(Gs, x)
        y = len(c.EF) - 3
        c.EF[y] = t; c.EF[y+1] = A
        c.EF.pop()

    def n161(c, x):
        V = c.EF[-1]
        a = v.xdec(V, x)
        t = c.EF[-2]
        vv = v.js_get(t, a)
        n = len(c.EF) - 2
        c.EF[n] = vv; c.EF[n+1] = vv

    def n175(c, f, K, x, o):
        c.M.El(f, c.EF[-1])
        E = c.M.J(K); h = c.M.J(x)
        c.EF[-1] = E
        c.EF.append(h); c.EF.append(G(o))

    def n179(c, x, o):
        c.M.El(x, c.EF[-1])
        c.M.El(o, None)
        c.EF.pop()

    def n181(c, x, o):
        V = c.M.J(x); n = c.EF[-3]; E = c.EF[-2]; h = c.EF[-1]
        A = v._call_with_this(n, UNDEF, [E, h, V])
        c.M.El(o, A)
        del c.EF[-3:]

    def n184(c, x, o):
        V = c.EF[-1]
        v.js_set(V, x, o)
        A = c.EF[-3]; f = c.EF[-2]
        v.js_set(A, f, V)
        c.EF[-3] = A
        del c.EF[-2:]

    def n186(c, x, o):
        h = c.M.J(x); V = c.M.J(o)
        y = c.EF[-3]; n = c.EF[-2]; E = c.EF[-1]
        v._call_with_this(y, UNDEF, [n, E, h, V])
        del c.EF[-3:]

    def n187(c, x, o):
        h = G(x); V = G(o)
        if h not in v.HOST:
            raise v.VMError(f'ReferenceError: {h} is not defined')
        A = v.HOST[h]
        c.EF.append(A); c.EF.append(v.js_get(A, V))

    def n188(c, x, o):
        V = c.M.J(x); y = c.EF[-4]; n = c.EF[-3]; E = c.EF[-2]; h = c.EF[-1]
        v._call_with_this(y, UNDEF, [n, E, h, V])
        c.EF[-4] = c.M.J(o)
        del c.EF[-3:]

    def n190(c, K, x, o):
        n = c.EF[-2]; E = c.EF[-1]
        h = v._jsadd(n, E)
        c.M.El(K, h)
        V = c.M.J(x)
        c.EF[-2] = V
        c.EF[-1] = c.M.J(o)

    def n194(c, o):
        f = c.M.J(o)
        c.EF[-1] = f is not UNDEF

    names = ['n0','n1','n3','n5','n7','n8','n12','n14','n19','n20','n25','n32','n33','n37','n38','n42','n43','n58','n59','n60','n61','n75','n78','n83','n85','n89','n93','n94','n95','n99','n100','n112','n115','n119','n120','n121','n122','n124','n128','n135','n136','n139','n140','n142','n144','n146','n147','n150','n152','n157','n158','n159','n160','n161','n175','n179','n181','n184','n186','n187','n188','n190','n194']
    g = locals()
    return {nm: g[nm] for nm in names}
