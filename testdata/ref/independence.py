# File: testdata/ref/independence.py
"""Toy-group enumeration for AS-13 (registration independence).

The claim (docs/ASSUMPTIONS.txt AS-13): the non-nym fields of a
registration message are statistically independent of the issuer's
whole issuance view, for unbounded computation and an adaptive u,
provided holders share the issuer parameters (AS-14).

This script fixes an arbitrary toy group Z_11 (G=1, H=3, X0=4, X1=7,
u=2, T=4), enumerates the registration message distribution for one
view C' over all preimage k and all client randomness (r, r2, r',
r1), and shows:

  honest protocol:
    (nym, Ubar, CV, C1) uniform over F_11* x F_11* x F_11 x F_11,
    12,100 buckets, each hit 10 times. Same histogram for two views.

  controls (deviations that must be detectable):
    r = r2 = 1 (no re-blind): support 1,210 (vs 12,100).
    r' = 0 (no CV blind): support 1,100 (CV = Ubar*(x0+x1*k)
        reveals k).
    r1 = 0 (no C1 blind): support 1,100 (C1 = k*Ubar reveals k).
    s = 0 (no C' blind, breaks AS-8): support 1,210 (k unique per
        view; nym is a point mass).

A check, not a proof: it agrees with the argument in AS-13 and shows
the deviations are visible to the enumeration. The choice of G, H
arbitrary nonzero is legitimate: the independence is algebraic and
holds for any nonzero H, including the real one.
"""
from __future__ import annotations

from collections import Counter

P = 11
G = 1
H = 3
X0 = 4
X1 = 7
U = 2
T = 4

ALL = tuple(range(P))
NZ = tuple(i for i in range(P) if i != 0)


def mul(a, b): return a * b % P
def add(a, b): return (a + b) % P
def inv(a):    return pow(a, -1, P)


def fields(k, r, r2, rp, r1):
    """Registration fields for a holder with secret k (SPEC 2.5, 2.6)."""
    U_r = mul(r, U)
    V_r = mul(r, mul(U, add(X0, mul(k, X1))))
    Ubar = mul(r2, U_r)
    Vbar = mul(r2, V_r)
    CV = add(Vbar, mul(rp, H))
    C1 = add(mul(k, Ubar), mul(r1, G))
    nym = mul(k, T)
    return nym, Ubar, CV, C1


def preimage(Cp, s_range=ALL):
    """All (k, s) with k*X1 + s*G = Cp, k in F_11*, s in s_range."""
    out = []
    for k in NZ:
        for s in s_range:
            if add(mul(k, X1), mul(s, G)) == Cp:
                out.append((k, s))
    return out


def enumerate_view(Cp, r_range=NZ, r2_range=NZ, rp_range=ALL,
                   r1_range=ALL, s_range=ALL):
    hist = Counter()
    for k, s in preimage(Cp, s_range):
        for r in r_range:
            for r2 in r2_range:
                for rp in rp_range:
                    for r1 in r1_range:
                        hist[fields(k, r, r2, rp, r1)] += 1
    return hist


def main():
    print("== AS-13 toy-group enumeration ==\n")
    print(f"P={P}, G={G}, H={H}, X0={X0}, X1={X1}, u={U}, T={T}\n")

    h3 = enumerate_view(3)
    ok = len(h3) == 12100 and set(h3.values()) == {10}
    print(f"honest C'=3: support {len(h3)}, counts {sorted(set(h3.values()))}, "
          f"uniform: {'OK' if ok else 'FAIL'}")

    h4 = enumerate_view(4)
    print(f"independent of view (C'=3 vs C'=4): {h3 == h4}\n")

    print("controls (must differ from honest):")
    for name, kw in [
        ("r = r2 = 1", dict(r_range=(1,), r2_range=(1,))),
        ("r' = 0",    dict(rp_range=(0,))),
        ("r1 = 0",    dict(r1_range=(0,))),
        ("s = 0",     dict(s_range=(0,))),
        ("s nonzero", dict(s_range=NZ)),
    ]:
        h = enumerate_view(3, **kw)
        print(f"  {name}: support {len(h)}, same_as_honest={h == h3}")


if __name__ == "__main__":
    main()
