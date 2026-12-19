# File: testdata/ref/oracle.py
"""Discrete-log-oracle simulation for AS-16 (epoch independence).

Models a quantum attacker as an oracle that, from any (nym, T) it
sees, recovers k = DLog_T(nym). Feeds it 9 registrations (3 epochs x
3 scopes) from one client and counts how many it links to a fixed
target.

Per-epoch secrets: k_0, k_1, k_2 sampled fresh per epoch. The oracle
recovers 3 distinct k values; the target's epoch is the only one
linked to it. Link set = 3 of 9.

One-secret-forever control: same k for all epochs. The oracle
recovers one k for all 9 registrations. Link set = 9 of 9.

In Z_11 DLog is trivial; the point is structure, not group size.
"""
from __future__ import annotations

P = 11
T = [4, 5, 6]  # pseudonym bases for three scopes


def mul(a, b): return a * b % P
def inv(a):    return pow(a, -1, P)


def simulate(k_per_epoch):
    regs = []
    for e, k in enumerate(k_per_epoch):
        for s, Ts in enumerate(T):
            regs.append((e, s, mul(k, Ts)))

    _, s0, nym0 = regs[0]
    target_k = mul(nym0, inv(T[s0]))

    linked = sum(1 for e, s, nym in regs if mul(nym, inv(T[s])) == target_k)
    return linked


def main():
    print("== AS-16 discrete-log-oracle simulation ==")
    print(f"P={P}, T={T}\n")

    per_epoch = [3, 7, 1]
    print(f"per-epoch secrets {per_epoch}: "
          f"link set = {simulate(per_epoch)} of 9")

    one_secret = [5, 5, 5]
    print(f"one secret forever {one_secret}: "
          f"link set = {simulate(one_secret)} of 9")


if __name__ == "__main__":
    main()
