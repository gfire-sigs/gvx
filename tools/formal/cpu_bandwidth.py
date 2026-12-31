#!/usr/bin/env python3
"""Proofs for the CPU bandwidth budget in pkg/sentry/kernel/cpu_bandwidth_xplat.go.

Run: python3 tools/formal/cpu_bandwidth.py   (needs the z3-solver package)

Each theorem is proved for all integers that meet its assumptions: Z3 shows that
the negation has no solution. Each witness is a concrete state that Z3 finds, and
it shows that a property does NOT hold. The proofs cover the arithmetic of the
model below. The Go tests in cpu_bandwidth_formal_xplat_test.go tie the model to
the code, within the bounds that they state.
"""
import sys

from z3 import And, If, Int, Ints, Not, Or, Solver, sat, unsat

failed = False


def prove(name, assume, claim):
    global failed
    s = Solver()
    s.set("timeout", 60000)
    s.add(*assume, Not(claim))
    r = s.check()
    ok = r == unsat
    failed |= not ok
    print(f"{'PROVED ' if ok else 'FAILED ' if r == sat else 'UNKNOWN'} {name}")
    if r == sat:
        print("        counterexample:", s.model())


def witness(name, *facts):
    global failed
    s = Solver()
    s.set("timeout", 60000)
    s.add(*facts)
    r = s.check()
    failed |= r != sat
    print(f"{'WITNESS' if r == sat else 'FAILED '} {name}")
    if r == sat:
        m = s.model()
        print("        " + ", ".join(f"{d}={m[d]}" for d in sorted(m.decls(), key=str)))


def is_div(q, a, b, c):
    """q == a*b/c, rounded down, for c > 0."""
    return And(q * c <= a * b, a * b < q * c + c)


# 1. mulDiv(a, b, c) for 0 <= a, 0 <= b <= c, 0 < c.
a, b, b2, c, q, q2 = Ints("a b b2 c q q2")
dom = [a >= 0, b >= 0, b <= c, c > 0, is_div(q, a, b, c)]
prove("mulDiv stays in [0, a], so the 128-bit division cannot overflow", dom, And(q >= 0, q <= a))
prove("mulDiv grows with b, so no period gets a negative part of a span",
      dom + [b <= b2, b2 <= c, is_div(q2, a, b2, c)], q <= q2)
prove("mulDiv(a, c, c) == a, so the parts of a span add up to all of it",
      [a >= 0, c > 0, is_div(q, a, c, c)], q == a)

# 2. advancePeriodsLocked(n) equals n single refills. By induction on n.
quota, r, n = Ints("quota r n")


def refill(x):
    return If(x >= 0, quota, If(x + quota >= quota, quota, x + quota))


def closed(x, k):
    # Go: n >= (quota-r+quota-1)/quota, a division of positive numbers.
    return If(Or(x >= 0, k * quota >= quota - x), quota, x + k * quota)


prove("advancePeriods(1) is one refill", [quota > 0, r <= quota], closed(r, 1) == refill(r))
prove("advancePeriods(n+1) is advancePeriods(n) and one refill",
      [quota > 0, r <= quota, n >= 1], closed(r, n + 1) == refill(closed(r, n)))
d = Int("d")
prove("the ceiling division in Go is the test n*quota >= quota-r",
      [quota > 0, r < 0, n >= 1, d * quota <= quota - r + quota - 1, quota - r + quota - 1 < d * quota + quota],
      (n >= d) == (n * quota >= quota - r))

# 3. The limit holds over any length of time. Invariant: after k refills,
#    used <= (k+1)*quota - remaining. By induction on charges and refills.
used, k, u, slack = Ints("used k u slack")
inv = used <= (k + 1) * quota - r
prove("limit invariant holds at the start", [quota > 0, r == quota, used == 0, k == 0], inv)
prove("limit invariant survives a charge", [inv, u >= 0], used + u <= (k + 1) * quota - (r - u))
prove("limit invariant survives a refill", [inv, quota > 0, r <= quota], used <= (k + 2) * quota - refill(r))
prove("a node that does not throttle has billed at most (k+1) quotas and the slack",
      [inv, r >= -slack], used <= (k + 1) * quota + slack)

# 4. Billing with an exact report. In one tick the tasks of the process ran `wall` ns by the wall clock and `real` ns on
#    a CPU. The host reports `host` ns of CPU for the process, which includes the Sentry itself.
wall, real, host = Ints("wall real host")
tick = [real >= 0, real <= wall, real <= host]
billed = If(host < wall, host, wall)
witness("billing by the wall clock throttles a sandbox that used half its quota",
        *tick, quota == 100_000_000, slack == 10_000_000, r == quota,
        real * 2 <= quota, real > 0, r - wall < -slack, wall <= 12 * 100_000_000)
prove("billing min(wall, host CPU) never exceeds the wall clock", tick, billed <= wall)
prove("billing min(wall, host CPU) never misses CPU time that the tasks used", tick, billed >= real)
over = Int("overhead")
prove("a sandbox that throttles used its quota, but for the CPU time of the Sentry itself",
      tick + [over >= 0, host == real + over, r == quota, r - billed < -slack], real > quota + slack - over)

# 5. The host reports CPU time in lumps: a running thread shows up to one scheduler quantum late. Billing
#    min(wall, host) of each tick alone loses the late part. billable() carries the rest of both sides to
#    the next tick, each up to `cap`. The true CPU time of the tick is r, the report runs `lag` behind.
cap, wc, hc, lag, lag2, deficit, rt, extra = Ints("cap wallCarry hostCarry lag lag2 deficit r_tick extra")


def least(x, y):
    return If(x < y, x, y)


w, h = wall + wc, host + hc
bill = least(w, h)
wc2, hc2 = least(w - bill, cap), least(h - bill, cap)
carry = [cap >= 0, wc >= 0, wc <= cap, hc >= 0, hc <= cap, wall >= 0, host >= 0]
prove("the carries stay in [0, cap]", carry, And(wc2 >= 0, wc2 <= cap, hc2 >= 0, hc2 <= cap))
prove("a tick bills at most the host CPU time and the cap", carry, And(bill >= 0, bill <= host + cap, bill <= wall + cap))
lossy = least(wall, host)
witness("without the carry, a late report loses CPU time",
        carry[0], wc == 0, hc == 0, lag == 0, lag2 > 0, rt == wall, rt > 0, host == rt - lag2, host >= 0, lossy < rt)
# `deficit` is the true CPU time of all ticks so far less the bill of all ticks so far.
ok = [deficit <= lag + hc, deficit <= wc, lag >= 0, lag <= cap]
step = carry + ok + [lag2 >= 0, lag2 <= cap, rt >= 0, rt <= wall, extra >= 0, host == rt - lag2 + lag + extra]
prove("a tick with running tasks keeps the deficit within the lag of the report", step,
      And(deficit + rt - bill <= lag2 + hc2, deficit + rt - bill <= wc2))
prove("a tick without running tasks keeps it too", step + [wall == 0],
      And(deficit <= lag2 + least(hc + host, cap), deficit <= wc))
prove("so the bill is never more than `cap` behind the CPU time that the tasks used", carry + ok, deficit <= cap)

# 6. The bill of the tick is split over the tasks in proportion to their wall time w1, w2, rounded down. The
#    bill can pass the wall time of the tick by a carry.
w1, w2, b1, bb2, t1, t2, total = Ints("w1 w2 billed1 billed2 real1 real2 bill")
split = [w1 >= 0, w2 >= 0, w1 + w2 == wall, wall > 0, total >= 0,
         is_div(b1, w1, total, wall), is_div(bb2, w2, total, wall)]
prove("the split loses less than 1 ns for each task", split, And(b1 + bb2 <= total, b1 + bb2 > total - 2))
prove("no task is billed more than the whole bill, so the 128-bit division cannot overflow", split, And(b1 <= total, bb2 <= total))
witness("LIMITATION: with uneven host scheduling, one cgroup can be billed less than it used",
        w1 == 10_000_000, w2 == 10_000_000, wall == 20_000_000, total == 10_000_000, *split,
        t1 >= 0, t2 >= 0, t1 <= w1, t2 <= w2, t1 + t2 == total, b1 < t1)

sys.exit(failed)
