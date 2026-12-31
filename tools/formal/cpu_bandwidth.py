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

# 4. Billing by the wall clock. In one tick the tasks ran `wall` ns by the wall clock and `real` ns on a CPU.
wall, real = Ints("wall real")
tick = [real >= 0, real <= wall]
witness("billing by the wall clock throttles a sandbox that used half its quota",
        *tick, quota == 100_000_000, slack == 10_000_000, r == quota,
        real * 2 <= quota, real > 0, r - wall < -slack, wall <= 12 * 100_000_000)

# 5. The bill of one task. Its wall time is run + wait + sentry: the guest ran, the task waited for the host,
#    and the Sentry or the host worked for it. The platform reports `seen`, which leaves up to `floor` of the wait
#    on the bill, and more if the thread worked between a clock reading and the run. No other task is in the sum.
run, wait_, sentry, seen, floor, billed0, cur, share, total = Ints("run wait sentry seen floor billed0 cur share total")
before_g, before_w, guest_t, kernel_t = Ints("guest_before work_before guest_in_run host_work_in_run")
nonneg = [before_g >= 0, before_w >= 0, guest_t >= 0, kernel_t >= 0, wait_ >= 0]
since_mark = before_g + before_w + guest_t + kernel_t
run_wait = (guest_t + kernel_t + wait_) - (since_mark - before_g)
prove("the wait of a run is never too high, also with work of the host kernel in it", nonneg, run_wait <= wait_)
prove("it is too low by at most the work since the last clock reading", nonneg, run_wait == wait_ - before_w)
task = [run >= 0, wait_ >= 0, sentry >= 0, floor >= 0, seen >= 0, seen <= wait_, seen >= wait_ - floor]
cost = run + wait_ + sentry - seen
prove("a task is billed at least the time that the guest, the host and the Sentry worked", task, cost >= run + sentry)
prove("a task is billed at most `floor` for a wait", task, cost <= run + sentry + floor)
# The estimate for an active Switch can be too low for a tick. `billed` keeps the highest total so far.
paid = If(cur > billed0, cur - billed0, 0)
prove("a corrected estimate bills no time twice and gives no time away", [billed0 >= 0, cur >= 0],
      And(paid >= 0, billed0 + paid == If(cur > billed0, cur, billed0)))
# An earlier rule split the CPU time of the process over the wall time of all tasks.
witness("REJECTED: that split bills a busy task half its use, beside one task that waits",
        run == 10_000_000, wait_ == 10_000_000, total == run, is_div(share, run, total, run + wait_), share == 5_000_000)

sys.exit(failed)
