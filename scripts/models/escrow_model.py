#!/usr/bin/env python3
"""Checks the escrow proposal in docs/ADR/0059 by trying every schedule in a small model.

    python3 scripts/models/escrow_model.py

One milestone of AMOUNT is locked in a 2-of-3 output (buyer, seller, arbiter). After TIMEOUT blocks
the buyer can take it back alone. An attacker controls some of the three, and chooses every delay of
the honest ones up to a bound. Each check also runs on a broken variant that must fail; a check that
cannot fail proves nothing.

Not modelled: whether an honest arbiter judges correctly, network fees, reorganisations deeper than
CONFIRM, and stolen keys. A pass is no proof of security.
"""
from itertools import combinations, product

AMOUNT, FEE = 100, 5
DELAY = 2      # longest time an honest party is offline or a message is held back
WINDOW = 3     # blocks the buyer has to complain after delivery
CONFIRM = 2    # longest time until a transaction is final
DELIVER = 4    # agreed delivery time
SAFE_TIMEOUT = DELIVER + WINDOW + 3 * DELAY + CONFIRM + 1


def can_spend(keys, height, timeout, internal_key=None):
    """Who can move the locked coins with these keys?"""
    return (len(keys & {"B", "S", "A"}) >= 2
            or (timeout is not None and "B" in keys and height >= timeout)
            or (internal_key is not None and internal_key in keys))


def honest_seller(timeout, evil_buyer, arbiter):
    """Good work. Returns every amount the seller can end up with."""
    results = set()
    for sent, notice, call, decide, confirm in product(
            range(DELIVER + 1), range(DELAY + 1), range(DELAY + 1), range(DELAY + 1), range(CONFIRM + 1)):
        seen = sent + notice
        if not evil_buyer:
            # The buyer checks the work and signs the release together with the seller.
            final, pay = seen + confirm, AMOUNT
        elif arbiter == "honest":
            # The buyer stays silent or complains. Silence is the slower case for the seller.
            final, pay = seen + WINDOW + call + decide + confirm, AMOUNT - FEE
        else:
            # Arbiter gone or on the buyer's side.
            results.add(0)
            continue
        # A release that is not final when the timeout opens can lose the race.
        results.add(pay if timeout is None or final < timeout else 0)
    return results


def honest_buyer(timeout, evil_seller, arbiter):
    """Bad or missing work. Returns every amount the buyer can get back; None = stuck for ever."""
    if not evil_seller:
        return {AMOUNT}
    if arbiter == "evil":
        return {0}
    results = {AMOUNT if timeout is not None else None}      # nothing delivered, or arbiter gone
    if arbiter == "honest":
        results.add(AMOUNT - FEE)                            # arbiter agrees with the buyer
    return results


def check_keys():
    for size in (0, 1):
        for keys in combinations("BSA", size):
            assert not can_spend(set(keys), SAFE_TIMEOUT - 1, SAFE_TIMEOUT), keys
    assert not can_spend({"A"}, 10**6, SAFE_TIMEOUT), "the arbiter alone never gets the money"
    assert not can_spend({"S"}, 10**6, SAFE_TIMEOUT)
    assert can_spend({"B"}, SAFE_TIMEOUT, SAFE_TIMEOUT)
    assert can_spend({"S"}, 0, SAFE_TIMEOUT, internal_key="S"), "control: a known internal key steals"
    print("keys      nobody spends alone before the timeout; afterwards only the buyer")


def check_timeout():
    ok = [t for t in range(1, SAFE_TIMEOUT + 6) if min(honest_seller(t, True, "honest")) > 0]
    assert ok[0] == SAFE_TIMEOUT, (ok[0], SAFE_TIMEOUT)
    assert 0 in honest_seller(SAFE_TIMEOUT - 1, True, "honest"), "control: one block less loses"
    print(f"timeout   {SAFE_TIMEOUT} blocks is the smallest safe value here; {SAFE_TIMEOUT - 1} loses the seller's pay")


def check_outcomes():
    t = SAFE_TIMEOUT
    assert honest_seller(t, False, "honest") == {AMOUNT}
    assert honest_seller(t, True, "honest") == {AMOUNT - FEE}
    assert honest_buyer(t, True, "honest") == {AMOUNT, AMOUNT - FEE}
    assert honest_buyer(t, True, "gone") == {AMOUNT}
    assert honest_buyer(None, True, "gone") == {None}, "control: no timeout leaves the money stuck"
    print("outcomes  with an honest arbiter the honest side loses at most the fee")
    assert honest_seller(t, True, "gone") == {0}
    assert honest_seller(t, True, "evil") == {0} and honest_buyer(t, True, "evil") == {0}
    print("          LIMIT: arbiter bought by one side, or gone while the buyer cheats: all of it is lost")


def worst_loss(contracts, limit_per_arbiter, limit_total, arbiters):
    """Largest loss when every arbiter and counterparty is the attacker, under the owner's limits."""
    total = 0
    used = dict.fromkeys(range(arbiters), 0)
    for n in range(contracts):
        arbiter = n % arbiters
        if limit_per_arbiter is not None and used[arbiter] + AMOUNT > limit_per_arbiter:
            continue
        if limit_total is not None and total + AMOUNT > limit_total:
            continue
        used[arbiter] += AMOUNT
        total += AMOUNT
    return total


def check_limits():
    assert worst_loss(50, None, None, 1) == 50 * AMOUNT, "control: per-contract limits alone add up"
    assert worst_loss(50, 300, None, 1) == 300
    assert worst_loss(50, 300, None, 10) == 3000, "control: ten names of one arbiter get ten limits"
    assert worst_loss(50, 300, 500, 10) == 500
    print("limits    only the total limit holds against one arbiter with many names")


def paid(rails_exclusive):
    """Highest sum a cheating seller gets for one milestone with an escrow and an invoice."""
    escrow, invoice = AMOUNT, AMOUNT
    return max(escrow, invoice) if rails_exclusive else escrow + invoice


def check_double_payment():
    assert paid(False) == 2 * AMOUNT, "control: both rails open pays twice"
    assert paid(True) == AMOUNT
    print("payment   a milestone in escrow must be closed for invoices, or it is paid twice")


def deliveries(maximum, complaints):
    """Times an honest seller works when the buyer complains every time."""
    done = 1
    for _ in range(complaints):
        if maximum is not None and done > maximum:
            break
        done += 1
    return done


def check_redelivery():
    assert deliveries(None, 1000) == 1001, "control: without a maximum the buyer gets endless work"
    assert deliveries(1, 1000) == 2
    print("redeliver a fixed maximum bounds the free work a buyer can demand")


if __name__ == "__main__":
    for check in (check_keys, check_timeout, check_outcomes, check_limits,
                  check_double_payment, check_redelivery):
        check()
    print("all checks hold, all broken variants fail")
