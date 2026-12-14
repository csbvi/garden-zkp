"""Independent formulas for the two scenarios. No dependency on the model or verifier."""

from decimal import Decimal, ROUND_HALF_UP
from hashlib import sha256


def duration(bps):
    if not 800 <= bps <= 2000:
        raise ValueError("fee outside policy")
    interpolated = Decimal(800) - Decimal(bps - 800) * 675 / 1200
    return int(interpolated.to_integral_value(rounding=ROUND_HALF_UP))


def split(pot, weights):
    total = sum(weights)
    return [divmod(pot * weight, total)[0] for weight in weights]


def trace(scenario):
    opening = list(map(int, scenario["holders"]))
    a, b = opening
    entry, budget, rate = map(int, (scenario["entry"], scenario["budget"], scenario["payback"]))
    fees = list(map(int, scenario["fees"]))
    points = list(map(int, scenario["scores"]))
    payload = [a, b, entry, budget, *fees, *points, rate]
    digest = sha256(b"vault/model/input/v1" + b"".join(n.to_bytes(16, "big") for n in payload))
    term = duration(fees[0])
    fee = entry * fees[0] // 10000
    fee_grants = split(fee, opening)
    lp = [a, b, entry - fee]
    gross_a, gross_b = split(budget, points)
    payback = gross_a * rate // 10000
    awards = [gross_a - payback, *split(payback, lp), gross_b]
    carry = budget - gross_a - gross_b
    local = fee - sum(fee_grants)
    dust = local + budget - carry - sum(awards)
    days = [0, 1, 121, 122, 122, 203, 406]
    vested = [awards[3] * min(elapsed, term) // term for elapsed in days]
    deltas = [v - old for v, old in zip(vested, [0] + vested)]
    seed, principal = sum(opening), sum(lp)
    capital, backing = seed + entry, seed + entry + budget

    def row(event, actual, *, U=0, F=0, T=0, cash=0, principal=0, pending=0,
            carry=0, unpaid=0, residue=0):
        ledger = cash + principal + pending + carry + unpaid + residue
        if ledger != actual - U - F - T or not 0 <= actual < 2**64:
            raise ValueError(f"unbalanced {event}")
        values = dict(actual=actual, U=U, F=F, T=T, Q=0, L=ledger, cash=cash,
                      principal=principal, pending=pending, carry=carry, unpaid=unpaid, residue=residue)
        return {"event": event, **{k: str(v) for k, v in values.items()}}

    earned = dict(unpaid=sum(fee_grants), residue=local)
    journal = [
        row("offers", 0),
        row("seed_deposit", seed, U=seed),
        row("seed_import", seed, cash=seed),
        row("seed", seed, principal=seed),
        row("transfer", seed, principal=seed),
        row("entry_deposit", capital, principal=seed, U=entry),
        row("entry_import", capital, principal=seed, cash=entry),
        row("entry", capital, principal=principal, **earned),
        row("funding", backing, principal=principal, F=budget, **earned),
        row("reserve", backing, principal=principal, pending=budget, **earned),
    ]
    total = sum(fee_grants) + sum(awards)
    observations = [("award", 0, 0)] + [(f"vest_{d}", v, d) for d, v in zip(days, vested)]
    for event, paid, elapsed in observations:
        # The next close consumes global dust into a new pending budget.
        pending = carry if elapsed else 0
        journal.append(row(event, backing, principal=principal, unpaid=total-paid,
                           carry=carry-pending, pending=pending, residue=dust, cash=paid))

    redeemed = entry // 5
    ticket = redeemed * 3 // 5
    remaining = dict(principal=principal-redeemed, pending=budget, **earned)
    freeze = [
        row("redeem", backing, cash=redeemed, **remaining),
        row("ticket_frozen", backing, cash=redeemed-ticket, T=ticket, **remaining),
        row("collect", backing-ticket, cash=redeemed-ticket, **remaining),
        row("exit", backing-redeemed, **remaining),
    ]
    vectors = dict(fees=fee_grants, awards=awards, lp=lp, days=days, vested=vested, increments=deltas)
    return {"input_sha256": digest.hexdigest(), "journal": journal, "freeze": freeze,
            **{key: list(map(str, values)) for key, values in vectors.items()}}


def decode(fields, payload):
    """Read the prescribed byte layout without relying on a production decoder."""
    limits = {"address": 2**251 - 256, "felt252": 2**251 + 17 * 2**192 + 1}
    result = {}
    for name, kind in fields:
        limit = limits[kind] if kind in limits else 2**int(kind.removeprefix("u"))
        size = 16 if limit <= 2**128 else 32
        if len(payload) < size or name in result:
            raise ValueError("missing or duplicate field")
        part, payload = payload[:size], payload[size:]
        n = int.from_bytes(part[16:] + part[:16], "big")
        if n >= limit or (kind == "address" and n == 0):
            raise ValueError(name)
        result[name] = str(n)
    if payload:
        raise ValueError("trailing data")
    return result


def completions(slots):
    # Use a separately sorted release schedule. Ties favor original awards.
    ready = [(d + 1 + (7 if d % 47 == 0 else 0), d) for d in range(825)]
    ready.extend((d, 10000 + d) for d in range(100, 825, 100))
    ready.sort(reverse=True)
    order = []
    for now in range(825):
        if 80 <= now < 90:
            continue
        for _ in range(slots):
            if ready and ready[-1][0] <= now:
                order.append(now * 100000 + ready.pop()[1])
    return order
