// The arithmetic of rewards for the tests, written from protocol/v1.
const { profile } = require("./crypto.cjs");
const NO_ROUND = BigInt(profile.policy.no_round_days);
const sum = list => list.reduce((a, b) => a + b, 0n);

// floor(pool * units / sum of units) for each, and what is left.
function share(pool, units) {
    const all = sum(units);
    const grants = units.map(x => all ? pool * x / all : 0n);
    return { grants, left: pool - sum(grants) };
}

function award({ pot, points, active, lp, owner, payback, duration }) {
    const gross = share(pot, points.map((x, i) => active[i] ? x : 0n));
    const own = [...gross.grants], days = own.map(() => NO_ROUND);
    let residue = 0n;
    const shares = own.map(() => []);
    owner.forEach((who, n) => {
        const backing = lp.map(row => row[n]), i = Number(who) - 1;
        const back = i >= 0 && sum(backing) ? gross.grants[i] * payback[n] / 10000n : 0n;
        if (i >= 0) {
            own[i] -= back;
            days[i] = duration[n];
        }
        const split = share(back, backing);
        split.grants.forEach((x, h) => shares[h].push(x));
        residue += split.left;
    });
    return { shares, own, days, carry: gross.left, residue };
}

const vested = (elapsed, durations, amounts) =>
    sum(amounts.map((x, n) => x * (elapsed < durations[n] ? elapsed : durations[n]) / durations[n]));

module.exports = { share, award, vested, sum, NO_ROUND };
