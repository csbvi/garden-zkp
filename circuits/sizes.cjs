// The circuits that are built: name, file and main component. Each comes at the
// size of the profile and at the development size of small.json. `keys` has no
// sizes, so one circuit serves both.
const profile = require("../protocol/v1/profile.json");
const development = require("./small.json");
const { asset, policy, rules_order: rules, quorum } = profile;

const sizes = c => ({ M: c.members, N: c.nodes, O: c.slots, K: c.deposits, R: c.refresh, F: c.forced, P: c.decisions,
    T: c.note_depth, E: c.exit_notes, D: c.key_depth, S: c.slot_depth });
const full = sizes(profile.capacity);
const small = sizes(development.capacity);
// The size the model uses for its prepared histories.
const compact = { M: 8, N: 3, O: 4, K: 4, R: 8, F: 2, P: 2, T: 6, E: 8, D: 3, S: 2 };

const places = z => z.M * (1 + z.P) + 2 * z.O + z.F;
const batchDepth = z => Math.ceil(Math.log2(places(z)));
const later = rules.length - 1 - rules.indexOf("clock.day");

const main = (name, ...given) => `{public [statement]} = ${name}(${given.join(", ")})`;
const close = z => ["close.circom",
    main("Close", z.M, z.N, z.O, z.K, z.R, z.F, z.P, z.T, asset.min_order, policy.no_round_days)];
const mains = { keys: ["keys.circom", main("Keys")] };
for (const [size, z] of Object.entries({ small, full, compact })) {
    mains[`close_${size}`] = close(z);
    mains[`collect_${size}`] = ["collect.circom", main("Collect", batchDepth(z), z.T)];
    mains[`exit_${size}`] = ["exit.circom", main("Exit", z.M, z.N, z.E, batchDepth(z), z.T, later)];
    mains[`challenge_${size}`] = ["challenge.circom", main("Challenge", z.S, quorum.promises)];
    mains[`award_${size}`] = ["award.circom", main("LateAward", z.M, z.N, z.O, z.F, z.P, policy.no_round_days)];
}

// The pools, measured in assurance/pools. Every tree has the same depth, and an
// epoch is a week.
const pool = { D: 32, NOTES: 8, RECORDS: 5, STEP: 7 };
const pooled = (name, ...given) => `{public [point]} = ${name}(${given.join(", ")})`;
Object.assign(mains, {
    pool_stake: ["stake.circom", pooled("StakeCash", pool.D)],
    pool_claim: ["claim.circom", pooled("Claim", pool.D, pool.STEP)],
    pool_notes: ["append.circom", pooled("Append", pool.NOTES, pool.D, 1)],
    pool_records: ["append.circom", pooled("Append", pool.RECORDS, pool.D, 5)],
});

// The settings in the order the vault hashes them, with one of its two clocks.
function settings(z, clock) {
    const groups = { ...profile, clock: profile.clocks[clock],
        capacity: z === small ? development.capacity : profile.capacity };
    return rules.map(name => {
        const [group, item] = name.split(".");
        return BigInt(groups[group][item]);
    });
}
// The written vault settings must be these.
for (const clock of ["daily", "short"]) {
    const { vault } = development, written = { ...vault.settings, ...vault.clocks[clock] };
    const right = settings(small, clock);
    if (Object.keys(written).join() !== rules.join() || Object.values(written).some((x, i) => BigInt(x) !== right[i])) {
        throw new Error(`small.json has other vault settings for the ${clock} clock`);
    }
}

module.exports = { small, full, pool, mains, places, batchDepth, settings };
