// The circuits that are built: name, file and main component. The close and the
// late award also come in a small size for development.
const { capacity: c, asset, policy, rules_order: rules, quorum } = require("../protocol/v1/profile.json");

const full = { M: c.members, N: c.nodes, O: c.slots, K: c.deposits, R: c.refresh, F: c.forced, P: c.decisions,
    T: c.note_depth };
const small = { M: 4, N: 2, O: 2, K: 2, R: 2, F: 2, P: 1, T: 8 };
// The size the model uses for its prepared closes.
const compact = { M: 8, N: 3, O: 4, K: 4, R: 8, F: 2, P: 2, T: 6 };
const batchDepth = Math.ceil(Math.log2(full.M * (1 + full.P) + 2 * full.O + full.F));
const later = rules.length - 1 - rules.indexOf("clock.day");

const main = (name, ...sizes) => `{public [statement]} = ${name}(${sizes.join(", ")})`;
const close = z => ["close.circom",
    main("Close", z.M, z.N, z.O, z.K, z.R, z.F, z.P, z.T, asset.min_order, policy.no_round_days)];
const award = z => ["award.circom", main("LateAward", z.M, z.N, z.O, z.F, z.P, policy.no_round_days)];

const mains = {
    close_small: close(small),
    close_compact: close(compact),
    close_full: close(full),
    collect: ["collect.circom", main("Collect", batchDepth, full.T)],
    keys: ["keys.circom", main("Keys")],
    challenge: ["challenge.circom", main("Challenge", c.slot_depth, quorum.promises)],
    exit: ["exit.circom", main("Exit", full.M, full.N, c.exit_notes, batchDepth, full.T, later)],
    award_small: award(small),
    award_full: award(full),
};

module.exports = { small, full, mains };
