// The encodings of the protocol for the tests, written from protocol/v1.
const lite = require("poseidon-lite");
const { Base8, addPoint, mulPointEscalar } = require("@zk-kit/baby-jubjub");
const { poseidonEncrypt } = require("@zk-kit/poseidon-cipher");
const { createHash } = require("node:crypto");
const profile = require("../../protocol/v1/profile.json");

const FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const ORDER = 2736030358979909402780800718157159386076813972158567259200215660948447373041n;

// Days repeat most of their hashes, so results are kept.
const known = new Map();
function poseidon(fields) {
    const key = fields.join();
    let hash = known.get(key);
    if (hash === undefined) {
        if (known.size > 1e6) known.clear();
        known.set(key, hash = lite["poseidon" + fields.length](fields.map(BigInt)));
    }
    return hash;
}
const P = (a, b) => poseidon([a, b]);
const tag = name => BigInt("0x" + Buffer.from(name, "ascii").toString("hex"));

function H(name, ...x) {
    if (!profile.tags.H.includes(name)) throw new Error(name);
    return x.reduce(P, P(tag(name), x.length));
}

function W(name, ...x) {
    if (!profile.tags.W.includes(name)) throw new Error(name);
    const hash = fields => {
        while (fields.length < 3) fields.push(0n);
        return poseidon(fields);
    };
    const fields = [tag(name), ...x];
    let digest = hash(fields.splice(0, 16));
    while (fields.length) digest = hash([digest, ...fields.splice(0, 15)]);
    return digest;
}

// pack([value, bits], ...) with the first field in the lowest bits.
function pack(...fields) {
    let word = 0n, shift = 0n;
    for (const [value, bits] of fields) {
        if (BigInt(value) < 0n || BigInt(value) >> BigInt(bits)) throw new Error("field too wide");
        word += BigInt(value) << shift;
        shift += BigInt(bits);
    }
    return word;
}

const chunks = (list, n) => Array.from({ length: Math.ceil(list.length / n) }, (_, i) => list.slice(n*i, n*i + n));
const pack64 = list => chunks(list, 3).map(part => pack(...part.map(x => [x, 64])));
const depth = n => Math.ceil(Math.log2(n));

// All levels of a tree with the given leaves on the left.
function tree(leaves, levels = depth(leaves.length)) {
    const nodes = [leaves.map(BigInt)];
    let blank = 0n;
    for (let l = 0; l < levels; l++) {
        const row = nodes[l], up = [];
        for (let i = 0; i < Math.max(row.length, 1); i += 2) up.push(P(row[i] ?? blank, row[i+1] ?? blank));
        nodes.push(up);
        blank = P(blank, blank);
    }
    return nodes;
}

const rootOf = (leaves, levels) => tree(leaves, levels).at(-1)[0];

function pathOf(nodes, index) {
    let blank = 0n;
    return nodes.slice(0, -1).map((row, l) => {
        const sibling = row[(index >> l) ^ 1] ?? blank;
        blank = P(blank, blank);
        return sibling;
    });
}

const point = secret => mulPointEscalar(Base8, secret);

function sign(secret, message) {
    const signer = point(secret);
    const seed = createHash("sha512").update(`${secret} ${message}`).digest("hex");
    const r = BigInt("0x" + seed) % ORDER;
    const R = point(r);
    const h = poseidon([...R, ...signer, message]);
    return [...R, (r + 8n * h * secret) % ORDER];
}

function verify(signer, message, [x, y, S]) {
    const curve = (168700n*x*x + y*y - 1n - 168696n*x*x*y*y) % FIELD === 0n;
    if (!curve || S >= ORDER) return false;
    const h = poseidon([x, y, ...signer, message]);
    const left = point(S), right = addPoint([x, y], mulPointEscalar(signer, 8n*h));
    return left[0] === right[0] && left[1] === right[1];
}

module.exports = { FIELD, ORDER, poseidon, P, H, W, pack, pack64, tree, rootOf, pathOf, depth, point, sign, verify,
    shared: mulPointEscalar, encrypt: poseidonEncrypt, tag, profile };
