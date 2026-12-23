// node compile.cjs NAME OUT: builds one circuit into OUT and prints its size
// and fingerprint. A change to the constraints changes the fingerprint.
const { createHash } = require("node:crypto");
const { closeSync, openSync, readSync } = require("node:fs");
const { compile } = require("./build.cjs");
const { mains } = require("../sizes.cjs");

const [name, out] = process.argv.slice(2);
const start = Date.now();
const circuit = compile(name, ...mains[name], { out });
const hash = createHash("sha256"), file = openSync(circuit.r1cs), part = Buffer.alloc(1 << 24);
for (let n; (n = readSync(file, part)) > 0;) hash.update(part.subarray(0, n));
closeSync(file);
console.log(JSON.stringify({ name, constraints: circuit.constraints, fingerprint: hash.digest("hex"),
    seconds: (Date.now() - start) / 1000 }));
