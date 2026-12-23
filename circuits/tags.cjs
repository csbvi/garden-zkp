// Writes lib/tags.circom from the profile. `node tags.cjs --check` only compares.
const { readFileSync, writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { tags } = require("../protocol/v1/profile.json");

const value = name => BigInt("0x" + Buffer.from(name, "ascii").toString("hex"));
const line = name => `function ${name.replace("-", "_")}_TAG() { return ${value(name)}; }`;
const text = `pragma circom 2.2.0;
// Written by tags.cjs from the profile: the ASCII bytes of each name.

// Hashed one field at a time, format H.
${tags.H.map(line).join("\n")}

// Hashed up to 16 fields at a time, format W.
${tags.W.map(line).join("\n")}
`;
const path = join(__dirname, "lib/tags.circom");
if (process.argv[2] !== "--check") writeFileSync(path, text);
else if (readFileSync(path, "utf8") !== text) throw new Error("lib/tags.circom differs from the profile");
