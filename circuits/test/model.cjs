// node model.cjs PROGRAM [WORK]: gives every close the model has prepared to the
// circuit. PROGRAM is the model's built binary. With WORK, the full size as
// built there by compile.cjs, and otherwise the model's compact size.
const { execFileSync } = require("node:child_process");
const { rmSync } = require("node:fs");
const { built, compile, calculator } = require("./build.cjs");
const { mains } = require("../sizes.cjs");

const [program, work] = process.argv.slice(2);
const model = (...given) => execFileSync(program, given, { encoding: "utf8", maxBuffer: 1 << 28 });

const size = work ? [] : ["compact"];

async function run() {
    const circuit = work ? built("close_full", work) : compile("close_compact", ...mains.close_compact);
    const machine = await calculator(circuit);
    const names = model("closes", ...size).trim().split("\n");
    for (const name of names) {
        const input = JSON.parse(model("witness", ...size, name));
        if (!await machine.witness(input)) throw new Error(`refused: ${name}`);
        input.statement = String(BigInt(input.statement) + 1n);
        if (await machine.witness(input)) throw new Error(`accepted with another statement: ${name}`);
        console.log(name);
    }
    console.log(`${names.length} closes of the model accepted`);
    if (!work) rmSync(circuit.work, { recursive: true });
}

run().then(() => process.exit(0), error => {
    console.error(error);
    process.exit(1);
});
