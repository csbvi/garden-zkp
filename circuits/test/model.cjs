// node model.cjs PROGRAM [WORK]: gives every input the model has prepared to its
// circuit. PROGRAM is the model's built binary. With WORK, the closes at the full
// size, as built there by compile.cjs. Otherwise every circuit at the model's
// compact size.
const { execFileSync } = require("node:child_process");
const { rmSync } = require("node:fs");
const { built, compile, calculator } = require("./build.cjs");
const { mains } = require("../sizes.cjs");

const [program, work] = process.argv.slice(2);
const model = (...given) => execFileSync(program, given, { encoding: "utf8", maxBuffer: 1 << 28 });

const size = work ? [] : ["compact"];

async function run(name, inputs) {
    const main = work ? `${name}_full` : name === "keys" ? name : `${name}_compact`;
    const circuit = work ? built(main, work) : compile(main, ...mains[main]);
    const machine = await calculator(circuit);
    for (const [step, read] of inputs) {
        const input = JSON.parse(read());
        if (!await machine.witness(input)) throw new Error(`refused: ${step}`);
        input.statement = String(BigInt(input.statement) + 1n);
        if (await machine.witness(input)) throw new Error(`accepted with another statement: ${step}`);
    }
    console.log(`${name}: ${inputs.length} inputs of the model accepted`);
    if (!work) rmSync(circuit.work, { recursive: true });
}

async function all() {
    const closes = model("closes", ...size).trim().split("\n");
    await run("close", closes.map(step => [step, () => model("witness", ...size, step)]));
    if (work) return;
    for (const name of ["keys", "collect", "exit", "award"]) {
        const inputs = model("inputs", ...size, name).trim().split("\n");
        await run(name, inputs.map((input, i) => [`${name} ${i}`, () => input]));
    }
}

all().then(() => process.exit(0), error => {
    console.error(error);
    process.exit(1);
});
