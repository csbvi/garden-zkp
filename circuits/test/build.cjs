// Compiles a circuit into a scratch directory and runs it.
const { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } =
    require("node:fs");
const { spawnSync } = require("node:child_process");
const { tmpdir } = require("node:os");
const { dirname, join } = require("node:path");

const ROOT = join(__dirname, "..");
const LIBRARY = join(dirname(require.resolve("circomlib/package.json")), "circuits");
const COMPILER = process.env.CIRCOM || "circom2";

const built = (name, work) => ({ name, work, r1cs: join(work, `${name}_main.r1cs`),
    wasm: join(work, `${name}_main_js`, `${name}_main.wasm`) });

// `main` is the text after "component main". Every include is found by its file
// name, because the WebAssembly compiler reads only its working directory.
function compile(name, include, main, { out, wasm = true, optimize = "--O2" } = {}) {
    const work = out ?? mkdtempSync(join(tmpdir(), "circuit-"));
    const source = join(work, "source");
    mkdirSync(source, { recursive: true });
    for (const folder of [LIBRARY, join(ROOT, "lib"), join(ROOT, "close"), join(ROOT, "member"), join(ROOT, "pool"),
        join(ROOT, "test")]) {
        if (!existsSync(folder)) continue;
        for (const file of readdirSync(folder).filter(file => file.endsWith(".circom"))) {
            const text = readFileSync(join(folder, file), "utf8");
            writeFileSync(join(source, file), text.replace(/include "(?:.*\/)?([^/"]+)"/g, 'include "$1"'));
        }
    }
    writeFileSync(join(source, `${name}_main.circom`),
        `pragma circom 2.2.0;\ninclude "${include}";\ncomponent main ${main};\n`);
    const flags = [`${name}_main.circom`, "--r1cs", optimize, ...(wasm ? ["--wasm"] : []), "-o", ".."];
    const run = spawnSync(COMPILER, flags, { cwd: source, encoding: "utf8", maxBuffer: 1 << 28 });
    if (run.error) throw run.error;
    if (run.status !== 0) throw new Error(`${name} does not compile\n${(run.stdout + run.stderr).slice(-3000)}`);
    rmSync(source, { recursive: true });
    const count = kind => Number(new RegExp(`\\n${kind} constraints: (\\d+)`).exec(run.stdout)[1]);
    return { ...built(name, work), constraints: count("non-linear") + count("linear") };
}

const whole = x => Array.isArray(x) ? x.map(whole) : typeof x === "object" ?
    Object.fromEntries(Object.entries(x).map(([name, y]) => [name, whole(y)])) : BigInt(x);

async function calculator(circuit) {
    const folder = dirname(circuit.wasm);
    copyFileSync(join(folder, "witness_calculator.js"), join(folder, "witness_calculator.cjs"));
    const start = require(join(folder, "witness_calculator.cjs"));
    const code = readFileSync(circuit.wasm);
    let machine = await start(code);
    return {
        // The whole witness, or null when the constraints refuse the input.
        async witness(input) {
            try {
                return await machine.calculateWitness(whole(input), true);
            } catch (error) {
                if (!/Assert Failed/.test(error.message)) throw error;
                machine = await start(code); // a failed run leaves its state behind
                return null;
            }
        },
    };
}

module.exports = { built, compile, calculator };
