# Joint witness

Three operators compute the private values of a circom circuit together. Each
holds one share of the inputs, and no single operator can read them. Work that
does not depend on each other goes out in one message, so the operators can be
far apart.

This is a first version, not the operator service. It keeps the circuit and the
REP3 protocol of co-snarks 0.10.0 and calls that library for every operation on
shares.

## How it works

1. `plan` reads the circuit once, with constants for public values and names for
   secret ones, and lists the operations. The order of work never depends on a
   secret, so the list is the same for every input. Operations without a use are
   dropped. The rest go into steps, each as early as its operands allow.
2. The operators follow the plan. Everything in one step that takes one trip
   (products, inverses, openings under a mask) shares one exchange. Bits, zero
   tests and integer divisions take several trips and run beside the steps, on
   six more connections.
3. Powers up to the fifth, as in Poseidon, take one trip and not three. The
   operators prepare a random mask with its powers, open the value minus the
   mask, and compute the power locally.

`plan` walks the circom compiler's tree and not the library's bytecode. The
bytecode leaves out where the components of an array belong and how large their
signals are, and gives wrong values for some arrays. The tree has both.

## Limits

- `===` and `assert` on secret values are not checked during the run. The proof
  enforces `===`, and `prove` returns nothing unless the proof verifies. To find
  a condition that fails, make a plan with `--checks`. That opens whether each
  condition holds, so use it with test data only. An `assert` without a `===`
  is never enforced by a proof, in circom either.
- An integer division of secret values by zero stops ordinary circom. Here it
  gives some value, as in the library, and only the constraints of the circuit
  can reject it. A field division by zero stops the run.
- These are refused with the line of the circuit: `<`, `>`, `<=`, `>=`, `|`,
  `^`, `~` and `<<` on secret values, `&` of two secret values, shifts and powers
  by a secret, an index, a loop or a `return` that depends on a secret, a call
  with secret arguments or an integer division inside a branch on a secret, and
  buses in an array of different templates.
- The protocol is secure against one operator that is curious, not against one
  that sends wrong messages. The library's TLS proves only who listens, not who
  dials in. Do not use it with real data yet.
- Outputs and public inputs become public at the end of the witness step, before
  there is a proof.

## Use

Rust 1.90 or later.

```sh
cargo build --release --locked
plan main.circom day.plan                       # once for each circuit
operator share day.plan input.json share        # writes share0, share1, share2
operator witness party0.toml day.plan share0 witness0       # every operator
operator prove party0.toml day.zkey witness0 proof.json public.json
operator verify day.zkey proof.json public.json
```

`party0.toml` has a `[network]` table as in co-snarks: `my_id`, `bind_addr`,
`key_path`, and `parties` with `id`, `dns_name` and `cert_path`. Its `timeout`
must be longer than the longest computation of another operator (30 s if absent).
The proving key must belong to the circuit compiled with `circom --O2`.

`plan` links the circom compiler, which is GPL-3.0. An operator needs only the
plan. `cargo build --release --locked --no-default-features --bin operator`
leaves the compiler out.

## Tests

`cargo test --locked` compares every value with ordinary circom for the circuits
in `tests/circuits`, among them the arrays that the library gets wrong.

A whole day is compared from a directory with `main.circom`, `input.json` and
the witness of ordinary circom:

```sh
circom main.circom --r1cs --wasm --O2
snarkjs wtns calculate main_js/main.wasm input.json day.wtns
snarkjs wtns export json day.wtns witness.json
WITNESS_DAY=$PWD WITNESS_ROUND_TRIPS_MS=0,1,20 \
  cargo test --release --locked --test witness day -- --ignored --nocapture
```

The three operators are then threads of one process. Every message arrives half
a round trip after it was sent, whatever its size, so the time leaves out limits
on bandwidth. `dependent_trips` is the longest chain of messages that wait for
each other.
