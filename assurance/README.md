# Independent checks

These checks compare the [model](../model/README.md) with code that shares nothing with it. They need no network after installation, no keys and no deployment.

```sh
npm ci --ignore-scripts --prefix assurance
node assurance/encodings.mjs
cargo build --locked --manifest-path model/Cargo.toml
python3 -B assurance/histories.py model/target/debug/vault-model
python3 -B assurance/histories.py model/target/debug/vault-model --histories 60 --faults
```

| Check | What it compares |
| --- | --- |
| [encodings.mjs](encodings.mjs) | Every hash, record, tree, signature and ciphertext in the [vectors](../protocol/v1/vectors.json), with published JavaScript packages. The order of fields is written there a second time. It also follows the roots and totals from one step of the story to the next. |
| [histories.py](histories.py) | Every balance, note and rejection reason in random histories, with [reference.py](reference.py), a second version of the money rules in Python. Use `--histories` for longer runs. |

With `--faults`, the second check puts one deliberate mistake at a time into the Python rules. Each has to be found.

Both versions were written from the same specification by the same author. A mistake in the text, or the same misreading in both, would pass. The checks cover neither the contract, the circuits nor the limits on time. Nobody independent has reviewed them.

## The earlier local profile

`test_acceptance.py` and `test_padding.py` check the signed records and bulletins of the [earlier profile](../protocol/local-v1.json). Run them with `python3 -B -m unittest discover -s assurance -v` after installing the [integration dependencies](../integration/README.md).
