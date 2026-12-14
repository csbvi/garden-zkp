"""Local collaborative award proof. Mask every result until all proof checks pass."""
from contextlib import contextmanager, nullcontext
from hashlib import sha256
import json
from pathlib import Path
from secrets import randbelow
import shutil
import sys
from tempfile import TemporaryDirectory

from integration.records import canonical, require, uint
from proof.roots import commit, split
from proof.run import execute, merge, network, setup, share, three
from .shares import PRIME, select

HERE = Path(__file__).resolve().parent
CIRCUIT = ('close.circom', 'poseidon.circom', 'poseidon_constants.circom')


@contextmanager
def prepare():
    """Compile once per suite in a fresh directory with a separate disposable key."""
    modules = Path(shutil.which('circom2')).parent.parent
    with TemporaryDirectory(prefix='award-key-') as directory:
        work = Path(directory)
        # Use the scratch filenames expected by the shared proof tooling.
        shutil.copyfile(HERE / 'award.circom', work / CIRCUIT[0])
        for lib in CIRCUIT[1:]:
            shutil.copyfile(modules / 'circomlib/circuits' / lib, work / lib)
        execute(work, 'circom2', CIRCUIT[0], '--r1cs', '--O2')
        circuit = sha256((work / 'close.r1cs').read_bytes()).hexdigest()
        key = setup(work, power=12)
        print(f'Award R1CS sha256 {circuit}, disposable VK sha256 {key}', flush=True)
        yield work


@contextmanager
def _source(work):
    # Only the three .shared files leave each input directory.
    with TemporaryDirectory(dir=work) as directory:
        source = Path(directory)
        for file in CIRCUIT:
            (source / file).hardlink_to(work / file)
        yield source
        for path in source.glob('*.shared'):
            path.rename(work / path.name)


def _split(work, facts, side, basis, successor):
    with _source(work) as source:
        request = dict(work=str(source), facts=facts, side=side, basis=basis,
                       secret=successor.key.private_bytes_raw().hex(),
                       ciphertext=successor.ciphertext.hex())
        execute(HERE.parent, sys.executable, '-B', '-m', 'recovery.shares', data=canonical(request))


def _verify(work, facts, binding, entry_root):
    masked = None
    for i in range(3):
        public = f'public{i}.json'
        vector = json.loads((work / public).read_text())
        require(len(vector) == 15 and vector[8:] == list(map(str, [binding, entry_root, *facts])))
        values = [int(word) for word in vector[:8]]
        require(vector[:8] == list(map(str, values)) and all(0 <= v < PRIME for v in values))
        require(masked is None or masked == values)
        verified = execute(work, 'snarkjs', 'groth16', 'verify', 'vk.json', public, f'proof{i}.json')
        require('OK!' in verified)
        masked = values
    return masked


def prove(pinned, backups, scores, budget, context, *, keys=None, serial=None, public_proof=None,
          core=0, entry_root=None):
    """Verify a fresh REP3 proof before making grant amounts available to the driver."""
    (i, first), (j, second) = select(pinned, backups)
    require(len(scores) == 2)
    facts = [i, j, uint(budget), *split(context)]
    basis = pinned[0]
    require(uint(core, 254) < PRIME)
    expected = commit([14, core, basis])
    if entry_root is None:
        # Standalone arithmetic controls have no preceding entry proof.
        require(core == 0 and public_proof is None)
        entry_root = expected
    else:
        require(uint(entry_root, 254) == expected)
    scores = [uint(s, 32) for s in scores]
    salt = randbelow(PRIME)
    pads = [randbelow(PRIME) for _ in range(7)]
    decision = commit([11, salt, *scores])
    serial = randbelow(2**128) if serial is None else uint(serial, 128)
    mask = commit([12, *pads, serial])
    binding = commit([5, basis, decision, mask, *facts[2:]])
    with (prepare() if keys is None else nullcontext(keys)) as prepared, \
            TemporaryDirectory(prefix='award-') as directory:
        work = Path(directory)
        for file in (*CIRCUIT, 'close.zkey', 'vk.json'):
            (work / file).hardlink_to(prepared / file)
        _split(work, facts, 'left', basis, first)
        _split(work, facts, 'right', basis, second)
        with _source(work) as source:
            private = dict(scores=scores, scoreSalt=salt, pads=pads, serial=serial, core=core)
            share(source, {'facts': facts}, 'award', private)
        merge(work, 'award')
        network(work)
        three(work, lambda n: ['generate-witness', '--input', f'in{n}', '--out', f'w{n}',
                               '--circuit', CIRCUIT[0], '-O2'])
        three(work, lambda n: ['generate-proof', 'groth16', '--witness', f'w{n}', '--out',
                               f'proof{n}.json', '--zkey', 'close.zkey', '--public-input',
                               f'public{n}.json'])
        verified = _verify(work, facts, binding, entry_root)
        values = [uint((word-pad) % PRIME) for word, pad in zip(verified[:7], pads, strict=True)]
        require(sum(values) == budget)
        require(verified[7] == commit([10, 3, serial, values[2], 0, 345600, 406]))
        if public_proof is not None:
            for name in ('proof0.json', 'public0.json', 'vk.json'):
                public_proof[name] = (work / name).read_bytes()
            public_proof['context'] = context
            public_proof['entry_root'] = entry_root
    return values[:5], values[5], values[6]
