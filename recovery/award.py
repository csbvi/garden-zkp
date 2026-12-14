"""Local collaborative award proof. Only the result vector goes to the packager."""
from contextlib import contextmanager, nullcontext
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory

from integration.records import canonical, require, uint
from proof.roots import commit, split
from proof.run import execute, merge, network, setup, three
from .shares import select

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
        key = setup(work, power=11)
        print(f'Award R1CS sha256 {circuit}, disposable VK sha256 {key}', flush=True)
        yield work


def _split(work, facts, side, basis, successor):
    # Give each splitter a separate input directory and one key through stdin.
    # Only the three .shared files leave that directory.
    with TemporaryDirectory(dir=work) as directory:
        source = Path(directory)
        for file in CIRCUIT:
            (source / file).hardlink_to(work / file)
        request = dict(work=directory, facts=facts, side=side, basis=basis,
                       secret=successor.key.private_bytes_raw().hex(),
                       ciphertext=successor.ciphertext.hex())
        execute(HERE.parent, sys.executable, '-B', '-m', 'recovery.shares', data=canonical(request))
        for path in source.glob('*.shared'):
            path.rename(work / path.name)


def _verify(work, facts, binding):
    grants = None
    for i in range(3):
        public = f'public{i}.json'
        vector = json.loads((work / public).read_text())
        require(len(vector) == 15 and vector[7:] == list(map(str, [binding, *facts])))
        values = [uint(int(word)) for word in vector[:7]]
        require(vector[:7] == list(map(str, values)) and sum(values) == facts[4])
        require(grants is None or grants == values)
        verified = execute(work, 'snarkjs', 'groth16', 'verify', 'vk.json', public, f'proof{i}.json')
        require('OK!' in verified)
        grants = values
    return grants[:5], grants[5], grants[6]


def prove(pinned, backups, scores, budget, context, *, keys=None):
    """Verify a fresh REP3 proof before making grant amounts available to the driver."""
    (i, first), (j, second) = select(pinned, backups)
    require(len(scores) == 2)
    facts = [i, j, *(uint(s, 32) for s in scores), uint(budget), *split(context)]
    basis = pinned[0]
    binding = commit([5, basis, *facts[2:]])
    with (prepare() if keys is None else nullcontext(keys)) as prepared, \
            TemporaryDirectory(prefix='award-') as directory:
        work = Path(directory)
        for file in (*CIRCUIT, 'close.zkey', 'vk.json'):
            (work / file).hardlink_to(prepared / file)
        _split(work, facts, 'left', basis, first)
        _split(work, facts, 'right', basis, second)
        merge(work)
        network(work)
        three(work, lambda n: ['generate-witness', '--input', f'in{n}', '--out', f'w{n}',
                               '--circuit', CIRCUIT[0], '-O2'])
        three(work, lambda n: ['generate-proof', 'groth16', '--witness', f'w{n}', '--out',
                               f'proof{n}.json', '--zkey', 'close.zkey', '--public-input',
                               f'public{n}.json'])
        return _verify(work, facts, binding)
