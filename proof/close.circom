pragma circom 2.2.0;
include "./poseidon.circom";

// x is an integer if and only if it equals its unique little-endian expansion
// of this length. All products and differences below use at most 129 bits.
template Bounded(n) {
    signal input x;
    signal bits[n];
    var sum = 0;
    for (var i=0; i<n; i++) {
        bits[i] <-- (x >> i) & 1;
        bits[i] * (1 - bits[i]) === 0;
        sum += bits[i] * (1 << i);
    }
    x === sum;
}

// One accepted entry and seven dummies. The source commitments are public
// inputs to the experiment. Setup is independent of the orders and records.
template Close() {
    signal input publicWords[53];
    signal input commitments[3];
    signal input holders[2];
    signal input grant[2];
    signal input openingSalt;
    signal input mask[8];
    signal input gross[8];
    signal input accepted[8];
    signal input charge;
    signal input net;
    signal input entrySalt;

    publicWords[0] === 370463296596; // VAULT
    publicWords[1] === 1;
    publicWords[2] === 393402133025997798000961; // SN_SEPOLIA
    publicWords[3] === 0;
    publicWords[10] === 1;
    publicWords[11] === 1;
    publicWords[14] === (publicWords[13] + 1) * 86400;
    publicWords[40] === publicWords[14];
    publicWords[27] === publicWords[26] + 1;
    publicWords[29] === publicWords[28];
    publicWords[33] === 0;
    publicWords[48] === 0;
    publicWords[17] + publicWords[32] + publicWords[33] === publicWords[43] + publicWords[48];

    // Both opening positions are u64 below. Once deposits and the successor
    // fit u64, conservation bounds their sum and each prior liability too.
    // charge - 1 in [0,2^64) and the strict floor bound force 0 < charge
    // < gross, hence net is positive and bounded without another split.
    component deposit = Bounded(64);
    component successor = Bounded(64);
    component positiveFee = Bounded(64);
    deposit.x <== publicWords[32];
    successor.x <== publicWords[43];
    positiveFee.x <== charge - 1;

    var active = 0;
    var slots = 0;
    var total = 0;
    for (var i=0; i<8; i++) {
        mask[i] * (1-mask[i]) === 0;
        // Keep acceptance as a separate constrained wire for hostile-witness tests.
        accepted[i] * accepted[i] === mask[i];
        accepted[i] * (1-accepted[i]) === 0;
        gross[i] === mask[i] * publicWords[32];
        active += mask[i];
        slots += (1 << i) * mask[i];
        total += gross[i];
    }
    active === 1;
    total === charge + net;
    // charge = floor(gross * 1500 / 10000)
    component low = Bounded(14);
    component high = Bounded(14);
    low.x <== total * 1500 - charge * 10000;
    high.x <== 9999 - low.x;

    holders[0] + holders[1] === publicWords[17];
    component allocation[2][4];
    signal remainder[2];
    signal numerator[2];
    for (var i=0; i<2; i++) {
        for (var j=0; j<4; j++) allocation[i][j] = Bounded(64);
        allocation[i][0].x <== holders[i];
        allocation[i][1].x <== grant[i];
        // Only opening units earn. Check both sides of each integer floor.
        numerator[i] <== charge * holders[i];
        remainder[i] <== numerator[i] - grant[i] * publicWords[17];
        allocation[i][2].x <== remainder[i];
        allocation[i][3].x <== publicWords[17] - 1 - remainder[i];
    }
    signal dust;
    dust <== charge - grant[0] - grant[1];
    dust * (1-dust) === 0;
    holders[0] + holders[1] + net + grant[0] + grant[1] + dust === publicWords[43];

    // Four ordered public chunks, without reducing any 256-bit word as a unit.
    component chunk[4];
    for (var i=0; i<4; i++) {
        chunk[i] = Poseidon(14);
        for (var j=0; j<14; j++) {
            var k = 14*i+j;
            if (k < 53) chunk[i].inputs[j] <== publicWords[k];
            else chunk[i].inputs[j] <== 0;
        }
    }
    component opening = Poseidon(6);
    opening.inputs[0] <== 1;
    opening.inputs[1] <== openingSalt;
    opening.inputs[2] <== chunk[0].out;
    opening.inputs[3] <== chunk[1].out;
    opening.inputs[4] <== holders[0];
    opening.inputs[5] <== holders[1];
    opening.out === commitments[0];

    component order = Poseidon(6);
    order.inputs[0] <== 2;
    order.inputs[1] <== entrySalt;
    order.inputs[2] <== chunk[2].out;
    order.inputs[3] <== slots;
    order.inputs[4] <== total;
    order.inputs[5] <== 1500;
    order.out === commitments[1];

    component outputNote = Poseidon(8);
    outputNote.inputs[0] <== 3;
    outputNote.inputs[1] <== openingSalt;
    outputNote.inputs[2] <== chunk[3].out;
    outputNote.inputs[3] <== net;
    outputNote.inputs[4] <== charge;
    outputNote.inputs[5] <== grant[0];
    outputNote.inputs[6] <== grant[1];
    outputNote.inputs[7] <== dust;
    outputNote.out === commitments[2];
}

component main {public [publicWords, commitments]} = Close();
