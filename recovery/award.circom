pragma circom 2.2.0;
include "./poseidon.circom";

template Unsigned(n) {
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

// Check both sides of the remainder bound, including when n is zero.
// A denominator of zero has no nonnegative remainder strictly below it.
template Floor(width) {
    signal input n;
    signal input d;
    signal output q;
    q <-- n \ d;
    component quotient = Unsigned(64);
    component low = Unsigned(width);
    component high = Unsigned(width);
    quotient.x <== q;
    low.x <== n - q*d;
    high.x <== d - 1 - low.x;
}

template Award() {
    // Two successor indices, two authenticated scores, budget, context limbs.
    signal input facts[7];
    signal input left[4];
    signal input right[4];
    // Holder grants, owner grants, global carry, local residue, binding.
    signal output result[8];

    // Strictly ordered pairs (1,2), (1,3), (2,3).
    (facts[0]-1) * (facts[0]-2) === 0;
    (facts[1]-2) * (facts[1]-3) === 0;
    (facts[0]-1) * (facts[1]-3) === 0;
    signal factor;
    factor <-- facts[0] / (facts[1]-facts[0]);
    factor * (facts[1]-facts[0]) === facts[0];
    signal opening[4];
    component snapshot = Poseidon(7);
    snapshot.inputs[0] <== 4;
    snapshot.inputs[1] <== 3; // Earning day
    snapshot.inputs[2] <== 1; // Policy version
    for (var i=0; i<4; i++) {
        // Interpolate at zero. Only the final word (the blind) is unrestricted.
        opening[i] <== left[i] + factor*(left[i] - right[i]);
        snapshot.inputs[i+3] <== opening[i];
    }
    component binding = Poseidon(7);
    binding.inputs[0] <== 5;
    binding.inputs[1] <== snapshot.out;
    for (var i=2; i<7; i++) binding.inputs[i] <== facts[i];
    result[7] <== binding.out;

    component budget = Unsigned(64);
    budget.x <== facts[4];
    signal total;
    total <== facts[2] + facts[3];
    signal zero;
    zero <-- (total == 0);
    zero * (1-zero) === 0;
    zero * total === 0;
    component score[2];
    component award[2];
    for (var i=0; i<2; i++) {
        score[i] = Unsigned(32);
        score[i].x <== facts[i+2];
        award[i] = Floor(33);
        award[i].n <== facts[4] * facts[i+2];
        award[i].d <== total + zero;
    }
    // 2,000 basis points on node 1. Node 2 has no historical LP.
    component pot = Floor(3);
    pot.n <== award[0].q;
    pot.d <== 5;
    signal supply;
    supply <== opening[0] + opening[1] + opening[2];
    component position[3];
    component share[3];
    for (var i=0; i<3; i++) {
        position[i] = Unsigned(64);
        position[i].x <== opening[i];
        // At most three u64 positions. Products fit in 130 bits.
        share[i] = Floor(66);
        share[i].n <== pot.q * opening[i];
        share[i].d <== supply;
        result[i] <== share[i].q;
    }
    result[3] <== award[0].q - pot.q;
    result[4] <== award[1].q;
    result[5] <== facts[4] - award[0].q - award[1].q;
    result[6] <== pot.q - result[0] - result[1] - result[2];
}

component main {public [facts]} = Award();
