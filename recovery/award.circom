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
    // Two successor indices, budget, context limbs.
    signal input facts[5];
    signal input scores[2];
    signal input scoreSalt;
    signal input pads[7];
    signal input serial;
    signal input core;
    signal input left[4];
    signal input right[4];
    // Masked values, third grant, source binding and prior entry root.
    signal output result[10];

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
    component decision = Poseidon(4);
    decision.inputs[0] <== 11;
    decision.inputs[1] <== scoreSalt;
    decision.inputs[2] <== scores[0];
    decision.inputs[3] <== scores[1];
    component mask = Poseidon(9);
    mask.inputs[8] <== serial;
    mask.inputs[0] <== 12;
    for (var i=0; i<7; i++) mask.inputs[i+1] <== pads[i];
    component binding = Poseidon(7);
    binding.inputs[0] <== 5;
    binding.inputs[1] <== snapshot.out;
    binding.inputs[2] <== decision.out;
    binding.inputs[3] <== mask.out;
    for (var i=2; i<5; i++) binding.inputs[i+2] <== facts[i];
    result[8] <== binding.out;

    // The opaque entry core and the interpolated snapshot must reproduce
    // the independently pinned entry successor, including its blind.
    component entry = Poseidon(3);
    entry.inputs[0] <== 14;
    entry.inputs[1] <== core;
    entry.inputs[2] <== snapshot.out;
    result[9] <== entry.out;

    component budget = Unsigned(64);
    budget.x <== facts[2];
    signal total;
    total <== scores[0] + scores[1];
    signal zero;
    zero <-- (total == 0);
    zero * (1-zero) === 0;
    zero * total === 0;
    component score[2];
    component award[2];
    for (var i=0; i<2; i++) {
        score[i] = Unsigned(32);
        score[i].x <== scores[i];
        award[i] = Floor(33);
        award[i].n <== budget.x * scores[i];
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
        result[i] <== share[i].q + pads[i];
    }
    // Commit the same entitlement consumed by the holder-local circuit.
    // Start and duration belong to this fixed day-three policy.
    component grant = Poseidon(7);
    grant.inputs[0] <== 10;
    grant.inputs[1] <== 3;
    grant.inputs[2] <== serial;
    grant.inputs[3] <== share[2].q;
    grant.inputs[4] <== 0;
    grant.inputs[5] <== 345600;
    grant.inputs[6] <== 406;
    result[7] <== grant.out;
    result[3] <== award[0].q - pot.q + pads[3];
    result[4] <== award[1].q + pads[4];
    result[5] <== budget.x - award[0].q - award[1].q + pads[5];
    result[6] <== pot.q - share[0].q - share[1].q - share[2].q + pads[6];
}

component main {public [facts]} = Award();
