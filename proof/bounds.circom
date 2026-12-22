pragma circom 2.2.0;
// x is an integer if and only if it equals its unique little-endian expansion
// of this length. The largest binary expansion here uses 129 bits.
template Bounded(n) {
    signal input x;
    signal output bits[n];
    var sum = 0;
    for (var i=0; i<n; i++) {
        bits[i] <-- (x >> i) & 1;
        bits[i] * (1 - bits[i]) === 0;
        sum += bits[i] * (1 << i);
    }
    x === sum;
}

// Reconstruct one BN254 scalar. Equality in the field alone would also
// accept root + k*p. Compare the limbs to p-1 with one unsigned borrow.
template CanonicalRoot() {
    signal input low;
    signal input high;
    signal input value;
    component lo = Bounded(128);
    component hi = Bounded(128);
    lo.x <== low;
    hi.x <== high;
    component difference = Bounded(129);
    component remaining = Bounded(128);
    difference.x <== (1 << 128) + 53438638232309528389504892708671455232 - low;
    remaining.x <== 64323764613183177041862057485226039389 - high - 1 + difference.bits[128];
    value === low + (1 << 128) * high;
}
