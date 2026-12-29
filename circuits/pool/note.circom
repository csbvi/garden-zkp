pragma circom 2.2.0;
include "../lib/record.circom";

// The private notes and public records of a Node Pool, and the rules that turn
// a public total into one member's right.

// The ASCII bytes of each name, hashed in format W.
function CASH_TAG() { return 0x43415348; }
function STAKE_TAG() { return 0x5354414b45; }
function POSITION_TAG() { return 0x504f534954494f4e; }
function SAVED_TAG() { return 0x5341564544; }
function ZONE_TAG() { return 0x5a4f4e45; }
function WORDS_TAG() { return 0x574f524453; }

// Ties a list of words to a proof without hashing it in the contract. The digest
// fixes the words. The contract derives the point from the digest and its own
// words, so a prover learns it only after choosing. Both then compute the sum of
// word i times point^(i+1). Two lists that differ agree at no more than n points.
// The three numbers are hashed into one, because every public input of a proof
// costs the contract far more than a hash.
template Words(n) {
    signal input x[n];
    signal input point;
    signal output statement;
    component hash = W(WORDS_TAG(), n);
    signal sum[n+1];
    sum[n] <== 0;
    for (var i=n-1; i>=0; i--) {
        hash.x[i] <== x[i];
        sum[i] <== (sum[i+1] + x[i]) * point;
    }
    component inner = P();
    inner.a <== hash.out;
    inner.b <== point;
    component outer = P();
    outer.a <== inner.out;
    outer.b <== sum[0];
    statement <== outer.out;
}

// A field element below 2^(sum of widths), cut into its parts, lowest first.
template Cut(a, b, c, d) {
    signal input x;
    signal output part[4];
    var width[4] = [a, b, c, d];
    component bits = Num2Bits(a + b + c + d);
    bits.in <== x;
    var at = 0;
    for (var i=0; i<4; i++) {
        var sum = 0;
        for (var j=0; j<width[i]; j++) sum += bits.out[at+j] * (1 << j);
        part[i] <== sum;
        at += width[i];
    }
}

// floor(x / 2^96), for x below 2^n.
template Shift(n) {
    signal input x;
    signal output out;
    component bits = Num2Bits(n);
    bits.in <== x;
    var sum = 0;
    for (var i=96; i<n; i++) sum += bits.out[i] * (1 << (i-96));
    out <== sum;
}

// q = floor(a / b), for q below 2^Q and b below 2^R, with Q + R below 253. There
// is no witness for b = 0.
template Divide(Q, R) {
    signal input a;
    signal input b;
    signal output q;
    signal r;
    q <-- b == 0 ? 0 : a \ b;
    r <== a - q * b;
    component whole = Range(Q);
    component low = Range(R);
    component high = Range(R);
    whole.x <== q;
    low.x <== r;
    high.x <== b - 1 - r;
}

// Root over a leaf at a place, given as a number.
template At(D) {
    signal input leaf;
    signal input place;
    signal input siblings[D];
    signal output root;
    component bits = Num2Bits(D);
    bits.in <== place;
    component path = Path(D);
    path.leaf <== leaf;
    for (var l=0; l<D; l++) {
        path.bits[l] <== bits.out[l];
        path.siblings[l] <== siblings[l];
    }
    root <== path.out;
}

// The amount is outside the inner hash, so a contract can make this note from a
// public payment with one hash and without a proof.
template Cash() {
    signal input owner;
    signal input salt;
    signal input amount;
    signal output out;
    component inner = W(CASH_TAG(), 2);
    inner.x[0] <== owner;
    inner.x[1] <== salt;
    component outer = P();
    outer.a <== inner.out;
    outer.b <== amount;
    out <== outer.out;
}

// G that entered a node in an epoch, before the epoch's price is known. `entry`
// is amount + epoch * 2^64 + node * 2^96.
template Stake() {
    signal input owner;
    signal input salt;
    signal input entry;
    signal output out;
    component inner = W(STAKE_TAG(), 2);
    inner.x[0] <== owner;
    inner.x[1] <== salt;
    component outer = P();
    outer.a <== inner.out;
    outer.b <== entry;
    out <== outer.out;
}

// LP in a node with the part of its value that was locked at an epoch, and the
// node's running numbers of that epoch.
template Position() {
    signal input owner;
    signal input salt;
    signal input node;
    signal input epoch;
    signal input lp;
    signal input locked;
    signal input runs[2];
    signal output out;
    component hash = W(POSITION_TAG(), 6);
    hash.x[0] <== owner;
    hash.x[1] <== salt;
    hash.x[2] <== node * (1 << 32) + epoch;
    hash.x[3] <== lp + locked * (1 << 96);
    hash.x[4] <== runs[0];
    hash.x[5] <== runs[1];
    out <== hash.out;
}

// What the contract saves for a node at the end of an epoch:
//   0  G, price G, epoch, node              64, 64, 32, 32 bits
//   1  LP, price LP                         96, 96
//   2  running numbers of Zones 1 and 2     112, 112
//   3  the same of Zones 3 and 4            112, 112
//   4  rise after the epoch's stakes        112
// The price is the one at which the epoch's stakes entered.
template Saved() {
    signal input word[5];
    signal output leaf;
    component hash = W(SAVED_TAG(), 5);
    for (var i=0; i<5; i++) hash.x[i] <== word[i];
    leaf <== hash.out;
}

template Runs() {
    signal input word[2];
    signal output run[4];
    component cut[2];
    for (var i=0; i<2; i++) {
        cut[i] = Cut(112, 112, 0, 0);
        cut[i].x <== word[i];
        run[2*i] <== cut[i].part[0];
        run[2*i+1] <== cut[i].part[1];
    }
}

// One line of the issuer's list: a member had this Zone from one epoch until
// another. The last line of each member ends at 2^32 - 1.
template Line() {
    signal input owner;
    signal input zone;
    signal input from;
    signal input until;
    signal output out;
    component hash = W(ZONE_TAG(), 4);
    hash.x[0] <== owner;
    hash.x[1] <== zone;
    hash.x[2] <== from;
    hash.x[3] <== until;
    out <== hash.out;
}

// (1 - 2 / days)^(step * power) in units of 2^-96, rounded up or down each time.
function kept(days, step, power, up) {
    var one = 1 << 96;
    var out = one;
    for (var i=0; i<step*power; i++) out = (out * (days - 2) + (up ? days - 1 : 0)) \ days;
    return out;
}

// The part of a locked amount that stays locked over some epochs, rounded both
// ways: from two tables, one for the low and one for the high five bits.
template Keep(STEP) {
    signal input zone[4]; // one is 1
    signal input epochs; // below 2^10
    signal output up;
    signal output down;
    var days[4] = [125, 260, 440, 800];
    component cut = Cut(5, 5, 0, 0);
    cut.x <== epochs;
    component digit[2];
    signal part[2][2][4];
    signal factor[2][2];
    for (var h=0; h<2; h++) {
        digit[h] = Find(32);
        digit[h].x <== cut.part[h];
        for (var u=0; u<2; u++) {
            var sum = 0;
            for (var z=0; z<4; z++) {
                var entry = 0;
                for (var i=0; i<32; i++) entry += digit[h].hot[i] * kept(days[z], STEP, h == 0 ? i : 32*i, u);
                part[h][u][z] <== zone[z] * entry;
                sum += part[h][u][z];
            }
            factor[h][u] <== sum;
        }
    }
    component high = Shift(194);
    high.x <== factor[0][1] * factor[1][1] + (1 << 96) - 1;
    up <== high.out;
    component low = Shift(194);
    low.x <== factor[0][0] * factor[1][0];
    down <== low.out;
}

// Carries the locked part of a position over epochs in which its owner had one
// Zone. Everything is rounded against the member.
template Age(STEP) {
    signal input lp;
    signal input locked;
    signal input zone[4];
    signal input epochs;
    signal input before[4]; // running numbers at the start
    signal input after[4]; // and at the end
    signal output out;
    component keep = Keep(STEP);
    keep.epochs <== epochs;
    for (var z=0; z<4; z++) keep.zone[z] <== zone[z];
    component start = Read(4);
    component end = Read(4);
    for (var z=0; z<4; z++) {
        start.hot[z] <== zone[z];
        start.values[z] <== before[z];
        end.hot[z] <== zone[z];
        end.values[z] <== after[z];
    }
    component old = Shift(168);
    old.x <== locked * keep.up + (1 << 96) - 1;
    component faded = Shift(210);
    faded.x <== start.out * keep.down;
    component rose = AtMost(114);
    rose.a <== faded.out;
    rose.b <== end.out;
    signal rise;
    rise <== rose.out * (end.out - faded.out);
    component fresh = Shift(212);
    fresh.x <== lp * rise + (1 << 96) - 1;
    out <== old.out + fresh.out;
}
