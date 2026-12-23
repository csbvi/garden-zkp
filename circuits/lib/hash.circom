pragma circom 2.2.0;
include "poseidon.circom";
include "tags.circom";

// The two hash formats of the protocol, and its trees.
//
// Joint proving misreads a component array with an unused place, or one whose
// members differ in template or parameters. No array here or in the circuits
// that include this file may have either.

function ceilLog2(n) {
    var bits = 0;
    while ((1 << bits) < n) bits++;
    return bits;
}

function halfUp(n) {
    return (n + 1) \ 2;
}

// Hashes needed for n leaves on the left of a tree of depth d, without the
// empty subtrees.
function innerNodes(n, d) {
    var total = 0;
    for (var l=0; l<d; l++) {
        n = halfUp(n);
        total += n;
    }
    return total;
}

template P() {
    signal input a;
    signal input b;
    signal output out;
    component hash = Poseidon(2);
    hash.inputs[0] <== a;
    hash.inputs[1] <== b;
    out <== hash.out;
}

// H(tag, x1 .. xn): P(tag, n), then one field at a time.
template H(TAG, n) {
    signal input x[n];
    signal output out;
    component head = P();
    head.a <== TAG;
    head.b <== n;
    component step[n];
    for (var i=0; i<n; i++) {
        step[i] = P();
        if (i == 0) step[i].a <== head.out;
        else step[i].a <== step[i-1].out;
        step[i].b <== x[i];
    }
    out <== step[n-1].out;
}

// W(tag, x1 .. xn): up to 16 fields in one hash, then the digest with up to 15
// more. Every hash has at least three inputs.
template W(TAG, n) {
    signal input x[n];
    signal output out;
    var q = n + 1;
    var full = q <= 16 ? 0 : (q - 2) \ 15; // steps before the last
    var left = q - 15*full;                // inputs of the last, digest included
    var width = left < 3 ? 3 : left;
    var field[q];
    field[0] = TAG;
    for (var i=0; i<n; i++) field[i+1] = x[i];
    component step[full];
    component last = Poseidon(width);
    for (var c=0; c<full; c++) {
        step[c] = Poseidon(16);
        for (var j=0; j<16; j++) {
            if (c > 0 && j == 0) step[c].inputs[j] <== step[c-1].out;
            else step[c].inputs[j] <== field[15*c + j];
        }
    }
    for (var j=0; j<width; j++) {
        if (full > 0 && j == 0) last.inputs[j] <== step[full-1].out;
        else if (j < left) last.inputs[j] <== field[15*full + j];
        else last.inputs[j] <== 0;
    }
    out <== last.out;
}

// Root of a depth d tree with n leaves on the left and empty leaves elsewhere.
template Tree(n, d) {
    signal input leaves[n];
    signal output out;
    component empty[d];
    component join[innerNodes(n, d)];
    var blank = 0;
    var size = n;
    var at = 0;
    var below[n];
    for (var i=0; i<n; i++) below[i] = leaves[i];
    for (var l=0; l<d; l++) {
        for (var i=0; i<halfUp(size); i++) {
            join[at] = P();
            join[at].a <== below[2*i];
            if (2*i + 1 < size) join[at].b <== below[2*i+1];
            else join[at].b <== blank;
            below[i] = join[at].out;
            at++;
        }
        size = halfUp(size);
        empty[l] = P();
        empty[l].a <== blank;
        empty[l].b <== blank;
        blank = empty[l].out;
    }
    out <== below[0];
}

// The root above a leaf. Bits select the side, lowest level first.
template Path(d) {
    signal input leaf;
    signal input bits[d];
    signal input siblings[d];
    signal output out;
    signal node[d+1];
    signal swap[d];
    component join[d];
    node[0] <== leaf;
    for (var l=0; l<d; l++) {
        swap[l] <== bits[l] * (siblings[l] - node[l]);
        join[l] = P();
        join[l].a <== node[l] + swap[l];
        join[l].b <== siblings[l] - swap[l];
        node[l+1] <== join[l].out;
    }
    out <== node[d];
}
