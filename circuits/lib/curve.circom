pragma circom 2.2.0;
include "poseidon.circom";
include "bitify.circom";
include "comparators.circom";
include "compconstant.circom";
include "babyjub.circom";
include "escalarmulany.circom";
include "escalarmulfix.circom";
include "bound.circom";

function BASE_X() { return 5299619240641551281634865583518297030282874472190772894086521144482721001553; }
function BASE_Y() { return 16950150798460657717958625567821834550301663161624707787222815936182638968203; }
function ORDER() { return 2736030358979909402780800718157159386076813972158567259200215660948447373041; }

// Eight times a point of the curve.
template Eight() {
    signal input point[2];
    signal output out[2];
    component twice[3];
    for (var i=0; i<3; i++) {
        twice[i] = BabyDbl();
        if (i == 0) {
            twice[i].x <== point[0];
            twice[i].y <== point[1];
        } else {
            twice[i].x <== twice[i-1].xout;
            twice[i].y <== twice[i-1].yout;
        }
    }
    out[0] <== twice[2].xout;
    out[1] <== twice[2].yout;
}

// Whether an EdDSA-Poseidon signature is valid, for any three field elements.
// A bad one gives 0 and never leaves the circuit without a witness, because a
// member can put anything in a slot. The signer must be a point of the prime
// subgroup other than the identity. The key relation proves that once.
template Signed() {
    signal input signer[2];
    signal input message;
    signal input signature[3]; // R.x, R.y, S
    signal output ok;

    // R when it is on the curve, or else the identity.
    signal xx;
    signal yy;
    signal xxyy;
    signal r[2];
    xx <== signature[0] * signature[0];
    yy <== signature[1] * signature[1];
    xxyy <== xx * yy;
    component curve = IsZero();
    curve.in <== 168700*xx + yy - 1 - 168696*xxyy;
    r[0] <== curve.out * signature[0];
    r[1] <== curve.out * (signature[1] - 1) + 1;

    component bits = Num2Bits_strict();
    bits.in <== signature[2];
    component large = CompConstant(ORDER() - 1);
    for (var i=0; i<254; i++) large.in[i] <== bits.out[i];

    component hash = Poseidon(5);
    hash.inputs[0] <== signature[0];
    hash.inputs[1] <== signature[1];
    hash.inputs[2] <== signer[0];
    hash.inputs[3] <== signer[1];
    hash.inputs[4] <== message;
    component challenge = Num2Bits_strict();
    challenge.in <== hash.out;

    // S * G and R + 8 * challenge * signer.
    component signer8 = Eight();
    component any = EscalarMulAny(254);
    component right = BabyAdd();
    component fixed = EscalarMulFix(253, [BASE_X(), BASE_Y()]);
    for (var i=0; i<2; i++) signer8.point[i] <== signer[i];
    for (var i=0; i<2; i++) any.p[i] <== signer8.out[i];
    for (var i=0; i<254; i++) any.e[i] <== challenge.out[i];
    for (var i=0; i<253; i++) fixed.e[i] <== bits.out[i];
    right.x1 <== r[0];
    right.y1 <== r[1];
    right.x2 <== any.out[0];
    right.y2 <== any.out[1];

    component sameX = IsZero();
    component sameY = IsZero();
    sameX.in <== fixed.out[0] - right.xout;
    sameY.in <== fixed.out[1] - right.yout;
    component every = All(4);
    every.x[0] <== curve.out;
    every.x[1] <== 1 - large.out;
    every.x[2] <== sameX.out;
    every.x[3] <== sameY.out;
    ok <== every.out;
}

// secret * G and secret * viewer.
template Exchange() {
    signal input secret;
    signal input viewer[2];
    signal output point[2];
    signal output shared[2];
    component bits = Num2Bits(251);
    bits.in <== secret;
    component fixed = EscalarMulFix(251, [BASE_X(), BASE_Y()]);
    component any = EscalarMulAny(251);
    for (var i=0; i<2; i++) any.p[i] <== viewer[i];
    for (var i=0; i<251; i++) {
        fixed.e[i] <== bits.out[i];
        any.e[i] <== bits.out[i];
    }
    for (var i=0; i<2; i++) {
        point[i] <== fixed.out[i];
        shared[i] <== any.out[i];
    }
}

// The published Poseidon cipher: three words per permutation, then one
// authentication word. n is a multiple of three.
template Cipher(n) {
    var blocks = n \ 3;
    signal input key[2];
    signal input nonce;
    signal input words[n];
    signal output cipher[n+1];
    component permute[blocks+1];
    for (var b=0; b<=blocks; b++) {
        permute[b] = PoseidonEx(3, 4);
        if (b == 0) {
            permute[b].initialState <== 0;
            permute[b].inputs[0] <== key[0];
            permute[b].inputs[1] <== key[1];
            permute[b].inputs[2] <== n * (1 << 128) + nonce;
        } else {
            permute[b].initialState <== permute[b-1].out[0];
            for (var i=0; i<3; i++) permute[b].inputs[i] <== cipher[3*(b-1)+i];
        }
        if (b < blocks) {
            for (var i=0; i<3; i++) cipher[3*b+i] <== permute[b].out[i+1] + words[3*b+i];
        }
    }
    cipher[n] <== permute[blocks].out[1];
}
