pragma circom 2.2.0;
include "../lib/hash.circom";
include "../lib/curve.circom";

// Kind 5: every operator promised a slot that the locked inbox does not hold.
// The vault accepts only promise keys in the prime subgroup.
template Challenge(D, Q) {
    signal input statement;
    signal input context;
    signal input day;
    signal input inbox;
    signal input keys[Q][2];
    signal input slot;
    signal input promised;
    signal input locked;
    signal input siblings[D];
    signal input signatures[Q][3];

    component bits = Num2Bits(D);
    bits.in <== slot;
    component path = Path(D);
    path.leaf <== locked;
    for (var l=0; l<D; l++) {
        path.bits[l] <== bits.out[l];
        path.siblings[l] <== siblings[l];
    }
    path.out === inbox;
    component same = IsZero();
    same.in <== promised - locked;
    same.out === 0;

    component promise = W(PROMISE_TAG(), 4);
    promise.x[0] <== context;
    promise.x[1] <== day;
    promise.x[2] <== slot;
    promise.x[3] <== promised;
    component signed[Q];
    component words = H(STATEMENT_TAG(), 4 + 2*Q);
    words.x[0] <== context;
    words.x[1] <== 5;
    words.x[2] <== day;
    words.x[3] <== inbox;
    for (var q=0; q<Q; q++) {
        signed[q] = Signed();
        signed[q].message <== promise.out;
        for (var i=0; i<2; i++) {
            signed[q].signer[i] <== keys[q][i];
            words.x[4 + 2*q + i] <== keys[q][i];
        }
        for (var j=0; j<3; j++) signed[q].signature[j] <== signatures[q][j];
        signed[q].ok === 1;
    }
    words.out === statement;
}
