pragma circom 2.2.0;
include "../lib/record.circom";
include "../lib/curve.circom";

// Kind 6: enrolment when the old leaf is 0, or else a change of keys.
template Keys() {
    signal input statement;
    signal input context;
    signal input index;
    signal input oldLeaf;
    signal input epoch; // new
    signal input secrets[2]; // new spending and viewing secrets
    signal input recovery; // hash of the new recovery secret
    signal input marker; // marker key, checked at enrolment
    signal input beneficiary;
    signal input oldKeys[4];
    signal input oldRecovery; // secret, checked at a change

    // A multiple of the base point is in the prime subgroup. Only the identity
    // of that subgroup has x = 0.
    component bits[2];
    component point[2];
    component zero[2];
    for (var k=0; k<2; k++) {
        bits[k] = Num2Bits(251);
        bits[k].in <== secrets[k];
        point[k] = EscalarMulFix(251, [BASE_X(), BASE_Y()]);
        for (var i=0; i<251; i++) point[k].e[i] <== bits[k].out[i];
        zero[k] = IsZero();
        zero[k].in <== point[k].out[0];
        zero[k].out === 0;
    }

    component enrolment = IsZero();
    enrolment.in <== oldLeaf;
    component subject = Subject();
    subject.secret <== marker;
    enrolment.out * (subject.out - beneficiary) === 0;
    component known = W(RECOVERY_TAG(), 1);
    known.x[0] <== oldRecovery;
    component before = KeyLeaf();
    before.index <== index;
    before.beneficiary <== beneficiary;
    before.epoch <== epoch - 1;
    for (var j=0; j<4; j++) before.keys[j] <== oldKeys[j];
    before.recovery <== known.out;
    (1 - enrolment.out) * (before.out - oldLeaf) === 0;

    component after = KeyLeaf();
    after.index <== index;
    after.beneficiary <== beneficiary;
    after.epoch <== epoch;
    for (var k=0; k<2; k++) {
        after.keys[2*k] <== point[k].out[0];
        after.keys[2*k+1] <== point[k].out[1];
    }
    after.recovery <== recovery;

    component words = H(STATEMENT_TAG(), 7);
    words.x[0] <== context;
    words.x[1] <== 6;
    words.x[2] <== index;
    words.x[3] <== oldLeaf;
    words.x[4] <== after.out;
    words.x[5] <== beneficiary;
    words.x[6] <== epoch;
    words.out === statement;
}
