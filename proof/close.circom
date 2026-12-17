pragma circom 2.2.0;
include "./poseidon.circom";

include "./bounds.circom";
include "eddsaposeidon.circom";

// Fixed three-word ZK-Kit Poseidon ciphertext plus its authentication word.
// PoseidonEx exposes the full width-four permutation from circomlib.
template RecoveryNote() {
    signal input who;
    signal input key[2];
    signal input cipher[4];
    signal input nonce;
    signal input balance;
    signal input grant;
    component pad = PoseidonEx(3, 4);
    pad.initialState <== 0;
    pad.inputs[0] <== key[0];
    pad.inputs[1] <== key[1];
    pad.inputs[2] <== (3 << 128) + 4*nonce + who;
    // Profile 1, sequence 3, holder, LP position, unpaid fee grant.
    cipher[0] === pad.out[1] + 10300 + who;
    cipher[1] === pad.out[2] + balance;
    cipher[2] === pad.out[3] + grant;
    component tag = PoseidonEx(3, 2);
    tag.initialState <== pad.out[0];
    for (var i=0; i<3; i++) tag.inputs[i] <== cipher[i];
    tag.out[1] === cipher[3];
}

// Constrain A and R to non-identity prime subgroup points by witnessing
// a curve point whose cofactor multiple is the supplied point.
template Subgroup() {
    signal input point[2];
    signal input preimage[2];
    component check = BabyCheck();
    check.x <== preimage[0];
    check.y <== preimage[1];
    component twice[3];
    for (var i=0; i<3; i++) {
        twice[i] = BabyDbl();
        if (i == 0) {
            twice[i].x <== preimage[0];
            twice[i].y <== preimage[1];
        } else {
            twice[i].x <== twice[i-1].xout;
            twice[i].y <== twice[i-1].yout;
        }
    }
    point[0] === twice[2].xout;
    point[1] === twice[2].yout;
    component zero = IsZero();
    zero.in <== point[0];
    zero.out === 0;
}

// One accepted entry and seven dummies. Setup is independent of the records.
template Close() {
    signal input publicWords[53];
    signal input candidateTree[2];
    signal input stateTree[2];
    signal input holders[2];
    signal input grant[2];
    signal input openingSalt;
    signal input snapshotSalt;
    signal input mask[8];
    signal input gross[8];
    signal input accepted[8];
    signal input charge;
    signal input net;
    signal input entrySalt;
    signal input signer[2];
    signal input signature[3];
    signal input preimages[4];
    signal input enrollment[2];
    signal input holderSalt;
    signal input recoveryKeys[6];
    signal input ciphertext[12];
    signal input nonce;
    signal input bulletin[2];

    publicWords[12] === 3;
    publicWords[4] === 1;
    publicWords[5] === 0;
    publicWords[6] === 2;
    publicWords[7] === 0;

    publicWords[0] === 370463296596; // VAULT
    publicWords[1] === 1;
    publicWords[2] === 393402133025997798000961; // SN_SEPOLIA
    publicWords[3] === 0;
    publicWords[10] === 1;
    publicWords[11] === 1;
    publicWords[13] === 2;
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

    // SHA-256 tree digests are two private limbs each. The reader checks
    // the paths. The circuit commits to the exact digests supplied.
    component candidate[2];
    component state[2];
    for (var i=0; i<2; i++) {
        candidate[i] = Bounded(128);
        state[i] = Bounded(128);
        candidate[i].x <== candidateTree[i];
        state[i].x <== stateTree[i];
    }

    // The opening is independent of all data from the incoming day.
    component opening = Poseidon(13);
    opening.inputs[0] <== 1;
    opening.inputs[1] <== openingSalt;
    opening.inputs[2] <== holders[0];
    opening.inputs[3] <== holders[1];
    opening.inputs[4] <== publicWords[12] - 1;
    opening.inputs[5] <== signer[0];
    opening.inputs[6] <== signer[1];
    for (var i=0; i<6; i++) opening.inputs[7+i] <== recoveryKeys[i];
    component previous = CanonicalRoot();
    previous.low <== publicWords[15];
    previous.high <== publicWords[16];
    previous.value <== opening.out;

    component order = Poseidon(7);
    order.inputs[0] <== 2;
    order.inputs[1] <== entrySalt;
    order.inputs[2] <== candidateTree[0];
    order.inputs[3] <== candidateTree[1];
    order.inputs[4] <== slots;
    order.inputs[5] <== total;
    order.inputs[6] <== 1500;
    component inbox = CanonicalRoot();
    inbox.low <== publicWords[24];
    inbox.high <== publicWords[25];
    inbox.value <== order.out;

    // Commit every limb in order except the successor itself. Its two
    // positions and the last three padding positions are fixed to zero.
    component chunk[4];
    for (var i=0; i<4; i++) {
        chunk[i] = Poseidon(14);
        for (var j=0; j<14; j++) {
            var k = 14*i+j;
            if (k < 53 && k != 41 && k != 42) chunk[i].inputs[j] <== publicWords[k];
            else chunk[i].inputs[j] <== 0;
        }
    }
    // Current authority and the previous opening must name the same signing key.
    component credential = Poseidon(6);
    credential.inputs[0] <== 15;
    credential.inputs[1] <== holderSalt;
    component limb[4];
    for (var i=0; i<2; i++) {
        limb[i] = Bounded(128);
        limb[i].x <== enrollment[i];
        limb[i+2] = Bounded(128);
        limb[i+2].x <== bulletin[i];
        credential.inputs[i+2] <== enrollment[i];
        credential.inputs[i+4] <== signer[i];
    }
    component authority = Poseidon(4);
    authority.inputs[0] <== 6;
    authority.inputs[1] <== 3;
    authority.inputs[2] <== credential.out;
    authority.inputs[3] <== 0;
    component current = CanonicalRoot();
    current.low <== publicWords[38];
    current.high <== publicWords[39];
    current.value <== authority.out;

    component validKey = Subgroup();
    component validR = Subgroup();
    for (var i=0; i<2; i++) {
        validKey.point[i] <== signer[i];
        validKey.preimage[i] <== preimages[i];
        validR.point[i] <== signature[i];
        validR.preimage[i] <== preimages[i+2];
    }
    // A final member authorization over the whole close, including its successor.
    component authorization = Poseidon(10);
    authorization.inputs[0] <== 16;
    for (var i=0; i<4; i++) authorization.inputs[i+1] <== chunk[i].out;
    authorization.inputs[5] <== publicWords[41];
    authorization.inputs[6] <== publicWords[42];
    authorization.inputs[7] <== slots;
    authorization.inputs[8] <== net;
    authorization.inputs[9] <== charge;
    component consent = EdDSAPoseidonVerifier();
    consent.enabled <== 1;
    consent.Ax <== signer[0];
    consent.Ay <== signer[1];
    consent.R8x <== signature[0];
    consent.R8y <== signature[1];
    consent.S <== signature[2];
    consent.M <== authorization.out;

    component nonceBound = Bounded(126);
    nonceBound.x <== nonce;
    component archive = Poseidon(16);
    archive.inputs[0] <== 17;
    archive.inputs[1] <== bulletin[0];
    archive.inputs[2] <== bulletin[1];
    archive.inputs[3] <== nonce;
    component note[3];
    for (var i=0; i<3; i++) {
        // One uniform template avoids mapped subcomponent input dispatch in coCircom.
        note[i] = RecoveryNote();
        note[i].who <== i+1;
        note[i].nonce <== nonce;
        for (var j=0; j<2; j++) note[i].key[j] <== recoveryKeys[2*i+j];
        for (var j=0; j<4; j++) {
            note[i].cipher[j] <== ciphertext[4*i+j];
            archive.inputs[4+4*i+j] <== ciphertext[4*i+j];
        }
        if (i < 2) {
            note[i].balance <== holders[i];
            note[i].grant <== grant[i];
        } else {
            note[i].balance <== net;
            note[i].grant <== 0;
        }
    }
    component recovery = CanonicalRoot();
    recovery.low <== publicWords[49];
    recovery.high <== publicWords[50];
    recovery.value <== archive.out;

    component outputNote = Poseidon(13);
    outputNote.inputs[0] <== 3;
    outputNote.inputs[1] <== openingSalt;
    outputNote.inputs[2] <== stateTree[0];
    outputNote.inputs[3] <== stateTree[1];
    for (var i=0; i<4; i++) outputNote.inputs[4+i] <== chunk[i].out;
    outputNote.inputs[8] <== net;
    outputNote.inputs[9] <== charge;
    outputNote.inputs[10] <== grant[0];
    outputNote.inputs[11] <== grant[1];
    outputNote.inputs[12] <== dust;
    // Reuse the exact day-three opening interpolated by the award circuit.
    // Later redemptions must not change the historical earning positions.
    component snapshot = Poseidon(7);
    snapshot.inputs[0] <== 4;
    snapshot.inputs[1] <== publicWords[13] + 1;
    snapshot.inputs[2] <== 1;
    snapshot.inputs[3] <== holders[0];
    snapshot.inputs[4] <== holders[1];
    snapshot.inputs[5] <== net;
    snapshot.inputs[6] <== snapshotSalt;
    component joined = Poseidon(3);
    joined.inputs[0] <== 14;
    joined.inputs[1] <== outputNote.out;
    joined.inputs[2] <== snapshot.out;
    component next = CanonicalRoot();
    next.low <== publicWords[41];
    next.high <== publicWords[42];
    next.value <== joined.out;
}

component main {public [publicWords]} = Close();
