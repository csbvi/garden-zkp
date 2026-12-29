pragma circom 2.2.0;
include "note.circom";

// Moves private cash into a node. Two cash notes go in, and what is not staked
// comes back as a third. The contract learns the node and the amount.
template StakeCash(D) {
    signal input point;
    signal output digest;
    signal output value;

    signal input context;
    signal input root;
    signal input node;
    signal input epoch;
    signal input paid; // leaves the cash notes
    signal input net; // enters the node after the fee, computed by the contract
    signal input memo;

    signal input secret;
    signal input amount[2]; // 0 for a note that does not exist
    signal input salt[2];
    signal input place[2];
    signal input siblings[2][D];

    component owner = Subject();
    owner.secret <== secret;
    component note[2];
    component there[2];
    component marker[2];
    for (var i=0; i<2; i++) {
        note[i] = Cash();
        note[i].owner <== owner.out;
        note[i].salt <== salt[i];
        note[i].amount <== amount[i];
        there[i] = At(D);
        there[i].leaf <== note[i].out;
        there[i].place <== place[i];
        for (var l=0; l<D; l++) there[i].siblings[l] <== siblings[i][l];
        amount[i] * (there[i].root - root) === 0;
        marker[i] = W(MARK_TAG(), 2);
        marker[i].x[0] <== secret;
        marker[i].x[1] <== note[i].out;
    }

    // New salts follow from the secret, so the chain is enough to find a note.
    component fresh = W(SALT_REST_TAG(), 2);
    fresh.x[0] <== secret;
    fresh.x[1] <== marker[0].out;
    signal left;
    left <== amount[0] + amount[1] - paid;
    component enough = Range(64);
    enough.x <== left;
    component change = Cash();
    change.owner <== owner.out;
    change.salt <== fresh.out;
    change.amount <== left;
    component stake = Stake();
    stake.owner <== owner.out;
    stake.salt <== fresh.out;
    stake.entry <== net + epoch * (1 << 64) + node * (1 << 96);

    component words = Words(11);
    words.point <== point;
    words.x[0] <== context;
    words.x[1] <== root;
    words.x[2] <== node;
    words.x[3] <== epoch;
    words.x[4] <== paid;
    words.x[5] <== net;
    words.x[6] <== marker[0].out;
    words.x[7] <== marker[1].out;
    words.x[8] <== change.out;
    words.x[9] <== stake.out;
    words.x[10] <== memo;
    digest <== words.digest;
    value <== words.value;
}
