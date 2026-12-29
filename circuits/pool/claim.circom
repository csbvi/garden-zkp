pragma circom 2.2.0;
include "note.circom";

// Takes unlocked G out of a node. The note that goes in is a stake (`staked` 1)
// or a position, and the rest comes back as a position. The contract learns the
// node and the amount.
//
// D is the depth of every tree and STEP the days in an epoch. The owner's Zone
// can change once between the note's epoch and now. With more changes the owner
// first refreshes the position: the same proof for an amount of 0, where `now`
// is an older record that the contract knows.
template Claim(D, STEP) {
    signal input point;
    signal output digest;
    signal output value;

    signal input context;
    signal input noteRoot;
    signal input savedRoot;
    signal input zoneRoot;
    signal input now[4]; // what the contract saved for this node
    signal input amount;
    signal input burned; // LP for the amount, computed by the contract
    signal input destination;
    signal input memo;

    signal input secret;
    signal input staked;
    signal input salt;
    signal input epoch;
    signal input given; // the net stake, or the locked part of a position
    signal input held; // LP of a position
    signal input runs[2]; // of a position
    signal input place;
    signal input siblings[D];

    // The node's record of the epoch of a stake.
    signal input first[5];
    signal input firstPlace;
    signal input firstSiblings[D];

    // The record at which the Zone changed, or else the latest.
    signal input changed;
    signal input middle[5];
    signal input middlePlace;
    signal input middleSiblings[D];

    // The Zone before and after it.
    signal input zone[2];
    signal input from[2];
    signal input until[2];
    signal input zonePlace[2];
    signal input zoneSiblings[2][D];

    component flag[2];
    flag[0] = Bool();
    flag[0].x <== staked;
    flag[1] = Bool();
    flag[1].x <== changed;
    component owner = Subject();
    owner.secret <== secret;

    component total = Cut(64, 64, 32, 32); // G, price G, epoch, node
    total.x <== now[0];
    component supply = Cut(96, 96, 0, 0);
    supply.x <== now[1];
    signal node;
    node <== total.part[3];
    signal today;
    today <== total.part[2];

    component givenBound = Range(64);
    givenBound.x <== given;
    component heldBound = Range(96);
    heldBound.x <== held;
    component stake = Stake();
    stake.owner <== owner.out;
    stake.salt <== salt;
    stake.entry <== given + epoch * (1 << 64) + node * (1 << 96);
    component position = Position();
    position.owner <== owner.out;
    position.salt <== salt;
    position.node <== node;
    position.epoch <== epoch;
    position.lp <== held;
    position.locked <== given;
    for (var i=0; i<2; i++) position.runs[i] <== runs[i];
    signal note;
    note <== position.out + staked * (stake.out - position.out);
    component there = At(D);
    there.leaf <== note;
    there.place <== place;
    for (var l=0; l<D; l++) there.siblings[l] <== siblings[l];
    there.root === noteRoot;
    component marker = W(MARK_TAG(), 2);
    marker.x[0] <== secret;
    marker.x[1] <== note;

    // A stake gets its LP at the price of its epoch, and the shared fees of that
    // epoch are locked with it. A note that is no stake can show any record.
    component firstLeaf = Saved();
    for (var i=0; i<5; i++) firstLeaf.word[i] <== first[i];
    component firstThere = At(D);
    firstThere.leaf <== firstLeaf.leaf;
    firstThere.place <== firstPlace;
    for (var l=0; l<D; l++) firstThere.siblings[l] <== firstSiblings[l];
    staked * (firstThere.root - savedRoot) === 0;
    component firstTotal = Cut(64, 64, 32, 32);
    firstTotal.x <== first[0];
    component firstSupply = Cut(96, 96, 0, 0);
    firstSupply.x <== first[1];
    staked * (firstTotal.part[2] - epoch) === 0;
    staked * (firstTotal.part[3] - node) === 0;
    component bought = Divide(96, 64);
    bought.a <== given * firstSupply.part[1];
    bought.b <== firstTotal.part[1];
    component shared = Shift(212);
    shared.x <== bought.q * first[4] + (1 << 96) - 1;
    signal lp;
    lp <== held + staked * (bought.q - held);
    signal locked;
    locked <== given + staked * shared.out;
    signal start[2];
    for (var i=0; i<2; i++) start[i] <== runs[i] + staked * (first[2+i] - runs[i]);

    // The record at the change belongs to the tree. Without a change it is the
    // latest one, and the second part of the history is empty.
    component middleLeaf = Saved();
    for (var i=0; i<5; i++) middleLeaf.word[i] <== middle[i];
    component middleThere = At(D);
    middleThere.leaf <== middleLeaf.leaf;
    middleThere.place <== middlePlace;
    for (var l=0; l<D; l++) middleThere.siblings[l] <== middleSiblings[l];
    changed * (middleThere.root - savedRoot) === 0;
    for (var i=0; i<4; i++) (1 - changed) * (middle[i] - now[i]) === 0;
    component middleTotal = Cut(64, 64, 32, 32);
    middleTotal.x <== middle[0];
    middleTotal.part[3] === node;

    component line[2];
    component lineThere[2];
    component early[2];
    component late[2];
    component which[2];
    component age[2];
    component run[3];
    signal at[3];
    at[0] <== epoch;
    at[1] <== middleTotal.part[2];
    at[2] <== today;
    for (var i=0; i<3; i++) run[i] = Runs();
    for (var i=0; i<2; i++) {
        run[0].word[i] <== start[i];
        run[1].word[i] <== middle[2+i];
        run[2].word[i] <== now[2+i];
    }
    for (var j=0; j<2; j++) {
        line[j] = Line();
        line[j].owner <== owner.out;
        line[j].zone <== zone[j];
        line[j].from <== from[j];
        line[j].until <== until[j];
        lineThere[j] = At(D);
        lineThere[j].leaf <== line[j].out;
        lineThere[j].place <== zonePlace[j];
        for (var l=0; l<D; l++) lineThere[j].siblings[l] <== zoneSiblings[j][l];
        lineThere[j].root === zoneRoot;
        early[j] = Range(32);
        early[j].x <== at[j] - from[j];
        late[j] = Range(32);
        late[j].x <== until[j] - at[j+1];
        which[j] = Find(4);
        which[j].x <== zone[j] - 1;
        which[j].found === 1;
        age[j] = Age(STEP);
        age[j].lp <== lp;
        if (j == 0) age[j].locked <== locked;
        else age[j].locked <== age[0].out;
        age[j].epochs <== at[j+1] - at[j];
        for (var z=0; z<4; z++) {
            age[j].zone[z] <== which[j].hot[z];
            age[j].before[z] <== run[j].run[z];
            age[j].after[z] <== run[j+1].run[z];
        }
    }

    component worth = Divide(64, 96);
    worth.a <== lp * total.part[0];
    worth.b <== supply.part[0];
    component free = Range(64);
    free.x <== worth.q - age[1].out - amount;
    signal kept;
    kept <== lp - burned;
    component keptBound = Range(96);
    keptBound.x <== kept;

    component fresh = W(SALT_REST_TAG(), 2);
    fresh.x[0] <== secret;
    fresh.x[1] <== marker.out;
    component rest = Position();
    rest.owner <== owner.out;
    rest.salt <== fresh.out;
    rest.node <== node;
    rest.epoch <== today;
    rest.lp <== kept;
    rest.locked <== age[1].out;
    for (var i=0; i<2; i++) rest.runs[i] <== now[2+i];
    component cash = Cash(); // added to the tree when there is no destination
    cash.owner <== owner.out;
    cash.salt <== fresh.out;
    cash.amount <== amount;

    component words = Words(15);
    words.point <== point;
    words.x[0] <== context;
    words.x[1] <== noteRoot;
    words.x[2] <== savedRoot;
    words.x[3] <== zoneRoot;
    for (var i=0; i<4; i++) words.x[4+i] <== now[i];
    words.x[8] <== amount;
    words.x[9] <== burned;
    words.x[10] <== marker.out;
    words.x[11] <== rest.out;
    words.x[12] <== cash.out;
    words.x[13] <== destination;
    words.x[14] <== memo;
    digest <== words.digest;
    value <== words.value;
}
