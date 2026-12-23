pragma circom 2.2.0;
include "../lib/record.circom";
include "../lib/curve.circom";

// The public key record of a position, if there is one. A position without a
// record gets the curve's base point, so later steps always have a point.
template KeyAt(M, D) {
    signal input hot[M];
    signal input index;
    signal input root;
    signal input check;
    signal input exists;
    signal input beneficiary;
    signal input epoch;
    signal input keys[4];
    signal input recovery;
    signal input siblings[D];
    signal output signer[2];
    component bit = Bool();
    bit.x <== exists;
    component leaf = KeyLeaf();
    leaf.index <== index;
    leaf.beneficiary <== beneficiary;
    leaf.epoch <== epoch;
    for (var j=0; j<4; j++) leaf.keys[j] <== keys[j];
    leaf.recovery <== recovery;
    component path = Path(D);
    path.leaf <== exists * leaf.out;
    for (var l=0; l<D; l++) {
        var side = 0;
        for (var i=0; i<M; i++) side += ((i >> l) & 1) * hot[i];
        path.bits[l] <== side;
        path.siblings[l] <== siblings[l];
    }
    check * (path.out - root) === 0;
    signer[0] <== exists * (keys[0] - BASE_X()) + BASE_X();
    signer[1] <== exists * (keys[1] - BASE_Y()) + BASE_Y();
}

// One order slot: whether its order is accepted, why not, and what it does.
//
// A member can lock any field elements at all. So nothing here may assume a
// bound that this template has not checked, and every bad value must end in a
// reason and not in a slot without a witness.
template Slot(M, N, O, D, B, T, MIN_ORDER) {
    // The day.
    signal input context;
    signal input vault;
    signal input asset;
    signal input sequence;
    signal input day;
    signal input place;
    signal input keyRoot;
    signal input noteRoot;
    signal input catalog[N][8];
    signal input terms[N];
    signal input backing[N]; // opening LP of each node

    // State before this slot.
    signal input active[M];
    signal input cash[M]; // opening balance less earlier accepted slots
    signal input lp[M][N];
    signal input last[M]; // last accepted number
    signal input seeded[N]; // accepted seeds today
    signal input spent; // the vault already holds this marker
    signal input earlier[O]; // markers of the slots before this one, then 0
    signal input claimed[O]; // whether each was an accepted claim

    // What the slot holds.
    signal input empty;
    signal input number;
    signal input dated;
    signal input action;
    signal input index;
    signal input epoch;
    signal input node;
    signal input round;
    signal input amount;
    signal input minimum;
    signal input recipient;
    signal input note;
    signal input seen; // terms hash
    signal input signature[2][3];
    signal input noteOwner;
    signal input noteDay;
    signal input noteSettlement;
    signal input notePaid;
    signal input noteSalt;
    signal input noteDurations[N+1];
    signal input noteAmounts[N+1];
    signal input position;
    signal input secret;
    signal input random;

    // What the operators open to judge it. Second place: the recipient.
    signal input keyExists[2];
    signal input keyBeneficiary[2];
    signal input keyEpoch[2];
    signal input keys[2][4];
    signal input keyRecovery[2];
    signal input keySiblings[2][D];
    signal input noteExit;
    signal input noteNone;
    signal input noteFound;
    signal input noteInner[B];
    signal input noteOuter[T];
    signal input filler;

    signal output leaf;
    signal output reason;
    signal output accept;
    signal output marker;
    signal output from[M]; // the sender's place
    signal output to[M]; // the recipient's place
    signal output nodes[N];
    signal output seed; // accepted seed
    signal output claim; // accepted claim
    signal output withdraw; // accepted withdrawal
    signal output transfer; // accepted transfer
    signal output value; // the amount, or 0 when it is no u64
    signal output fee; // charged
    signal output cashOut;
    signal output cashIn;
    signal output lpOut;
    signal output lpIn; // to the sender
    signal output lpMoved; // to the recipient
    signal output shown; // the action, or 0 when it is unknown
    signal output target; // destination or note commitment
    signal output step; // growth of the last accepted number

    component bit = Bool();
    bit.x <== empty;
    signal live;
    live <== 1 - empty;

    // The leaf.
    component order = W(ORDER_TAG(), 13);
    order.x[0] <== context;
    order.x[1] <== dated;
    order.x[2] <== number;
    order.x[3] <== action;
    order.x[4] <== index;
    order.x[5] <== epoch;
    order.x[6] <== node;
    order.x[7] <== round;
    order.x[8] <== amount;
    order.x[9] <== minimum;
    order.x[10] <== recipient;
    order.x[11] <== note;
    order.x[12] <== seen;
    component content = W(SLOT_TAG(), 17 + 2*N);
    content.x[0] <== order.out;
    for (var i=0; i<2; i++) {
        for (var j=0; j<3; j++) content.x[1 + 3*i + j] <== signature[i][j];
    }
    content.x[7] <== noteOwner;
    content.x[8] <== noteDay;
    content.x[9] <== noteSettlement;
    content.x[10] <== notePaid;
    content.x[11] <== noteSalt;
    for (var n=0; n<=N; n++) {
        content.x[12+n] <== noteDurations[n];
        content.x[13+N+n] <== noteAmounts[n];
    }
    content.x[14 + 2*N] <== position;
    content.x[15 + 2*N] <== secret;
    content.x[16 + 2*N] <== random;
    component blank = W(EMPTY_TAG(), 1);
    blank.x[0] <== random;
    leaf <== blank.out + live * (content.out - blank.out);

    component kinds = Find(7);
    kinds.x <== action;
    var known = kinds.found - kinds.hot[0];
    var isSeed = kinds.hot[1];
    var isEnter = kinds.hot[2];
    var isRedeem = kinds.hot[3];
    var isTransfer = kinds.hot[4];
    var isClaim = kinds.hot[5];
    var isWithdraw = kinds.hot[6];
    shown <== live * (kinds.hot[1] + 2*kinds.hot[2] + 3*kinds.hot[3] + 4*kinds.hot[4] + 5*kinds.hot[5]
        + 6*kinds.hot[6]);

    // The sender, and the second member the order may name.
    component who[2];
    component key[2];
    component awake[2];
    component signed[2];
    for (var i=0; i<2; i++) {
        who[i] = Find(M);
        if (i == 0) who[i].x <== index;
        else who[i].x <== recipient;
        key[i] = KeyAt(M, D);
        awake[i] = Read(M);
        for (var m=0; m<M; m++) {
            key[i].hot[m] <== who[i].hot[m];
            awake[i].hot[m] <== who[i].hot[m];
            awake[i].values[m] <== active[m];
        }
        var at = 0;
        for (var m=0; m<M; m++) at += m * who[i].hot[m];
        key[i].index <== at;
        key[i].root <== keyRoot;
        key[i].check <== live;
        key[i].exists <== keyExists[i];
        key[i].beneficiary <== keyBeneficiary[i];
        key[i].epoch <== keyEpoch[i];
        for (var j=0; j<4; j++) key[i].keys[j] <== keys[i][j];
        key[i].recovery <== keyRecovery[i];
        for (var l=0; l<D; l++) key[i].siblings[l] <== keySiblings[i][l];
        signed[i] = Signed();
        signed[i].signer[0] <== key[i].signer[0];
        signed[i].signer[1] <== key[i].signer[1];
        signed[i].message <== order.out;
        for (var j=0; j<3; j++) signed[i].signature[j] <== signature[i][j];
    }

    // A rule holds when its flag is 1. Reasons are numbered from 1.
    signal rule[9];

    // 1. Authorization. An active position always has a key record.
    component sameEpoch = IsZero();
    sameEpoch.in <== epoch - keyEpoch[0];
    component authorized = All(5);
    authorized.x[0] <== known;
    authorized.x[1] <== keyExists[0];
    authorized.x[2] <== awake[0].out;
    authorized.x[3] <== sameEpoch.out;
    authorized.x[4] <== signed[0].ok;
    rule[0] <== authorized.out;

    // 2. Day and number.
    component today = IsZero();
    today.in <== dated - day;
    component numbered = Fits(64);
    numbered.x <== number;
    component before = Read(M);
    for (var m=0; m<M; m++) {
        before.hot[m] <== who[0].hot[m];
        before.values[m] <== last[m];
    }
    component later = AtMost(64);
    later.a <== before.out + 1;
    later.b <== numbered.value;
    component timely = All(3);
    timely.x[0] <== today.out;
    timely.x[1] <== numbered.ok;
    timely.x[2] <== later.out;
    rule[1] <== timely.out;

    // The node, and its entry in the day's catalog.
    component which = Find(N);
    which.x <== node;
    component field[8];
    for (var f=0; f<8; f++) {
        field[f] = Read(N);
        for (var n=0; n<N; n++) {
            field[f].hot[n] <== which.hot[n];
            field[f].values[n] <== catalog[n][f];
        }
    }
    component entry = Read(N);
    component backed = Read(N);
    component opened = Read(N);
    for (var n=0; n<N; n++) {
        nodes[n] <== which.hot[n];
        entry.hot[n] <== which.hot[n];
        entry.values[n] <== terms[n];
        backed.hot[n] <== which.hot[n];
        backed.values[n] <== backing[n];
        opened.hot[n] <== which.hot[n];
        opened.values[n] <== seeded[n];
    }

    // 3. Amount and minimum.
    component sized = Fits(64);
    sized.x <== amount;
    value <== sized.value;
    component enough = AtMost(64);
    enough.a <== 1 + (isSeed + isEnter + isTransfer) * (MIN_ORDER - 1);
    enough.b <== value;
    component part = Floor(14);
    signal charged;
    charged <== isEnter * value;
    part.a <== charged * field[3].out;
    part.b <== 10000;
    part.reciprocal <== (1 << 128) \ 10000;
    component noFee = IsZero();
    noFee.in <== part.q;
    component noNet = IsZero();
    noNet.in <== value - part.q;
    component least = Fits(64);
    least.x <== minimum;
    component met = AtMost(64);
    met.a <== least.value;
    met.b <== value - part.q;
    component noMinimum = IsZero();
    noMinimum.in <== minimum;
    signal whole;
    whole <== (1 - noFee.out) * (1 - noNet.out);
    signal reached;
    reached <== least.ok * met.out;
    signal bothParts;
    bothParts <== 1 - isEnter * (1 - whole);
    signal asked;
    asked <== noMinimum.out + (isSeed + isEnter) * (reached - noMinimum.out);
    component measured = All(4);
    measured.x[0] <== sized.ok;
    measured.x[1] <== enough.out;
    measured.x[2] <== bothParts;
    measured.x[3] <== asked;
    rule[2] <== measured.out;

    // 4. Node, round and terms.
    var placed = isSeed + isEnter + isRedeem + isTransfer;
    component sameRound = IsZero();
    sameRound.in <== round - field[1].out;
    component sameTerms = IsZero();
    sameTerms.in <== seen - entry.out;
    component matched = All(3);
    matched.x[0] <== which.found;
    matched.x[1] <== sameRound.out;
    matched.x[2] <== sameTerms.out;
    component noNode = IsZero();
    noNode.in <== node;
    component noRound = IsZero();
    noRound.in <== round;
    component noTerms = IsZero();
    noTerms.in <== seen;
    component absent = All(3);
    absent.x[0] <== noNode.out;
    absent.x[1] <== noRound.out;
    absent.x[2] <== noTerms.out;
    rule[3] <== absent.out + placed * (matched.out - absent.out);

    // 5. Phase and seeding.
    component open = IsZero();
    open.in <== field[7].out - 1;
    component unbacked = IsZero();
    unbacked.in <== backed.out;
    component seeder = IsZero();
    seeder.in <== field[2].out - index - 1;
    component seedable = All(4);
    seedable.x[0] <== open.out;
    seedable.x[1] <== seeder.out;
    seedable.x[2] <== unbacked.out;
    seedable.x[3] <== 1 - opened.out;
    signal enterable;
    enterable <== open.out * (1 - unbacked.out);
    signal phased[2];
    phased[0] <== isSeed * (1 - seedable.out);
    phased[1] <== isEnter * (1 - enterable);
    rule[4] <== 1 - phased[0] - phased[1];

    // 6. Recipient. Its signature covers the same order.
    component self = IsZero();
    self.in <== recipient - index;
    component owner = IsZero();
    owner.in <== field[0].out - recipient - 1;
    component noRecipient = IsZero();
    noRecipient.in <== recipient;
    signal consented;
    consented <== self.out + (1 - self.out) * signed[1].ok;
    component present = All(3);
    present.x[0] <== keyExists[1];
    present.x[1] <== awake[1].out;
    present.x[2] <== consented;
    signal owned;
    owned <== present.out * owner.out;
    signal named[3];
    named[0] <== isSeed * (1 - owned);
    named[1] <== isTransfer * (1 - present.out);
    named[2] <== (isEnter + isRedeem + isClaim) * (1 - noRecipient.out);
    rule[5] <== 1 - named[0] - named[1] - named[2];

    // 7. Balance.
    component purse = Read(M);
    component stock = Read(M);
    component held[M];
    for (var m=0; m<M; m++) {
        purse.hot[m] <== who[0].hot[m];
        purse.values[m] <== cash[m];
        held[m] = Read(N);
        for (var n=0; n<N; n++) {
            held[m].hot[n] <== which.hot[n];
            held[m].values[n] <== lp[m][n];
        }
        stock.hot[m] <== who[0].hot[m];
        stock.values[m] <== held[m].out;
    }
    component funded = AtMost(64);
    funded.a <== (isSeed + isEnter + isWithdraw) * value;
    funded.b <== purse.out;
    component stocked = AtMost(64);
    stocked.a <== (isRedeem + isTransfer) * value;
    stocked.b <== stock.out;
    rule[6] <== funded.out * stocked.out;

    // 8. Note and marker. Values are used only once the note is known to be
    // real, and are then bounded by the proof that made it.
    component grant = Grant(N);
    grant.context <== context;
    grant.beneficiary <== noteOwner;
    grant.day <== noteDay;
    grant.settlement <== noteSettlement;
    grant.paid <== notePaid;
    grant.salt <== noteSalt;
    for (var n=0; n<=N; n++) {
        grant.durations[n] <== noteDurations[n];
        grant.amounts[n] <== noteAmounts[n];
    }
    component subject = Subject();
    subject.secret <== secret;
    component there = NoteAt(B, T);
    there.note <== grant.out;
    there.position <== position;
    there.root <== noteRoot;
    there.check <== live * isClaim;
    there.exit <== noteExit;
    there.none <== noteNone;
    there.found <== noteFound;
    for (var l=0; l<B; l++) there.inner[l] <== noteInner[l];
    for (var l=0; l<T; l++) there.outer[l] <== noteOuter[l];
    component sameNote = IsZero();
    sameNote.in <== note - grant.out;
    component sameOwner = IsZero();
    sameOwner.in <== noteOwner - keyBeneficiary[0];
    component sameSecret = IsZero();
    sameSecret.in <== noteOwner - subject.out;
    component real = All(6);
    real.x[0] <== there.out;
    real.x[1] <== sameNote.out;
    real.x[2] <== sameOwner.out;
    real.x[3] <== sameSecret.out;
    real.x[4] <== isClaim;
    real.x[5] <== live;
    component vested = Vested(N);
    vested.elapsed <== real.out * (day - noteDay);
    signal lasting[N+1];
    signal granted[N+1];
    for (var n=0; n<=N; n++) {
        lasting[n] <== real.out * (noteDurations[n] - 1) + 1;
        granted[n] <== real.out * noteAmounts[n];
        vested.durations[n] <== lasting[n];
        vested.amounts[n] <== granted[n];
    }
    signal paid;
    paid <== real.out * notePaid;
    component covered = AtMost(65);
    covered.a <== value;
    covered.b <== vested.out - paid;
    component noNote = IsZero();
    noNote.in <== note;
    // Everything but the marker holds. Then the slot shows the true marker.
    component sound = All(9);
    for (var r=0; r<7; r++) sound.x[r] <== rule[r];
    sound.x[7] <== real.out;
    sound.x[8] <== covered.out;
    component mark = W(MARK_TAG(), 2);
    mark.x[0] <== secret;
    mark.x[1] <== grant.out;
    component fill = W(FILLER_TAG(), 4);
    fill.x[0] <== context;
    fill.x[1] <== sequence;
    fill.x[2] <== place;
    fill.x[3] <== filler;
    marker <== fill.out + sound.out * (mark.out - fill.out);
    component again[O];
    signal repeated[O];
    var repeats = 0;
    for (var t=0; t<O; t++) {
        again[t] = IsZero();
        again[t].in <== earlier[t] - mark.out;
        repeated[t] <== claimed[t] * again[t].out;
        repeats += repeated[t];
    }
    component fresh = IsZero();
    fresh.in <== spent + repeats;
    signal payable;
    payable <== real.out * covered.out;
    signal cleared;
    cleared <== payable * fresh.out;
    rule[7] <== noNote.out + isClaim * (cleared - noNote.out);

    // 9. Destination.
    component address = Fits(251);
    address.x <== recipient;
    component isVault = IsZero();
    isVault.in <== recipient - vault;
    component isAsset = IsZero();
    isAsset.in <== recipient - asset;
    component usable = All(4);
    usable.x[0] <== address.ok;
    usable.x[1] <== 1 - noRecipient.out;
    usable.x[2] <== 1 - isVault.out;
    usable.x[3] <== 1 - isAsset.out;
    rule[8] <== 1 - isWithdraw * (1 - usable.out);

    // The first rule that fails.
    signal good[10];
    good[0] <== live;
    var first = 0;
    for (var r=0; r<9; r++) {
        good[r+1] <== good[r] * rule[r];
        first += (r + 1) * (good[r] - good[r+1]);
    }
    reason <== first;
    accept <== good[9];

    // Effects of an accepted order.
    for (var m=0; m<M; m++) {
        from[m] <== who[0].hot[m];
        to[m] <== who[1].hot[m];
    }
    seed <== accept * isSeed;
    claim <== accept * isClaim;
    withdraw <== accept * isWithdraw;
    transfer <== accept * isTransfer;
    signal enter;
    enter <== accept * isEnter;
    signal redeem;
    redeem <== accept * isRedeem;
    fee <== enter * part.q;
    cashOut <== (seed + enter + withdraw) * value;
    cashIn <== (redeem + claim) * value;
    lpOut <== (redeem + transfer) * value;
    signal bought;
    bought <== (seed + enter) * value;
    lpIn <== bought - fee;
    lpMoved <== transfer * value;
    step <== accept * (numbered.value - before.out);
    signal shows[2];
    shows[0] <== isWithdraw * recipient;
    shows[1] <== isClaim * note;
    target <== live * (shows[0] + shows[1]);
}
