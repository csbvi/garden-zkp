pragma circom 2.2.0;
include "../lib/record.circom";
include "../lib/curve.circom";

// Kind 4: a member takes an account (source 1) or notes (source 2) without the
// operators, or asks for a forced exit (source 3).
//
// M members, N nodes, E notes, B and T depths of the note tree, LATER the
// settings that follow the day length in the rules.
template Exit(M, N, E, B, T, LATER) {
    var D = ceilLog2(M);
    signal input statement;

    // The day length comes from the rules. Hashing on from the digest of the
    // settings before it opens only the settings needed.
    signal input chain;
    signal input vault;
    signal input asset;
    signal input earlier;
    signal input length;
    signal input settings[LATER];

    signal input source;
    signal input ledgerRoot;
    signal input sequence;
    signal input noteRoot;
    signal input keyRoot;
    signal input clock;
    signal input amount;
    signal input destination;

    signal input secret;
    signal input index;
    signal input epoch;
    signal input keys[4];
    signal input recovery;
    signal input keySiblings[D];
    signal input signature[3];

    // Source 1.
    signal input key;
    signal input cash;
    signal input lp[N];
    signal input accountSalt;
    signal input accountSiblings[D];
    signal input rest;

    // Source 2. A balance note uses the first amount and its release day.
    signal input used[E];
    signal input balance[E];
    signal input day[E];
    signal input settlement[E];
    signal input paid[E];
    signal input salt[E];
    signal input durations[E][N+1];
    signal input amounts[E][N+1];
    signal input position[E];
    signal input exit[E];
    signal input inner[E][B];
    signal input outer[E][T];

    component running[1 + LATER];
    for (var i=0; i<=LATER; i++) {
        running[i] = P();
        if (i == 0) {
            running[i].a <== earlier;
            running[i].b <== length;
        } else {
            running[i].a <== running[i-1].out;
            running[i].b <== settings[i-1];
        }
    }
    component contextHash = H(CTX_TAG(), 5);
    contextHash.x[0] <== 1;
    contextHash.x[1] <== chain;
    contextHash.x[2] <== vault;
    contextHash.x[3] <== asset;
    contextHash.x[4] <== running[LATER].out;
    signal context;
    context <== contextHash.out;
    component lengthBound = Range(32);
    lengthBound.x <== length;
    component clockBound = Range(64);
    clockBound.x <== clock;
    component divide = Reciprocal();
    divide.of <== length;
    component today = Floor(32);
    today.a <== clock;
    today.b <== length;
    today.reciprocal <== divide.out;

    component kinds = Find(4);
    kinds.x <== source;
    kinds.hot[1] + kinds.hot[2] + kinds.hot[3] === 1;
    signal whole;
    whole <== kinds.hot[1];
    signal notes;
    notes <== kinds.hot[2];

    // The member, and a signature by the current spending key.
    component subject = Subject();
    subject.secret <== secret;
    component keyLeaf = KeyLeaf();
    keyLeaf.index <== index;
    keyLeaf.beneficiary <== subject.out;
    keyLeaf.epoch <== epoch;
    for (var j=0; j<4; j++) keyLeaf.keys[j] <== keys[j];
    keyLeaf.recovery <== recovery;
    component place = Num2Bits(D);
    place.in <== index;
    component keyPath = Path(D);
    keyPath.leaf <== keyLeaf.out;
    for (var l=0; l<D; l++) {
        keyPath.bits[l] <== place.out[l];
        keyPath.siblings[l] <== keySiblings[l];
    }
    keyPath.out === keyRoot;

    // The account, when that is the source.
    component account = Account(N);
    account.active <== 1;
    account.index <== index;
    account.beneficiary <== subject.out;
    account.key <== key;
    account.cash <== cash;
    var held = cash;
    for (var n=0; n<N; n++) {
        account.lp[n] <== lp[n];
        held += lp[n];
    }
    account.salt <== accountSalt;
    component accountPath = Path(D);
    accountPath.leaf <== account.out;
    for (var l=0; l<D; l++) {
        accountPath.bits[l] <== place.out[l];
        accountPath.siblings[l] <== accountSiblings[l];
    }
    component ledger = H(LEDGER_TAG(), 2);
    ledger.x[0] <== accountPath.out;
    ledger.x[1] <== rest;
    whole * (ledger.out - ledgerRoot) === 0;
    component accountMarker = W(MARK_ACCOUNT_TAG(), 2);
    accountMarker.x[0] <== secret;
    accountMarker.x[1] <== sequence;

    // Each right in the listed order. The account takes the first place.
    component usedBit[E];
    component balanceBit[E];
    component grant[E];
    component balanceNote[E];
    component there[E];
    component noteMarker[E];
    component elapsed[E];
    component vested[E];
    component released[E];
    component takes[E];
    component restSalt[E];
    component restGrant[E];
    component restBalance[E];
    component nothing[E];
    component spare[E];
    component remainder = Tree(E, B);
    signal note[E];
    signal marker[E];
    signal real[E]; // the place holds a note
    signal grants[E]; // the place holds a grant
    signal lasting[E][N+1];
    signal granted[E][N+1];
    signal age[E];
    signal before[E];
    signal open[E];
    signal available[E];
    signal taken[E];
    signal whatIsLeft[E];
    signal ownMarker[E];
    signal left[E];
    signal leaf[E];
    signal restNote[E];
    signal extra[E];
    var asked = amount;
    var anything = 0;
    for (var e=0; e<E; e++) {
        usedBit[e] = Bool();
        usedBit[e].x <== used[e];
        balanceBit[e] = Bool();
        balanceBit[e].x <== balance[e];
        real[e] <== notes * used[e];
        grants[e] <== real[e] * (1 - balance[e]);

        grant[e] = Grant(N);
        grant[e].context <== context;
        grant[e].beneficiary <== subject.out;
        grant[e].day <== day[e];
        grant[e].settlement <== settlement[e];
        grant[e].paid <== paid[e];
        grant[e].salt <== salt[e];
        var most = 0;
        for (var n=0; n<=N; n++) {
            grant[e].durations[n] <== durations[e][n];
            grant[e].amounts[n] <== amounts[e][n];
            most += amounts[e][n];
        }
        balanceNote[e] = W(BALANCE_TAG(), 5);
        balanceNote[e].x[0] <== context;
        balanceNote[e].x[1] <== subject.out;
        balanceNote[e].x[2] <== amounts[e][0];
        balanceNote[e].x[3] <== day[e];
        balanceNote[e].x[4] <== salt[e];
        note[e] <== grant[e].out + balance[e] * (balanceNote[e].out - grant[e].out);
        there[e] = NoteAt(B, T);
        there[e].note <== note[e];
        there[e].position <== position[e];
        there[e].root <== noteRoot;
        there[e].check <== real[e];
        there[e].exit <== exit[e];
        there[e].none <== 0;
        there[e].found <== note[e];
        for (var l=0; l<B; l++) there[e].inner[l] <== inner[e][l];
        for (var l=0; l<T; l++) there[e].outer[l] <== outer[e][l];
        real[e] * (1 - there[e].out) === 0;
        noteMarker[e] = W(MARK_TAG(), 2);
        noteMarker[e].x[0] <== secret;
        noteMarker[e].x[1] <== note[e];
        ownMarker[e] <== real[e] * noteMarker[e].out;
        if (e == 0) marker[e] <== ownMarker[e] + whole * accountMarker.out;
        else marker[e] <== ownMarker[e];

        // Whole days since the end of the earning day, and 0 before that end.
        before[e] <== grants[e] * day[e];
        elapsed[e] = AtMost(64);
        elapsed[e].a <== before[e] + 1;
        elapsed[e].b <== today.q;
        age[e] <== elapsed[e].out * (today.q - before[e] - 1);
        vested[e] = Vested(N);
        vested[e].elapsed <== grants[e] * age[e];
        for (var n=0; n<=N; n++) {
            lasting[e][n] <== grants[e] * (durations[e][n] - 1) + 1;
            granted[e][n] <== grants[e] * amounts[e][n];
            vested[e].durations[n] <== lasting[e][n];
            vested[e].amounts[n] <== granted[e][n];
        }
        released[e] = AtMost(64);
        released[e].a <== (real[e] - grants[e]) * day[e];
        released[e].b <== today.q;
        open[e] <== (real[e] - grants[e]) * released[e].out;
        extra[e] <== open[e] * amounts[e][0];
        var account0 = 0;
        if (e == 0) account0 = held;
        available[e] <== whole * account0 + extra[e];
        // What is asked for is taken from each right in turn.
        takes[e] = AtMost(68);
        takes[e].a <== asked;
        takes[e].b <== available[e] + vested[e].out - grants[e] * paid[e];
        taken[e] <== takes[e].b + takes[e].out * (asked - takes[e].b);
        asked -= taken[e];
        spare[e] = Range(68);
        spare[e].x <== takes[e].b;

        restSalt[e] = W(SALT_REST_TAG(), 2);
        restSalt[e].x[0] <== secret;
        restSalt[e].x[1] <== marker[e];
        restGrant[e] = Grant(N);
        restGrant[e].context <== context;
        restGrant[e].beneficiary <== subject.out;
        restGrant[e].day <== day[e];
        restGrant[e].settlement <== settlement[e];
        restGrant[e].paid <== paid[e] + taken[e];
        restGrant[e].salt <== restSalt[e].out;
        for (var n=0; n<=N; n++) {
            restGrant[e].durations[n] <== durations[e][n];
            restGrant[e].amounts[n] <== amounts[e][n];
        }
        // An account leaves a balance that is due at once.
        whatIsLeft[e] <== (real[e] - grants[e]) * amounts[e][0];
        left[e] <== grants[e] * (most - paid[e]);
        nothing[e] = IsZero();
        nothing[e].in <== left[e] + whatIsLeft[e] + whole * account0 - taken[e];
        restBalance[e] = W(BALANCE_TAG(), 5);
        restBalance[e].x[0] <== context;
        restBalance[e].x[1] <== subject.out;
        restBalance[e].x[2] <== whatIsLeft[e] + whole * account0 - taken[e];
        restBalance[e].x[3] <== (real[e] - grants[e]) * day[e];
        restBalance[e].x[4] <== restSalt[e].out;
        restNote[e] <== restBalance[e].out + grants[e] * (restGrant[e].out - restBalance[e].out);
        leaf[e] <== (1 - nothing[e].out) * restNote[e];
        remainder.leaves[e] <== leaf[e];
        anything += 1 - nothing[e].out;
    }
    // The whole amount was there. It is above 0, and 0 for a request.
    asked === 0;
    component amountBound = Range(64);
    amountBound.x <== amount;
    component free = IsZero();
    free.in <== amount;
    free.out === kinds.hot[3];
    component gone = IsZero();
    gone.in <== anything;
    signal remainderRoot;
    remainderRoot <== (1 - gone.out) * remainder.out;
    signal shown;
    shown <== kinds.hot[3] * (index + 1);

    component message = W(EXIT_TAG(), 8 + E);
    message.x[0] <== context;
    message.x[1] <== source;
    message.x[2] <== sequence;
    message.x[3] <== clock;
    for (var e=0; e<E; e++) message.x[4+e] <== marker[e];
    message.x[4+E] <== amount;
    message.x[5+E] <== destination;
    message.x[6+E] <== remainderRoot;
    message.x[7+E] <== shown;
    component signed = Signed();
    signed.signer[0] <== keys[0];
    signed.signer[1] <== keys[1];
    signed.message <== message.out;
    for (var j=0; j<3; j++) signed.signature[j] <== signature[j];
    signed.ok === 1;

    component words = H(STATEMENT_TAG(), 12 + 2*E);
    words.x[0] <== context;
    words.x[1] <== 4;
    words.x[2] <== source;
    words.x[3] <== ledgerRoot;
    words.x[4] <== sequence;
    words.x[5] <== noteRoot;
    words.x[6] <== keyRoot;
    words.x[7] <== clock;
    for (var e=0; e<E; e++) words.x[8+e] <== marker[e];
    words.x[8+E] <== amount;
    words.x[9+E] <== destination;
    words.x[10+E] <== remainderRoot;
    for (var e=0; e<E; e++) words.x[11+E+e] <== leaf[e];
    words.x[11+2*E] <== shown;
    words.out === statement;
}
