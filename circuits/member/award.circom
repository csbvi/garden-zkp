pragma circom 2.2.0;
include "../lib/record.circom";
include "../lib/curve.circom";

// Kinds 7 and 8: a decision or a correction settled after a freeze, with the
// batch and records in the shape of a close. Only the first decision's places
// hold notes.
template LateAward(M, N, O, F, P, NO_ROUND) {
    var D = ceilLog2(M);
    var places = M*(1 + P) + 2*O + F;
    var B = ceilLog2(places);
    var values = 1 + 2*N + P*(N + 1);
    var first = 1 + 2*N; // the award's place among the values of a record
    var packed = (values + 2) \ 3;
    var L = 3 * ((packed + 2*(O + 1) + 2) \ 3);

    signal input statement;
    signal input context;
    signal input correcting; // kind 8
    signal input number;
    signal input day;
    signal input scoreRoot;
    signal input snapshotRoot; // 0 for the unclosed day
    signal input ledgerRoot;
    signal input funding;
    signal input correction;

    signal input catalog[N][8];
    signal input active[M];
    signal input beneficiary[M];
    signal input key[M];
    signal input cash[M];
    signal input lp[M][N];
    signal input salt[M];
    signal input pot; // the snapshot's
    signal input snapshotSalt;
    signal input finalActive[M];
    signal input finalBeneficiary[M];
    signal input finalKey[M];
    signal input finalCash[M];
    signal input finalLp[M][N];
    signal input finalSalt[M];
    signal input carry;
    signal input residue;
    signal input restSalt;
    signal input basis;
    signal input scoreSalt;
    signal input points[M];
    signal input attempt;
    signal input unused[places];

    component kind = Bool();
    kind.x <== correcting;
    component numberBound = Range(64);
    numberBound.x <== number;

    component last = Accounts(M, N, D);
    component past = Accounts(M, N, D);
    component terms = Catalog(N);
    component scores = W(SCORES_TAG(), M + 4);
    component award = Award(M, N, NO_ROUND);
    for (var n=0; n<N; n++) {
        for (var f=0; f<8; f++) terms.entry[n][f] <== catalog[n][f];
        award.owner[n] <== catalog[n][0];
        award.payback[n] <== catalog[n][4];
        award.duration[n] <== catalog[n][5];
    }
    scores.x[0] <== context;
    scores.x[1] <== day;
    scores.x[2] <== basis;
    scores.x[3] <== scoreSalt;
    for (var i=0; i<M; i++) {
        last.active[i] <== finalActive[i];
        last.beneficiary[i] <== finalBeneficiary[i];
        last.key[i] <== finalKey[i];
        last.cash[i] <== finalCash[i];
        last.salt[i] <== finalSalt[i];
        past.active[i] <== active[i];
        past.beneficiary[i] <== beneficiary[i];
        past.key[i] <== key[i];
        past.cash[i] <== cash[i];
        past.salt[i] <== salt[i];
        award.points[i] <== points[i];
        award.active[i] <== active[i];
        scores.x[4+i] <== points[i];
        for (var n=0; n<N; n++) {
            last.lp[i][n] <== finalLp[i][n];
            past.lp[i][n] <== lp[i][n];
            award.lp[i][n] <== lp[i][n];
        }
    }
    scores.out === scoreRoot;
    component ledger = Ledger();
    ledger.accounts <== last.out;
    ledger.carry <== carry;
    ledger.residue <== residue;
    ledger.salt <== restSalt;
    ledger.out === ledgerRoot;

    // The snapshot, or for the unclosed day the final accounts and carry.
    component unclosed = IsZero();
    unclosed.in <== snapshotRoot;
    component snapshot = Snapshot();
    snapshot.context <== context;
    snapshot.day <== day;
    snapshot.accounts <== past.out;
    snapshot.catalog <== terms.out;
    snapshot.pot <== pot;
    snapshot.salt <== snapshotSalt;
    (1 - unclosed.out) * (snapshot.out - snapshotRoot) === 0;
    unclosed.out * (past.out - last.out) === 0;
    signal ordinary;
    ordinary <== pot + unclosed.out * (funding + carry - pot);
    signal shared;
    shared <== ordinary + correcting * (correction - ordinary);
    award.pot <== shared;

    component noteSalt[M];
    component grant[M];
    component note[M];
    component dummy[places - M];
    component batch = Tree(places, B);
    component bound[M];
    component cipher[M];
    component envelope[M];
    component records = Tree(M, D);
    for (var i=0; i<M; i++) {
        noteSalt[i] = Salt();
        noteSalt[i].key <== finalKey[i];
        noteSalt[i].attempt <== attempt;
        noteSalt[i].position <== i*(1+P) + 1;
        grant[i] = Grant(N);
        grant[i].context <== context;
        grant[i].beneficiary <== beneficiary[i];
        grant[i].day <== day;
        grant[i].settlement <== number + 1;
        grant[i].paid <== 0;
        grant[i].salt <== noteSalt[i].out;
        for (var n=0; n<N; n++) {
            grant[i].durations[n] <== catalog[n][5];
            grant[i].amounts[n] <== award.shares[i][n];
        }
        grant[i].durations[N] <== award.days[i];
        grant[i].amounts[N] <== award.own[i];
        note[i] = Place();
        note[i].used <== active[i];
        note[i].note <== grant[i].out;
        note[i].random <== unused[i*(1+P) + 1];

        bound[i] = Range(64);
        bound[i].x <== award.own[i];
        cipher[i] = Cipher(L);
        cipher[i].key[0] <== finalKey[i];
        cipher[i].key[1] <== attempt;
        cipher[i].nonce <== number + (7 + correcting) * (1 << 64);
        for (var w=0; w<L; w++) {
            var word = 0;
            for (var j=0; j<3; j++) {
                var at = 3*w + j - first;
                if (at >= 0 && at < N) word += award.shares[i][at] * (1 << (64*j));
                if (at == N) word += award.own[i] * (1 << (64*j));
            }
            cipher[i].words[w] <== word;
        }
        envelope[i] = W(ENVELOPE_TAG(), L + 1);
        for (var w=0; w<=L; w++) envelope[i].x[w] <== cipher[i].cipher[w];
        records.leaves[i] <== finalActive[i] * envelope[i].out;
    }
    var blank = 0;
    for (var at=0; at<places; at++) {
        if (at < M*(1+P) && at % (1+P) == 1) batch.leaves[at] <== note[at \ (1+P)].out;
        else {
            dummy[blank] = W(DUMMY_TAG(), 1);
            dummy[blank].x[0] <== unused[at];
            batch.leaves[at] <== dummy[blank].out;
            blank++;
        }
    }
    component bulletin = W(BULLETIN_TAG(), 6);
    bulletin.x[0] <== attempt;
    bulletin.x[1] <== ledger.rest;
    bulletin.x[2] <== 0;
    bulletin.x[3] <== records.out;
    bulletin.x[4] <== last.out;
    bulletin.x[5] <== batch.out;

    component words = H(STATEMENT_TAG(), 12);
    words.x[0] <== context;
    words.x[1] <== 7 + correcting;
    words.x[2] <== number;
    words.x[3] <== day;
    words.x[4] <== scoreRoot;
    words.x[5] <== snapshotRoot;
    words.x[6] <== ledgerRoot;
    words.x[7] <== terms.out;
    words.x[8] <== funding;
    words.x[9] <== correction;
    words.x[10] <== batch.out;
    words.x[11] <== bulletin.out;
    words.out === statement;
}
