pragma circom 2.2.0;
include "hash.circom";
include "bound.circom";

// The records of the protocol and the rules that turn points into grants.

template KeyLeaf() {
    signal input index;
    signal input beneficiary;
    signal input epoch;
    signal input keys[4]; // spending x, y, viewing x, y
    signal input recovery; // hash of the recovery secret
    signal output out;
    component hash = H(KEY_TAG(), 8);
    hash.x[0] <== index;
    hash.x[1] <== beneficiary;
    hash.x[2] <== epoch;
    for (var i=0; i<4; i++) hash.x[3+i] <== keys[i];
    hash.x[7] <== recovery;
    out <== hash.out;
}

template Subject() {
    signal input secret;
    signal output out;
    component hash = W(SUBJECT_TAG(), 1);
    hash.x[0] <== secret;
    out <== hash.out;
}

// An account leaf, or 0 for a position that is not active. An inactive
// position has no beneficiary, key, cash or LP.
template Account(N) {
    signal input active;
    signal input index;
    signal input beneficiary;
    signal input key;
    signal input cash;
    signal input lp[N];
    signal input salt;
    signal output out;
    component hash = W(ACCOUNT_TAG(), N + 5);
    hash.x[0] <== index;
    hash.x[1] <== beneficiary;
    hash.x[2] <== key;
    hash.x[3] <== cash;
    for (var n=0; n<N; n++) hash.x[4+n] <== lp[n];
    hash.x[4+N] <== salt;
    out <== active * hash.out;
}

// Opens the accounts of one root and forces every inactive value to 0.
template Accounts(M, N, D) {
    signal input active[M];
    signal input beneficiary[M];
    signal input key[M];
    signal input cash[M];
    signal input lp[M][N];
    signal input salt[M];
    signal output out;
    component bit[M];
    component leaf[M];
    component tree = Tree(M, D);
    for (var i=0; i<M; i++) {
        bit[i] = Bool();
        bit[i].x <== active[i];
        (1 - active[i]) * beneficiary[i] === 0;
        (1 - active[i]) * key[i] === 0;
        (1 - active[i]) * cash[i] === 0;
        for (var n=0; n<N; n++) (1 - active[i]) * lp[i][n] === 0;
        leaf[i] = Account(N);
        leaf[i].active <== active[i];
        leaf[i].index <== i;
        leaf[i].beneficiary <== beneficiary[i];
        leaf[i].key <== key[i];
        leaf[i].cash <== cash[i];
        for (var n=0; n<N; n++) leaf[i].lp[n] <== lp[i][n];
        leaf[i].salt <== salt[i];
        tree.leaves[i] <== leaf[i].out;
    }
    out <== tree.out;
}

// The catalog of one day. Fields per node: owner, round, seeder, fee, payback,
// duration, release, phase.
template Catalog(N) {
    signal input entry[N][8];
    signal output terms[N];
    signal output out;
    var width[8] = [8, 32, 8, 16, 16, 16, 32, 8];
    component owner[N];
    component round[N];
    component seeder[N];
    component rates[N][3];
    component release[N];
    component phase[N];
    component hash[N];
    component tree = Tree(N, ceilLog2(N));
    for (var n=0; n<N; n++) {
        owner[n] = Range(8);
        owner[n].x <== entry[n][0];
        round[n] = Range(32);
        round[n].x <== entry[n][1];
        seeder[n] = Range(8);
        seeder[n].x <== entry[n][2];
        for (var i=0; i<3; i++) {
            rates[n][i] = Range(16);
            rates[n][i].x <== entry[n][3+i];
        }
        release[n] = Range(32);
        release[n].x <== entry[n][6];
        phase[n] = Range(8);
        phase[n].x <== entry[n][7];
        var packed = n;
        var shift = 8;
        for (var i=0; i<8; i++) {
            packed += entry[n][i] * (1 << shift);
            shift += width[i];
        }
        hash[n] = H(ENTRY_TAG(), 1);
        hash[n].x[0] <== packed;
        terms[n] <== hash[n].out;
        tree.leaves[n] <== hash[n].out;
    }
    out <== tree.out;
}

template Snapshot() {
    signal input context;
    signal input day;
    signal input accounts;
    signal input catalog;
    signal input pot;
    signal input salt;
    signal output out;
    component hash = W(SNAPSHOT_TAG(), 6);
    hash.x[0] <== context;
    hash.x[1] <== day;
    hash.x[2] <== accounts;
    hash.x[3] <== catalog;
    hash.x[4] <== pot;
    hash.x[5] <== salt;
    out <== hash.out;
}

template Ledger() {
    signal input accounts;
    signal input carry;
    signal input residue;
    signal input salt;
    signal output rest;
    signal output out;
    component inner = H(REST_TAG(), 3);
    inner.x[0] <== carry;
    inner.x[1] <== residue;
    inner.x[2] <== salt;
    rest <== inner.out;
    component outer = H(LEDGER_TAG(), 2);
    outer.x[0] <== accounts;
    outer.x[1] <== rest;
    out <== outer.out;
}

template Salt() {
    signal input key;
    signal input attempt;
    signal input position;
    signal output out;
    component hash = W(SALT_TAG(), 3);
    hash.x[0] <== key;
    hash.x[1] <== attempt;
    hash.x[2] <== position;
    out <== hash.out;
}

// A grant note. Amount n vests over duration n. The last pair is the member's
// own share.
template Grant(N) {
    signal input context;
    signal input beneficiary;
    signal input day;
    signal input settlement;
    signal input paid;
    signal input salt;
    signal input durations[N+1];
    signal input amounts[N+1];
    signal output out;
    component hash = W(GRANT_TAG(), 8 + 2*N);
    hash.x[0] <== context;
    hash.x[1] <== beneficiary;
    hash.x[2] <== day;
    hash.x[3] <== settlement;
    hash.x[4] <== paid;
    hash.x[5] <== salt;
    for (var n=0; n<=N; n++) {
        hash.x[6+n] <== durations[n];
        hash.x[7+N+n] <== amounts[n];
    }
    out <== hash.out;
}

template Ticket() {
    signal input context;
    signal input beneficiary;
    signal input amount;
    signal input destination;
    signal input sequence;
    signal input place;
    signal input salt;
    signal output out;
    component hash = W(TICKET_TAG(), 7);
    hash.x[0] <== context;
    hash.x[1] <== beneficiary;
    hash.x[2] <== amount;
    hash.x[3] <== destination;
    hash.x[4] <== sequence;
    hash.x[5] <== place;
    hash.x[6] <== salt;
    out <== hash.out;
}

// A place in a batch: the note, or a commitment that no proof accepts.
template Place() {
    signal input used;
    signal input note;
    signal input random;
    signal output out;
    component dummy = W(DUMMY_TAG(), 1);
    dummy.x[0] <== random;
    out <== dummy.out + used * (note - dummy.out);
}

// Whether a note is at a position of the note tree. The proof opens whatever is
// there, so a wrong claim has a witness too. The root is checked when `check`
// is 1.
template NoteAt(B, T) {
    signal input note;
    signal input position; // any field element
    signal input root;
    signal input check;
    signal input exit; // the batch is an exit remainder
    signal input none; // nothing was appended at this position
    signal input found; // the commitment that is there
    signal input inner[B];
    signal input outer[T];
    signal output out;
    component flag[2];
    flag[0] = Bool();
    flag[0].x <== exit;
    flag[1] = Bool();
    flag[1].x <== none;
    component place = Fits(B + T);
    place.x <== position;
    component batch = Path(B);
    batch.leaf <== found;
    for (var l=0; l<B; l++) {
        batch.bits[l] <== place.bit[l];
        batch.siblings[l] <== inner[l];
    }
    // The first hash of H(BATCH, root) or H(EXIT-BATCH, root).
    component head[2];
    head[0] = P();
    head[0].a <== BATCH_TAG();
    head[0].b <== 1;
    head[1] = P();
    head[1].a <== EXIT_BATCH_TAG();
    head[1].b <== 1;
    component leaf = P();
    leaf.a <== head[0].out + exit * (head[1].out - head[0].out);
    leaf.b <== batch.out;
    component tree = Path(T);
    tree.leaf <== (1 - none) * leaf.out;
    for (var l=0; l<T; l++) {
        tree.bits[l] <== place.bit[B+l];
        tree.siblings[l] <== outer[l];
    }
    check * (tree.out - root) === 0;
    component same = IsZero();
    same.in <== found - note;
    component every = All(3);
    every.x[0] <== place.ok;
    every.x[1] <== 1 - none;
    every.x[2] <== same.out;
    out <== every.out;
}

// Vested value of a grant, each amount rounded down on its own. Durations are
// above 0, and every value is a real note's or 0.
template Vested(N) {
    signal input elapsed; // below 2^32
    signal input durations[N+1];
    signal input amounts[N+1];
    signal output out;
    component early[N+1];
    component divide[N+1];
    component share[N+1];
    signal capped[N+1];
    var sum = 0;
    for (var n=0; n<=N; n++) {
        early[n] = AtMost(32);
        early[n].a <== elapsed;
        early[n].b <== durations[n];
        capped[n] <== durations[n] + early[n].out * (elapsed - durations[n]);
        divide[n] = Reciprocal();
        divide[n].of <== durations[n];
        share[n] = Floor(16);
        share[n].a <== amounts[n] * capped[n];
        share[n].b <== durations[n];
        share[n].reciprocal <== divide[n].out;
        sum += share[n].q;
    }
    out <== sum;
}

// floor(pool * units / sum of units) for everyone, and what is left. With no
// units at all everyone gets 0.
template Share(M) {
    signal input pool;
    signal input units[M];
    signal output grants[M];
    signal output left;
    var sum = 0;
    var paid = 0;
    for (var i=0; i<M; i++) sum += units[i];
    component none = IsZero();
    none.in <== sum;
    signal supply;
    supply <== sum + none.out;
    component divide = Reciprocal();
    divide.of <== supply;
    component share[M];
    for (var i=0; i<M; i++) {
        share[i] = Floor(64);
        share[i].a <== pool * units[i];
        share[i].b <== supply;
        share[i].reciprocal <== divide.out;
        grants[i] <== share[i].q;
        paid += share[i].q;
    }
    left <== pool - paid;
}

// One decision against the snapshot of its day.
template Award(M, N, NO_ROUND) {
    signal input pot;
    signal input points[M];
    signal input active[M];
    signal input lp[M][N];
    signal input owner[N]; // index + 1, or 0
    signal input payback[N];
    signal input duration[N];
    signal output shares[M][N];
    signal output own[M];
    signal output days[M]; // the duration of the own share
    signal output carry;
    signal output residue;
    component bound[M];
    component gross = Share(M);
    gross.pool <== pot;
    for (var i=0; i<M; i++) {
        bound[i] = Range(32);
        bound[i].x <== points[i];
        gross.units[i] <== active[i] * points[i];
    }
    carry <== gross.left;
    component who[N];
    component earned[N];
    component backed[N];
    component cut[N];
    component split[N];
    signal pool[N];
    signal taken[M][N];
    signal longer[M][N];
    var left = 0;
    for (var n=0; n<N; n++) {
        who[n] = Find(M);
        who[n].x <== owner[n] - 1;
        earned[n] = Read(M);
        var supply = 0;
        for (var i=0; i<M; i++) {
            earned[n].hot[i] <== who[n].hot[i];
            earned[n].values[i] <== gross.grants[i];
            supply += lp[i][n];
        }
        backed[n] = IsZero();
        backed[n].in <== supply;
        cut[n] = Floor(14);
        cut[n].a <== earned[n].out * payback[n];
        cut[n].b <== 10000;
        cut[n].reciprocal <== (1 << 128) \ 10000;
        pool[n] <== (1 - backed[n].out) * cut[n].q;
        split[n] = Share(M);
        split[n].pool <== pool[n];
        for (var i=0; i<M; i++) split[n].units[i] <== lp[i][n];
        for (var i=0; i<M; i++) {
            shares[i][n] <== split[n].grants[i];
            taken[i][n] <== who[n].hot[i] * pool[n];
            longer[i][n] <== who[n].hot[i] * (duration[n] - NO_ROUND);
        }
        left += split[n].left;
    }
    residue <== left;
    for (var i=0; i<M; i++) {
        var paid = 0;
        var time = NO_ROUND;
        for (var n=0; n<N; n++) {
            paid += taken[i][n];
            time += longer[i][n];
        }
        own[i] <== gross.grants[i] - paid;
        days[i] <== time;
    }
}
