pragma circom 2.2.0;
include "../lib/record.circom";
include "../lib/curve.circom";

// Each record at the sizes of the profile, against the published vectors.
template Records(N) {
    signal input keyLeaf[8];
    signal input subject;
    signal input account[N + 5];
    signal input grant[8 + 2*N];
    signal input ticket[7];
    signal input snapshot[6];
    signal input ledger[4]; // accounts root, carry, residue, salt
    signal input salt[3];
    signal input entry[N][8];
    signal output out[9];
    signal output terms[N];
    component a = KeyLeaf();
    a.index <== keyLeaf[0];
    a.beneficiary <== keyLeaf[1];
    a.epoch <== keyLeaf[2];
    for (var i=0; i<4; i++) a.keys[i] <== keyLeaf[3+i];
    a.recovery <== keyLeaf[7];
    out[0] <== a.out;
    component b = Subject();
    b.secret <== subject;
    out[1] <== b.out;
    component c = Account(N);
    c.active <== 1;
    c.index <== account[0];
    c.beneficiary <== account[1];
    c.key <== account[2];
    c.cash <== account[3];
    for (var n=0; n<N; n++) c.lp[n] <== account[4+n];
    c.salt <== account[4+N];
    out[2] <== c.out;
    component d = Grant(N);
    d.context <== grant[0];
    d.beneficiary <== grant[1];
    d.day <== grant[2];
    d.settlement <== grant[3];
    d.paid <== grant[4];
    d.salt <== grant[5];
    for (var n=0; n<=N; n++) {
        d.durations[n] <== grant[6+n];
        d.amounts[n] <== grant[7+N+n];
    }
    out[3] <== d.out;
    component e = Ticket();
    e.context <== ticket[0];
    e.beneficiary <== ticket[1];
    e.amount <== ticket[2];
    e.destination <== ticket[3];
    e.sequence <== ticket[4];
    e.place <== ticket[5];
    e.salt <== ticket[6];
    out[4] <== e.out;
    component f = Snapshot();
    f.context <== snapshot[0];
    f.day <== snapshot[1];
    f.accounts <== snapshot[2];
    f.catalog <== snapshot[3];
    f.pot <== snapshot[4];
    f.salt <== snapshot[5];
    out[5] <== f.out;
    component g = Ledger();
    g.accounts <== ledger[0];
    g.carry <== ledger[1];
    g.residue <== ledger[2];
    g.salt <== ledger[3];
    out[6] <== g.rest;
    out[7] <== g.out;
    component h = Salt();
    h.key <== salt[0];
    h.attempt <== salt[1];
    h.position <== salt[2];
    out[8] <== h.out;
    component i = Catalog(N);
    for (var n=0; n<N; n++) {
        for (var k=0; k<8; k++) i.entry[n][k] <== entry[n][k];
    }
    for (var n=0; n<N; n++) terms[n] <== i.terms[n];
}

template Curve(L) {
    signal input signer[2];
    signal input message;
    signal input signature[3];
    signal input secret;
    signal input viewer[2];
    signal input key[2];
    signal input nonce;
    signal input words[L];
    signal output valid;
    signal output point[2];
    signal output shared[2];
    signal output cipher[L+1];
    component a = Signed();
    component b = Exchange();
    component c = Cipher(L);
    a.message <== message;
    for (var i=0; i<3; i++) a.signature[i] <== signature[i];
    b.secret <== secret;
    c.nonce <== nonce;
    for (var i=0; i<2; i++) {
        a.signer[i] <== signer[i];
        b.viewer[i] <== viewer[i];
        c.key[i] <== key[i];
    }
    for (var i=0; i<L; i++) c.words[i] <== words[i];
    valid <== a.ok;
    for (var i=0; i<2; i++) {
        point[i] <== b.point[i];
        shared[i] <== b.shared[i];
    }
    for (var i=0; i<=L; i++) cipher[i] <== c.cipher[i];
}

// Trees of every width up to 8, bounds and the arithmetic of grants.
template Trees() {
    signal input leaves[8];
    signal input index;
    signal input siblings[3];
    signal output root[8];
    signal output path;
    component a = Tree(1, 3);
    component b = Tree(2, 3);
    component c = Tree(3, 3);
    component d = Tree(5, 3);
    component e = Tree(8, 3);
    a.leaves[0] <== leaves[0];
    for (var i=0; i<2; i++) b.leaves[i] <== leaves[i];
    for (var i=0; i<3; i++) c.leaves[i] <== leaves[i];
    for (var i=0; i<5; i++) d.leaves[i] <== leaves[i];
    for (var i=0; i<8; i++) e.leaves[i] <== leaves[i];
    root[0] <== a.out;
    root[1] <== b.out;
    root[2] <== c.out;
    root[3] <== 0;
    root[4] <== d.out;
    root[5] <== 0;
    root[6] <== 0;
    root[7] <== e.out;
    component bits = Num2Bits(3);
    bits.in <== index;
    component f = Path(3);
    component at = Find(8);
    component leaf = Read(8);
    at.x <== index;
    for (var i=0; i<8; i++) {
        leaf.hot[i] <== at.hot[i];
        leaf.values[i] <== leaves[i];
    }
    f.leaf <== leaf.out;
    for (var l=0; l<3; l++) {
        f.bits[l] <== bits.out[l];
        f.siblings[l] <== siblings[l];
    }
    path <== f.out;
}

template Rules(M, N) {
    signal input any;
    signal input small[2]; // below 2^64
    signal input pot;
    signal input points[M];
    signal input active[M];
    signal input lp[M][N];
    signal input owner[N];
    signal input payback[N];
    signal input duration[N];
    signal input elapsed;
    signal input durations[N+1];
    signal input amounts[N+1];
    signal output fits;
    signal output value;
    signal output most;
    signal output shares[M][N];
    signal output own[M];
    signal output days[M];
    signal output carry;
    signal output residue;
    signal output vested;
    component a = Fits(64);
    a.x <== any;
    fits <== a.ok;
    value <== a.value;
    component b = AtMost(64);
    b.a <== small[0];
    b.b <== small[1];
    most <== b.out;
    component c = Award(M, N, 800);
    c.pot <== pot;
    for (var i=0; i<M; i++) {
        c.points[i] <== points[i];
        c.active[i] <== active[i];
        for (var n=0; n<N; n++) c.lp[i][n] <== lp[i][n];
    }
    for (var n=0; n<N; n++) {
        c.owner[n] <== owner[n];
        c.payback[n] <== payback[n];
        c.duration[n] <== duration[n];
    }
    for (var i=0; i<M; i++) {
        for (var n=0; n<N; n++) shares[i][n] <== c.shares[i][n];
        own[i] <== c.own[i];
        days[i] <== c.days[i];
    }
    carry <== c.carry;
    residue <== c.residue;
    component d = Vested(N);
    d.elapsed <== elapsed;
    for (var n=0; n<=N; n++) {
        d.durations[n] <== durations[n];
        d.amounts[n] <== amounts[n];
    }
    vested <== d.out;
}
