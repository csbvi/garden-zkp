pragma circom 2.2.0;
// COST MODEL ONLY. A synthetic workload with the shape and size of one full
// settlement day. It is not a protocol circuit, has had no review and must
// never authorize a payment. Every value given to it is synthetic.
include "poseidon.circom";
include "eddsaposeidon.circom";
include "escalarmulany.circom";
include "escalarmulfix.circom";
include "bitify.circom";
include "comparators.circom";
include "gates.circom";
include "babyjub.circom";

function ceilLog2(n) {
    var bits = 0;
    while ((1 << bits) < n) bits++;
    return bits;
}

function levelSize(n, level) {
    var size = n;
    for (var i=0; i<level; i++) size = (size + 1) \ 2;
    return size;
}

function innerNodes(n) {
    var total = 0;
    while (n > 1) {
        n = (n + 1) \ 2;
        total += n;
    }
    return total;
}

// Same constraints as the repository's Bounded template. The collaborative
// prover has a fast path for circomlib's template name.
template Range(n) {
    signal input x;
    component bits = Num2Bits(n);
    bits.in <== x;
}

// A hint for Floor: 2^128 / b, rounded down. Nothing constrains it. A joint
// integer division sends megabytes, so each divisor is divided into once, and
// the quotients that share it take a multiplication, a shift and a comparison.
template Reciprocal() {
    signal input of;
    signal output out;
    out <-- (1 << 128) \ of;
}

// Exact floor of a/b, with both sides of an R-bit remainder checked. The
// constraints fix q for any hint. For a below 2^128 the guess is q or q - 1.
template Floor(R) {
    signal input a;
    signal input b;
    signal input reciprocal;
    signal output q;
    signal r;
    var guess = (a * reciprocal) >> 128;
    q <-- guess + ((a - guess * b - b + (1 << 64)) >> 64);
    r <== a - q * b;
    component whole = Range(64);
    component low = Range(R);
    component high = Range(R);
    whole.x <== q;
    low.x <== r;
    high.x <== b - 1 - r;
}

// Two canonical 128-bit limbs of one BN254 scalar.
template Limbs() {
    signal input value;
    signal output low;
    signal output high;
    component bits = Num2Bits_strict();
    bits.in <== value;
    var lo = 0;
    var hi = 0;
    for (var i=0; i<128; i++) lo += bits.out[i] * (1 << i);
    for (var i=128; i<254; i++) hi += bits.out[i] * (1 << (i-128));
    low <== lo;
    high <== hi;
}

// Non-identity prime subgroup membership by a cofactor preimage.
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

template Signature() {
    signal input signer[2];
    signal input message;
    signal input signature[3];
    signal input preimages[4];
    component validKey = Subgroup();
    component validR = Subgroup();
    component verify = EdDSAPoseidonVerifier();
    for (var i=0; i<2; i++) {
        validKey.point[i] <== signer[i];
        validKey.preimage[i] <== preimages[i];
        validR.point[i] <== signature[i];
        validR.preimage[i] <== preimages[2+i];
    }
    verify.enabled <== 1;
    verify.Ax <== signer[0];
    verify.Ay <== signer[1];
    verify.R8x <== signature[0];
    verify.R8y <== signature[1];
    verify.S <== signature[2];
    verify.M <== message;
}

// Root of a depth-D tree with M leaves on the left and zero leaves elsewhere.
template DenseRoot(M, D) {
    signal input leaves[M];
    signal output out;
    component empty[D];
    signal blank[D+1];
    signal node[D+1][M];
    // One flat array with no unused place: the prover fills component arrays in
    // order and would put everything after a gap in the wrong place.
    component join[innerNodes(M)];
    var at = 0;
    blank[0] <== 0;
    for (var i=0; i<M; i++) node[0][i] <== leaves[i];
    for (var l=0; l<D; l++) {
        empty[l] = Poseidon(2);
        empty[l].inputs[0] <== blank[l];
        empty[l].inputs[1] <== blank[l];
        blank[l+1] <== empty[l].out;
        var size = levelSize(M, l);
        var above = levelSize(M, l+1);
        for (var i=0; i<above; i++) {
            join[at] = Poseidon(2);
            join[at].inputs[0] <== node[l][2*i];
            if (2*i+1 < size) join[at].inputs[1] <== node[l][2*i+1];
            else join[at].inputs[1] <== blank[l];
            node[l+1][i] <== join[at].out;
            at++;
        }
        for (var i=above; i<M; i++) node[l+1][i] <== 0;
    }
    out <== node[D][0];
}

template Path(D) {
    signal input leaf;
    signal input bits[D];
    signal input siblings[D];
    signal output out;
    signal node[D+1];
    signal swap[D];
    component join[D];
    node[0] <== leaf;
    for (var l=0; l<D; l++) {
        swap[l] <== bits[l] * (siblings[l] - node[l]);
        join[l] = Poseidon(2);
        join[l].inputs[0] <== node[l] + swap[l];
        join[l].inputs[1] <== siblings[l] - swap[l];
        node[l+1] <== join[l].out;
    }
    out <== node[D];
}

// Unit vector at a secret index. About M multiplications, no lookup leak.
template Select(M) {
    var D = ceilLog2(M);
    signal input index;
    signal output hot[M];
    signal output bit[D];
    component bits = Num2Bits(D);
    bits.in <== index;
    for (var l=0; l<D; l++) bit[l] <== bits.out[l];
    signal tree[D+1][1 << D];
    tree[0][0] <== 1;
    for (var l=0; l<D; l++) {
        for (var i=0; i<(1 << l); i++) {
            tree[l+1][2*i+1] <== tree[l][i] * bits.out[D-1-l];
            tree[l+1][2*i] <== tree[l][i] - tree[l+1][2*i+1];
        }
        for (var i=(2 << l); i<(1 << D); i++) tree[l+1][i] <== 0;
    }
    for (var i=1; i<(1 << D); i++) tree[0][i] <== 0;
    var sum = 0;
    for (var i=0; i<M; i++) {
        hot[i] <== tree[D][i];
        sum += hot[i];
    }
    sum === 1;
}

// Inner product used to read one value from all members.
template Read(M) {
    signal input hot[M];
    signal input values[M];
    signal output out;
    signal part[M];
    var sum = 0;
    for (var i=0; i<M; i++) {
        part[i] <== hot[i] * values[i];
        sum += part[i];
    }
    out <== sum;
}

// One hash up to circomlib's limit of 16 inputs, then a chain: the first 16,
// and after that the running digest with up to 15 more. The last link is only
// as wide as it needs to be.
template Wide(Q) {
    signal input fields[Q];
    signal output out;
    var full = Q <= 16 ? 0 : (Q - 2) \ 15; // links before the last
    var left = Q <= 16 ? Q : Q - 1 - 15*full;
    component link[full];
    component last = Poseidon(full == 0 ? Q : left + 1);
    for (var c=0; c<full; c++) {
        link[c] = Poseidon(16);
        for (var j=0; j<16; j++) {
            if (c > 0 && j == 0) link[c].inputs[j] <== link[c-1].out;
            else link[c].inputs[j] <== fields[15*c + j];
        }
    }
    if (full == 0) {
        for (var j=0; j<Q; j++) last.inputs[j] <== fields[j];
    } else {
        last.inputs[0] <== link[full-1].out;
        for (var j=0; j<left; j++) last.inputs[1+j] <== fields[1 + 15*full + j];
    }
    out <== last.out;
}

// Tags are small constants here. Their values do not change the cost.
template KeyLeaf() {
    signal input index;
    signal input beneficiary;
    signal input epoch;
    signal input keys[4]; // spending point, viewing point
    signal input recovery;
    signal output out;
    component hash = Poseidon(9);
    hash.inputs[0] <== 13;
    hash.inputs[1] <== index;
    hash.inputs[2] <== beneficiary;
    hash.inputs[3] <== epoch;
    for (var i=0; i<4; i++) hash.inputs[4+i] <== keys[i];
    hash.inputs[8] <== recovery;
    out <== hash.out;
}

template AccountLeaf(N) {
    signal input index;
    signal input beneficiary;
    signal input key;
    signal input cash;
    signal input lp[N];
    signal input salt;
    signal output out;
    component hash = Wide(6 + N);
    hash.fields[0] <== 18;
    hash.fields[1] <== index;
    hash.fields[2] <== beneficiary;
    hash.fields[3] <== key;
    hash.fields[4] <== cash;
    hash.fields[5] <== salt;
    for (var n=0; n<N; n++) hash.fields[6+n] <== lp[n];
    out <== hash.out;
}

// A grant with U durations and J amounts. Amount j vests over duration j % U.
// Shape A: N durations, then N position shares and N owner shares.
// Shape B: N position shares and one owner share, each with its duration.
template Grant(U, J) {
    signal input context;
    signal input beneficiary;
    signal input day;
    signal input settlement;
    signal input paid;
    signal input salt;
    signal input durations[U];
    signal input amounts[J];
    signal output out;
    component hash = Wide(7 + U + J);
    hash.fields[0] <== 19;
    hash.fields[1] <== context;
    hash.fields[2] <== beneficiary;
    hash.fields[3] <== day;
    hash.fields[4] <== settlement;
    hash.fields[5] <== paid;
    hash.fields[6] <== salt;
    for (var n=0; n<U; n++) hash.fields[7+n] <== durations[n];
    for (var j=0; j<J; j++) hash.fields[7+U+j] <== amounts[j];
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
    component hash = Poseidon(8);
    hash.inputs[0] <== 20;
    hash.inputs[1] <== context;
    hash.inputs[2] <== beneficiary;
    hash.inputs[3] <== amount;
    hash.inputs[4] <== destination;
    hash.inputs[5] <== sequence;
    hash.inputs[6] <== place;
    hash.inputs[7] <== salt;
    out <== hash.out;
}

template Salt() {
    signal input key;
    signal input attempt;
    signal input position;
    signal output out;
    component hash = Poseidon(4);
    hash.inputs[0] <== 31;
    hash.inputs[1] <== key;
    hash.inputs[2] <== attempt;
    hash.inputs[3] <== position;
    out <== hash.out;
}

// The real commitment, or a random one that no proof accepts.
template Place() {
    signal input used;
    signal input commitment;
    signal input random;
    signal output out;
    component dummy = Poseidon(2);
    dummy.inputs[0] <== 22;
    dummy.inputs[1] <== random;
    out <== dummy.out + used * (commitment - dummy.out);
}

// Vested value of one grant, each amount rounded down on its own.
template Vested(U, J) {
    signal input elapsed;
    signal input durations[U];
    signal input amounts[J];
    signal output out;
    component elapsedBound = Range(16);
    elapsedBound.x <== elapsed;
    component early[U];
    component durationBound[U];
    signal capped[U];
    component share[J];
    component reciprocal[U];
    var sum = 0;
    for (var n=0; n<U; n++) {
        reciprocal[n] = Reciprocal();
        reciprocal[n].of <== durations[n];
        durationBound[n] = Range(16);
        durationBound[n].x <== durations[n];
        early[n] = LessThan(16);
        early[n].in[0] <== elapsed;
        early[n].in[1] <== durations[n];
        capped[n] <== durations[n] + early[n].out * (elapsed - durations[n]);
    }
    for (var j=0; j<J; j++) {
        share[j] = Floor(16);
        share[j].a <== amounts[j] * capped[j % U];
        share[j].b <== durations[j % U];
        share[j].reciprocal <== reciprocal[j % U].out;
        sum += share[j].q;
    }
    out <== sum;
}

template Catalog(N) {
    signal input owner[N];
    signal input round[N];
    signal input seeder[N];
    signal input fee[N];
    signal input payback[N];
    signal input duration[N];
    signal input release[N];
    signal input phase[N];
    signal output terms[N];
    signal output out;
    component entry[N];
    component tree = DenseRoot(N, ceilLog2(N));
    for (var n=0; n<N; n++) {
        entry[n] = Poseidon(10);
        entry[n].inputs[0] <== 34;
        entry[n].inputs[1] <== n;
        entry[n].inputs[2] <== owner[n];
        entry[n].inputs[3] <== round[n];
        entry[n].inputs[4] <== seeder[n];
        entry[n].inputs[5] <== fee[n];
        entry[n].inputs[6] <== payback[n];
        entry[n].inputs[7] <== duration[n];
        entry[n].inputs[8] <== release[n];
        entry[n].inputs[9] <== phase[n];
        terms[n] <== entry[n].out;
        tree.leaves[n] <== entry[n].out;
    }
    out <== tree.out;
}

template SnapshotRoot() {
    signal input fields[6]; // context, day, accounts, catalog, pot, salt
    signal output out;
    component hash = Poseidon(7);
    hash.inputs[0] <== 32;
    for (var i=0; i<6; i++) hash.inputs[1+i] <== fields[i];
    out <== hash.out;
}

template LedgerRoot() {
    signal input accounts;
    signal input carry;
    signal input residue;
    signal input salt;
    signal output rest;
    signal output out;
    component inner = Poseidon(4);
    inner.inputs[0] <== 17;
    inner.inputs[1] <== carry;
    inner.inputs[2] <== residue;
    inner.inputs[3] <== salt;
    rest <== inner.out;
    component outer = Poseidon(3);
    outer.inputs[0] <== 16;
    outer.inputs[1] <== accounts;
    outer.inputs[2] <== rest;
    out <== outer.out;
}

template Allocation(M) {
    signal input pool;
    signal input units[M];
    signal output grants[M];
    signal output dust;
    signal supply;
    var sum = 0;
    var paid = 0;
    for (var i=0; i<M; i++) sum += units[i];
    supply <== sum;
    component share[M];
    component reciprocal = Reciprocal();
    reciprocal.of <== supply;
    for (var i=0; i<M; i++) {
        share[i] = Floor(64);
        share[i].reciprocal <== reciprocal.out;
        share[i].a <== pool * units[i];
        share[i].b <== supply;
        grants[i] <== share[i].q;
        paid += grants[i];
    }
    dust <== pool - paid;
}

// Published three-word-rate Poseidon cipher with an authentication word.
template Cipher(L) {
    var blocks = (L + 2) \ 3;
    signal input key[2];
    signal input nonce;
    signal input words[L];
    signal output cipher[3*blocks + 1];
    component permute[blocks+1];
    for (var b=0; b<=blocks; b++) {
        permute[b] = PoseidonEx(3, 4);
        if (b == 0) {
            permute[b].initialState <== 0;
            permute[b].inputs[0] <== key[0];
            permute[b].inputs[1] <== key[1];
            permute[b].inputs[2] <== L * (1 << 128) + nonce;
        } else {
            permute[b].initialState <== permute[b-1].out[0];
            for (var i=0; i<3; i++) permute[b].inputs[i] <== cipher[3*(b-1)+i];
        }
        if (b < blocks) {
            for (var i=0; i<3; i++) {
                if (3*b+i < L) cipher[3*b+i] <== permute[b].out[i+1] + words[3*b+i];
                else cipher[3*b+i] <== permute[b].out[i+1];
            }
        }
    }
    cipher[3*blocks] <== permute[blocks].out[1];
}

// Fresh Baby Jubjub key exchange with an enrolled viewing key.
template Exchange() {
    signal input secret;
    signal input viewer[2];
    signal output ephemeral[2];
    signal output shared[2];
    var BASE8[2] = [
        5299619240641551281634865583518297030282874472190772894086521144482721001553,
        16950150798460657717958625567821834550301663161624707787222815936182638968203
    ];
    component bits = Num2Bits(251);
    bits.in <== secret;
    component fixed = EscalarMulFix(251, BASE8);
    component any = EscalarMulAny(251);
    for (var i=0; i<2; i++) any.p[i] <== viewer[i];
    for (var i=0; i<251; i++) {
        fixed.e[i] <== bits.out[i];
        any.e[i] <== bits.out[i];
    }
    for (var i=0; i<2; i++) {
        ephemeral[i] <== fixed.out[i];
        shared[i] <== any.out[i];
    }
}

// Commitment to one encrypted record, chained 13 words at a time.
template RecordLeaf(W) {
    signal input words[W];
    signal output out;
    var chunks = (W + 12) \ 13;
    component hash[chunks];
    for (var c=0; c<chunks; c++) {
        hash[c] = Poseidon(14);
        if (c == 0) hash[c].inputs[0] <== 0;
        else hash[c].inputs[0] <== hash[c-1].out;
        for (var j=0; j<13; j++) {
            if (13*c+j < W) hash[c].inputs[1+j] <== words[13*c+j];
            else hash[c].inputs[1+j] <== 0;
        }
    }
    out <== hash[chunks-1].out;
}

// OPEN 1 commits to the plain words for a later batch proof to encrypt.
template Row(L, OPEN) {
    signal input key[2];
    signal input nonce;
    signal input words[L];
    signal input ephemeral[2];
    signal output out;
    component sealed;
    component plain;
    if (OPEN == 1) {
        plain = Plain(L);
        for (var i=0; i<2; i++) plain.key[i] <== key[i];
        for (var i=0; i<L; i++) plain.words[i] <== words[i];
        out <== plain.out;
    } else {
        sealed = Record(L);
        for (var i=0; i<2; i++) {
            sealed.key[i] <== key[i];
            sealed.ephemeral[i] <== ephemeral[i];
        }
        sealed.nonce <== nonce;
        for (var i=0; i<L; i++) sealed.words[i] <== words[i];
        out <== sealed.out;
    }
}

template Record(L) {
    var W = 3*((L + 2) \ 3) + 1;
    signal input key[2];
    signal input nonce;
    signal input words[L];
    signal input ephemeral[2];
    signal output out;
    component cipher = Cipher(L);
    component leaf = RecordLeaf(W + 2);
    for (var i=0; i<2; i++) {
        cipher.key[i] <== key[i];
        leaf.words[i] <== ephemeral[i];
    }
    cipher.nonce <== nonce;
    for (var i=0; i<L; i++) cipher.words[i] <== words[i];
    for (var i=0; i<W; i++) leaf.words[2+i] <== cipher.cipher[i];
    out <== leaf.out;
}

// Commitment to a record and its key, for a batch proof to open. The record
// holds two fresh blinds, so this reveals nothing on its own.
template Plain(L) {
    signal input key[2];
    signal input words[L];
    signal output out;
    component leaf = RecordLeaf(L + 2);
    for (var i=0; i<2; i++) leaf.words[i] <== key[i];
    for (var i=0; i<L; i++) leaf.words[2+i] <== words[i];
    out <== leaf.out;
}

// One public digest of Q fields, 15 at a time after the first 16.
template Digest(Q) {
    var chunks = (Q - 1 + 14) \ 15;
    signal input fields[Q];
    signal output out;
    component hash[chunks];
    for (var c=0; c<chunks; c++) {
        hash[c] = Poseidon(16);
        for (var j=0; j<16; j++) {
            var at = 15*c + j;
            if (c > 0 && j == 0) hash[c].inputs[j] <== hash[c-1].out;
            else if (at < Q) hash[c].inputs[j] <== fields[at];
            else hash[c].inputs[j] <== 0;
        }
    }
    out <== hash[chunks-1].out;
}

// R full scalars published as two canonical limbs each. Small words are free.
template Direct(R) {
    signal input fields[R];
    signal output words[2*R];
    component limbs[R];
    for (var i=0; i<R; i++) {
        limbs[i] = Limbs();
        limbs[i].value <== fields[i];
        words[2*i] <== limbs[i].low;
        words[2*i+1] <== limbs[i].high;
    }
}

// The draft's one-field-at-a-time chain: h = P(tag, n), then h = P(h, x).
template Chain(Q) {
    signal input fields[Q];
    signal output out;
    component hash[Q+1];
    hash[0] = Poseidon(2);
    hash[0].inputs[0] <== 1;
    hash[0].inputs[1] <== Q;
    for (var i=0; i<Q; i++) {
        hash[i+1] = Poseidon(2);
        hash[i+1].inputs[0] <== hash[i].out;
        hash[i+1].inputs[1] <== fields[i];
    }
    out <== hash[Q].out;
}

// The draft's record as written: one pad permutation per word, a chained tag,
// then the ciphertext and tag hashed once more into the bulletin.
template DraftRecord(L) {
    signal input key;
    signal input attempt;
    signal input words[L];
    signal output out;
    component nonce = Chain(2);
    nonce.fields[0] <== attempt;
    nonce.fields[1] <== key;
    component pad[L];
    component tag = Chain(L+1);
    component leaf = Chain(L+1);
    tag.fields[0] <== nonce.out;
    for (var i=0; i<L; i++) {
        pad[i] = Poseidon(2);
        pad[i].inputs[0] <== nonce.out;
        pad[i].inputs[1] <== i;
        tag.fields[i+1] <== pad[i].out + words[i];
        leaf.fields[i] <== pad[i].out + words[i];
    }
    leaf.fields[L] <== tag.out;
    out <== leaf.out;
}

// The part of an order slot that does not depend on the number of members.
// D, B and T are the depths of the key tree, a batch and the note tree.
// Not modelled: the reasons for rejecting an order. An invalid order has no
// witness here. The real relation needs about ten more comparisons per slot.
template Slot(N, D, B, T, U, J) {
    var C = B + T;
    signal input context;
    signal input day;
    signal input sequence;
    signal input place;
    signal input keyRoot;
    signal input noteRoot;
    signal input attempt;
    signal input notePlace;   // place of this slot's remainder in the batch
    signal input ticketPlace;
    signal input fee[N];
    signal input round[N];
    signal input terms[N];
    signal input index[2];    // sender, recipient
    signal input bits[2][D];
    signal input recordKey;
    signal input kinds[7]; // idle, seed, enter, redeem, transfer, claim, withdraw
    signal input choice[N];
    signal input number;
    signal input amount;
    signal input minimum;
    signal input destination;
    signal input beneficiaries[2];
    signal input epochs[2];
    signal input keys[2][4];
    signal input recoveries[2];
    signal input keySiblings[2][D];
    signal input consent[2][3];
    signal input preimages[2][4];
    signal input secret; // marker key
    signal input noteDay;
    signal input noteSettlement;
    signal input notePaid;
    signal input noteSalt;
    signal input noteDurations[U];
    signal input noteAmounts[J];
    signal input notePosition;
    signal input noteSiblings[C];
    signal input random[4];
    signal output cashOut;
    signal output cashIn;
    signal output lpOut;
    signal output lpIn;
    signal output lpMoved;
    signal output charge;
    signal output leaf;
    signal output remainder;
    signal output ticket;
    signal output tickets;
    signal output marker;
    signal output action;

    var kind = 0;
    var kindSum = 0;
    for (var i=0; i<7; i++) {
        kinds[i] * (1 - kinds[i]) === 0;
        kindSum += kinds[i];
        kind += i * kinds[i];
    }
    kindSum === 1;
    action <== kind;
    var node = 0;
    var nodeSum = 0;
    for (var n=0; n<N; n++) {
        choice[n] * (1 - choice[n]) === 0;
        nodeSum += choice[n];
        node += n * choice[n];
    }
    nodeSum === 1;
    signal picked[3][N];
    var rate = 0;
    var currentRound = 0;
    var currentTerms = 0;
    for (var n=0; n<N; n++) {
        picked[0][n] <== choice[n] * fee[n];
        picked[1][n] <== choice[n] * round[n];
        picked[2][n] <== choice[n] * terms[n];
        rate += picked[0][n];
        currentRound += picked[1][n];
        currentTerms += picked[2][n];
    }
    component amountBound = Range(64);
    amountBound.x <== amount;

    // Current keys of the sender and the recipient.
    component keyLeaf[2];
    component keyPath[2];
    for (var i=0; i<2; i++) {
        keyLeaf[i] = KeyLeaf();
        keyLeaf[i].index <== index[i];
        keyLeaf[i].beneficiary <== beneficiaries[i];
        keyLeaf[i].epoch <== epochs[i];
        for (var j=0; j<4; j++) keyLeaf[i].keys[j] <== keys[i][j];
        keyLeaf[i].recovery <== recoveries[i];
        keyPath[i] = Path(D);
        keyPath[i].leaf <== keyLeaf[i].out;
        for (var l=0; l<D; l++) {
            keyPath[i].bits[l] <== bits[i][l];
            keyPath[i].siblings[l] <== keySiblings[i][l];
        }
        keyPath[i].out === keyRoot;
    }

    // The claimed grant, its place in the note tree and its vested value.
    component subject = Poseidon(2);
    subject.inputs[0] <== 12;
    subject.inputs[1] <== secret;
    kinds[5] * (subject.out - beneficiaries[0]) === 0;
    component note = Grant(U, J);
    note.context <== context;
    note.beneficiary <== beneficiaries[0];
    note.day <== noteDay;
    note.settlement <== noteSettlement;
    note.paid <== notePaid;
    note.salt <== noteSalt;
    for (var n=0; n<U; n++) note.durations[n] <== noteDurations[n];
    for (var j=0; j<J; j++) note.amounts[j] <== noteAmounts[j];
    component inTree = NotePath(B, T);
    inTree.note <== note.out;
    inTree.position <== notePosition;
    for (var l=0; l<C; l++) inTree.siblings[l] <== noteSiblings[l];
    kinds[5] * (inTree.out - noteRoot) === 0;
    component vested = Vested(U, J);
    vested.elapsed <== day - noteDay;
    for (var n=0; n<U; n++) vested.durations[n] <== noteDurations[n];
    for (var j=0; j<J; j++) vested.amounts[j] <== noteAmounts[j];
    signal claimed;
    claimed <== kinds[5] * amount;
    component available = Range(64);
    available.x <== vested.out - notePaid - claimed;
    component mark = Poseidon(3);
    mark.inputs[0] <== 24;
    mark.inputs[1] <== secret;
    mark.inputs[2] <== note.out;
    component filler = Poseidon(5);
    filler.inputs[0] <== 26;
    filler.inputs[1] <== context;
    filler.inputs[2] <== sequence;
    filler.inputs[3] <== place;
    filler.inputs[4] <== random[0];
    marker <== filler.out + kinds[5] * (mark.out - filler.out);

    // One order, signed by the sender and accepted by the recipient.
    component order = Poseidon(14);
    signal noteField;
    noteField <== kinds[5] * note.out;
    signal target[2];
    target[0] <== kinds[4] * index[1];
    target[1] <== kinds[6] * destination;
    order.inputs[0] <== 29;
    order.inputs[1] <== context;
    order.inputs[2] <== day;
    order.inputs[3] <== number;
    order.inputs[4] <== kind;
    order.inputs[5] <== index[0];
    order.inputs[6] <== epochs[0];
    order.inputs[7] <== node;
    order.inputs[8] <== currentRound;
    order.inputs[9] <== amount;
    order.inputs[10] <== minimum;
    order.inputs[11] <== target[0] + target[1];
    order.inputs[12] <== noteField;
    order.inputs[13] <== currentTerms;
    component sign[2];
    component signatures = Poseidon(6);
    for (var i=0; i<2; i++) {
        sign[i] = Signature();
        for (var j=0; j<2; j++) sign[i].signer[j] <== keys[i][j];
        for (var j=0; j<3; j++) {
            sign[i].signature[j] <== consent[i][j];
            signatures.inputs[3*i+j] <== consent[i][j];
        }
        for (var j=0; j<4; j++) sign[i].preimages[j] <== preimages[i][j];
        sign[i].message <== order.out;
    }
    component opening = Poseidon(3);
    opening.inputs[0] <== note.out;
    opening.inputs[1] <== notePosition;
    opening.inputs[2] <== secret;
    component slot = Poseidon(5);
    slot.inputs[0] <== 30;
    slot.inputs[1] <== order.out;
    slot.inputs[2] <== signatures.out;
    slot.inputs[3] <== opening.out;
    slot.inputs[4] <== random[1];
    leaf <== slot.out;

    // Effects.
    signal entered;
    entered <== kinds[2] * amount;
    component feePart = Floor(14);
    feePart.a <== entered * rate;
    feePart.b <== 10000;
    feePart.reciprocal <== (1 << 128) \ 10000;
    charge <== feePart.q;
    cashOut <== (kinds[1] + kinds[2] + kinds[6]) * amount;
    lpOut <== (kinds[3] + kinds[4]) * amount;
    cashIn <== (kinds[3] + kinds[5]) * amount;
    signal bought;
    bought <== (kinds[1] + kinds[2]) * amount;
    lpIn <== bought - charge;
    lpMoved <== kinds[4] * amount;
    component floorCheck = Range(64);
    floorCheck.x <== lpIn - minimum;

    component remainderSalt = Salt();
    remainderSalt.key <== recordKey;
    remainderSalt.attempt <== attempt;
    remainderSalt.position <== notePlace;
    component rest = Grant(U, J);
    rest.context <== context;
    rest.beneficiary <== beneficiaries[0];
    rest.day <== noteDay;
    rest.settlement <== noteSettlement;
    rest.paid <== notePaid + claimed;
    rest.salt <== remainderSalt.out;
    for (var n=0; n<U; n++) rest.durations[n] <== noteDurations[n];
    for (var j=0; j<J; j++) rest.amounts[j] <== noteAmounts[j];
    component restPlace = Place();
    restPlace.used <== kinds[5];
    restPlace.commitment <== rest.out;
    restPlace.random <== random[2];
    remainder <== restPlace.out;

    component ticketSalt = Salt();
    ticketSalt.key <== recordKey;
    ticketSalt.attempt <== attempt;
    ticketSalt.position <== ticketPlace;
    tickets <== kinds[6] * amount;
    component issued = Ticket();
    issued.context <== context;
    issued.beneficiary <== beneficiaries[0];
    issued.amount <== amount;
    issued.destination <== destination;
    issued.sequence <== sequence;
    issued.place <== ticketPlace;
    issued.salt <== ticketSalt.out;
    component ticketUse = Place();
    ticketUse.used <== kinds[6];
    ticketUse.commitment <== issued.out;
    ticketUse.random <== random[3];
    ticket <== ticketUse.out;
}

// From a note to the note tree: its batch, H(BATCH, root), then T levels.
template NotePath(B, T) {
    signal input note;
    signal input position;
    signal input siblings[B+T];
    signal output out;
    component bits = Num2Bits(B+T);
    bits.in <== position;
    component inner = Path(B);
    component outer = Path(T);
    inner.leaf <== note;
    for (var l=0; l<B; l++) {
        inner.bits[l] <== bits.out[l];
        inner.siblings[l] <== siblings[l];
    }
    component batch = Poseidon(2);
    batch.inputs[0] <== 23;
    batch.inputs[1] <== inner.out;
    outer.leaf <== batch.out;
    for (var l=0; l<T; l++) {
        outer.bits[l] <== bits.out[B+l];
        outer.siblings[l] <== siblings[B+l];
    }
    out <== outer.out;
}

// The daily close. M members, O slots, N nodes, P decisions, K deposits,
// F forced exits, T note tree depth. ENC selects the record key:
//   0  a fresh key exchange for every member every day (variant A)
//   1  a key cached in the private account leaf, renewed in LANES slots (B)
//   9  variant B keys, but this proof only commits to the plain records.
//      Separate Batch proofs encrypt them.
// LANES is M for ENC 0. It is the number of key exchanges.
// OWN 0 is shape A: N nodes, each with points, an owner amount and LP.
// OWN 1 is shape B: every member has points and one owner amount, and only N
// nodes can have LP. Payback applies to the members who own those nodes.
// PACK 1 puts three 64-bit record values in each word. Every packed value has
// a 64-bit range check, here or where it is made, so a word has one reading.
template Day(M, O, N, P, K, F, T, ENC, LANES, OWN, PACK) {
    var D = ceilLog2(M);
    var places = M*(1+P) + 2*O + F;
    var B = ceilLog2(places);
    var U = OWN == 1 ? N + 1 : N;
    var J = OWN == 1 ? N + 1 : 2*N;
    var scored = OWN == 1 ? M : N;
    var sums = 1 + 2*N + J*P;
    var L = PACK == 1 ? (sums + 2) \ 3 + 2*(O + 1) : sums + 4*O + 4;
    var queue = ENC == 0 ? 0 : LANES;
    var Q = 20 + 2*K + 4*queue + 2*F + 6*P + O;
    signal input context;
    signal input sequence;
    signal input day;
    signal input attempt;
    signal input total;
    signal input funding;
    signal input carry;
    signal input residue;
    signal input restSalt[2];
    signal input snapshotSalt;

    signal input beneficiary[M];
    signal input key[M];
    signal input cash[M];
    signal input lp[M][N];
    signal input salt[M];

    signal input catalog[1+P][N][8];
    signal input keyRoot;
    signal input noteRoot;

    signal input depositAmount[K];
    signal input depositSalt[K];
    signal input depositBeneficiary[K];

    signal input laneIndex[LANES];
    signal input laneBeneficiary[LANES];
    signal input laneViewer[LANES][2];
    signal input laneSecret[LANES];
    signal input laneSpender[LANES][2]; // read only by ENC 0
    signal input laneEpoch[LANES];
    signal input laneRecovery[LANES];

    signal input forcedIndex[F];
    signal input forcedUsed[F];
    signal input forcedDestination[F];
    signal input forcedRandom[F];

    signal input index[O][2];
    signal input kinds[O][7];
    signal input choice[O][N];
    signal input number[O];
    signal input amount[O];
    signal input minimum[O];
    signal input destination[O];
    signal input beneficiaries[O][2];
    signal input epochs[O][2];
    signal input keys[O][2][4];
    signal input recoveries[O][2];
    signal input keySiblings[O][2][D];
    signal input consent[O][2][3];
    signal input preimages[O][2][4];
    signal input secret[O];
    signal input noteDay[O];
    signal input noteSettlement[O];
    signal input notePaid[O];
    signal input noteSalt[O];
    signal input noteDurations[O][U];
    signal input noteAmounts[O][J];
    signal input notePosition[O];
    signal input noteSiblings[O][B+T];
    signal input random[O][4];

    signal input pastNumber[P];
    signal input pastDay[P];
    signal input pastPot[P];
    signal input pastSalt[P];
    signal input scoreSalt[P];
    signal input points[P][scored];
    signal input pastBeneficiary[P][M];
    signal input pastKey[P][M];
    signal input pastCash[P][M];
    signal input pastLp[P][M][N];
    signal input pastAccountSalt[P][M];

    signal output word;

    component oldLeaf[M];
    component oldTree = DenseRoot(M, D);
    var nowCash[M];
    var freeCash[M];
    var nowLp[N][M];
    var freeLp[N][M];
    var nowKey[M];
    var nowBeneficiary[M];
    for (var i=0; i<M; i++) {
        oldLeaf[i] = AccountLeaf(N);
        oldLeaf[i].index <== i;
        oldLeaf[i].beneficiary <== beneficiary[i];
        oldLeaf[i].key <== key[i];
        oldLeaf[i].cash <== cash[i];
        for (var n=0; n<N; n++) oldLeaf[i].lp[n] <== lp[i][n];
        oldLeaf[i].salt <== salt[i];
        oldTree.leaves[i] <== oldLeaf[i].out;
        nowCash[i] = cash[i];
        freeCash[i] = cash[i];
        nowKey[i] = key[i];
        nowBeneficiary[i] = beneficiary[i];
        for (var n=0; n<N; n++) {
            nowLp[n][i] = lp[i][n];
            freeLp[n][i] = lp[i][n];
        }
    }
    component terms[1+P];
    for (var p=0; p<=P; p++) {
        terms[p] = Catalog(N);
        for (var n=0; n<N; n++) {
            terms[p].owner[n] <== catalog[p][n][0];
            terms[p].round[n] <== catalog[p][n][1];
            terms[p].seeder[n] <== catalog[p][n][2];
            terms[p].fee[n] <== catalog[p][n][3];
            terms[p].payback[n] <== catalog[p][n][4];
            terms[p].duration[n] <== catalog[p][n][5];
            terms[p].release[n] <== catalog[p][n][6];
            terms[p].phase[n] <== catalog[p][n][7];
        }
    }

    // The member's own order words, four per slot and four for a forced exit.
    var own[4*O + 4][M];
    for (var w=0; w<4*O+4; w++) {
        for (var i=0; i<M; i++) own[w][i] = 0;
    }

    // 1. Slots. Every slot reads and rewrites every member.
    component slot[O];
    component from[O];
    component to[O];
    component readOwner[O];
    component readPeer[O];
    component readKey[O];
    component readCash[O];
    component readLp[O][N];
    component leftCash[O];
    component leftLp[O][N];
    component inbox = DenseRoot(O, ceilLog2(O));
    signal lpOut[O][N];
    signal lpIn[O][N];
    signal lpMoved[O][N];
    signal charge[O][N];
    signal moveCash[O][M][2];
    signal moveLp[O][M][N][3];
    signal tell[O][M][3];
    var pool[N];
    for (var n=0; n<N; n++) pool[n] = 0;
    var tickets = 0;
    for (var s=0; s<O; s++) {
        slot[s] = Slot(N, D, B, T, U, J);
        from[s] = Select(M);
        to[s] = Select(M);
        from[s].index <== index[s][0];
        to[s].index <== index[s][1];
        readOwner[s] = Read(M);
        readPeer[s] = Read(M);
        readKey[s] = Read(M);
        readCash[s] = Read(M);
        for (var i=0; i<M; i++) {
            readOwner[s].hot[i] <== from[s].hot[i];
            readOwner[s].values[i] <== beneficiary[i];
            readPeer[s].hot[i] <== to[s].hot[i];
            readPeer[s].values[i] <== beneficiary[i];
            readKey[s].hot[i] <== from[s].hot[i];
            readKey[s].values[i] <== key[i];
            readCash[s].hot[i] <== from[s].hot[i];
            readCash[s].values[i] <== freeCash[i];
        }
        readOwner[s].out === beneficiaries[s][0];
        readPeer[s].out === beneficiaries[s][1];
        slot[s].context <== context;
        slot[s].day <== day;
        slot[s].sequence <== sequence;
        slot[s].place <== s;
        slot[s].keyRoot <== keyRoot;
        slot[s].noteRoot <== noteRoot;
        slot[s].attempt <== attempt;
        slot[s].notePlace <== M*(1+P) + 2*s;
        slot[s].ticketPlace <== M*(1+P) + 2*s + 1;
        slot[s].recordKey <== readKey[s].out;
        for (var n=0; n<N; n++) {
            slot[s].fee[n] <== catalog[0][n][3];
            slot[s].round[n] <== catalog[0][n][1];
            slot[s].terms[n] <== terms[0].terms[n];
            slot[s].choice[n] <== choice[s][n];
        }
        for (var n=0; n<U; n++) slot[s].noteDurations[n] <== noteDurations[s][n];
        for (var i=0; i<2; i++) {
            slot[s].index[i] <== index[s][i];
            slot[s].beneficiaries[i] <== beneficiaries[s][i];
            slot[s].epochs[i] <== epochs[s][i];
            slot[s].recoveries[i] <== recoveries[s][i];
            for (var j=0; j<4; j++) {
                slot[s].keys[i][j] <== keys[s][i][j];
                slot[s].preimages[i][j] <== preimages[s][i][j];
            }
            for (var j=0; j<3; j++) slot[s].consent[i][j] <== consent[s][i][j];
            for (var j=0; j<D; j++) slot[s].keySiblings[i][j] <== keySiblings[s][i][j];
        }
        for (var j=0; j<D; j++) {
            slot[s].bits[0][j] <== from[s].bit[j];
            slot[s].bits[1][j] <== to[s].bit[j];
        }
        for (var j=0; j<7; j++) slot[s].kinds[j] <== kinds[s][j];
        slot[s].number <== number[s];
        slot[s].amount <== amount[s];
        slot[s].minimum <== minimum[s];
        slot[s].destination <== destination[s];
        slot[s].secret <== secret[s];
        slot[s].noteDay <== noteDay[s];
        slot[s].noteSettlement <== noteSettlement[s];
        slot[s].notePaid <== notePaid[s];
        slot[s].noteSalt <== noteSalt[s];
        for (var j=0; j<J; j++) slot[s].noteAmounts[j] <== noteAmounts[s][j];
        slot[s].notePosition <== notePosition[s];
        for (var j=0; j<B+T; j++) slot[s].noteSiblings[j] <== noteSiblings[s][j];
        for (var j=0; j<4; j++) slot[s].random[j] <== random[s][j];
        inbox.leaves[s] <== slot[s].leaf;
        tickets += slot[s].tickets;

        leftCash[s] = Range(64);
        leftCash[s].x <== readCash[s].out - slot[s].cashOut;
        for (var n=0; n<N; n++) {
            lpOut[s][n] <== choice[s][n] * slot[s].lpOut;
            lpIn[s][n] <== choice[s][n] * slot[s].lpIn;
            lpMoved[s][n] <== choice[s][n] * slot[s].lpMoved;
            charge[s][n] <== choice[s][n] * slot[s].charge;
            pool[n] += charge[s][n];
            readLp[s][n] = Read(M);
            for (var i=0; i<M; i++) {
                readLp[s][n].hot[i] <== from[s].hot[i];
                readLp[s][n].values[i] <== freeLp[n][i];
            }
            leftLp[s][n] = Range(64);
            leftLp[s][n].x <== readLp[s][n].out - lpOut[s][n];
        }
        for (var i=0; i<M; i++) {
            moveCash[s][i][0] <== from[s].hot[i] * slot[s].cashOut;
            moveCash[s][i][1] <== from[s].hot[i] * slot[s].cashIn;
            freeCash[i] -= moveCash[s][i][0];
            nowCash[i] += moveCash[s][i][1] - moveCash[s][i][0];
            for (var n=0; n<N; n++) {
                moveLp[s][i][n][0] <== from[s].hot[i] * lpOut[s][n];
                moveLp[s][i][n][1] <== from[s].hot[i] * lpIn[s][n];
                moveLp[s][i][n][2] <== to[s].hot[i] * lpMoved[s][n];
                freeLp[n][i] -= moveLp[s][i][n][0];
                nowLp[n][i] += moveLp[s][i][n][1] + moveLp[s][i][n][2] - moveLp[s][i][n][0];
            }
            tell[s][i][0] <== from[s].hot[i] * slot[s].action;
            tell[s][i][1] <== from[s].hot[i] * amount[s];
            tell[s][i][2] <== from[s].hot[i] * destination[s];
            own[4*s][i] += tell[s][i][0];
            own[4*s+2][i] += tell[s][i][1];
            own[4*s+3][i] += tell[s][i][2];
        }
    }

    // 2. Forced exits. Each empties one public position into one ticket.
    component leaving[F];
    component leaveOwner[F];
    component leaveKey[F];
    component leaveSalt[F];
    component leaveTicket[F];
    component leavePlace[F];
    signal leaveHot[F][M];
    signal leaveCash[F][M];
    signal leaveLp[F][N][M];
    signal leaveTell[F][M][2];
    signal leaveAmount[F];
    for (var f=0; f<F; f++) {
        forcedUsed[f] * (1 - forcedUsed[f]) === 0;
        leaving[f] = Select(M);
        leaving[f].index <== forcedIndex[f];
        leaveOwner[f] = Read(M);
        leaveKey[f] = Read(M);
        var taken = 0;
        for (var i=0; i<M; i++) {
            leaveHot[f][i] <== leaving[f].hot[i] * forcedUsed[f];
            leaveOwner[f].hot[i] <== leaving[f].hot[i];
            leaveOwner[f].values[i] <== beneficiary[i];
            leaveKey[f].hot[i] <== leaving[f].hot[i];
            leaveKey[f].values[i] <== key[i];
            leaveCash[f][i] <== leaveHot[f][i] * nowCash[i];
            nowCash[i] -= leaveCash[f][i];
            taken += leaveCash[f][i];
            for (var n=0; n<N; n++) {
                leaveLp[f][n][i] <== leaveHot[f][i] * nowLp[n][i];
                nowLp[n][i] -= leaveLp[f][n][i];
                taken += leaveLp[f][n][i];
            }
        }
        leaveAmount[f] <== taken;
        tickets += leaveAmount[f];
        for (var i=0; i<M; i++) {
            leaveTell[f][i][0] <== leaveHot[f][i] * leaveAmount[f];
            leaveTell[f][i][1] <== leaveHot[f][i] * forcedDestination[f];
            own[4*O][i] += 7 * leaveHot[f][i];
            own[4*O+2][i] += leaveTell[f][i][0];
            own[4*O+3][i] += leaveTell[f][i][1];
        }
        leaveSalt[f] = Salt();
        leaveSalt[f].key <== leaveKey[f].out;
        leaveSalt[f].attempt <== attempt;
        leaveSalt[f].position <== M*(1+P) + 2*O + f;
        leaveTicket[f] = Ticket();
        leaveTicket[f].context <== context;
        leaveTicket[f].beneficiary <== leaveOwner[f].out;
        leaveTicket[f].amount <== leaveAmount[f];
        leaveTicket[f].destination <== forcedDestination[f];
        leaveTicket[f].sequence <== sequence;
        leaveTicket[f].place <== M*(1+P) + 2*O + f;
        leaveTicket[f].salt <== leaveSalt[f].out;
        leavePlace[f] = Place();
        leavePlace[f].used <== forcedUsed[f];
        leavePlace[f].commitment <== leaveTicket[f].out;
        leavePlace[f].random <== forcedRandom[f];
    }

    // 3. A node in its last phase turns all remaining LP into cash.
    component ended[N];
    signal returned[N][M];
    for (var n=0; n<N; n++) {
        ended[n] = IsEqual();
        ended[n].in[0] <== catalog[0][n][7];
        ended[n].in[1] <== 3;
        for (var i=0; i<M; i++) {
            returned[n][i] <== ended[n].out * nowLp[n][i];
            nowLp[n][i] -= returned[n][i];
            nowCash[i] += returned[n][i];
        }
    }

    // 4. Today's fees go to opening LP.
    component feeShare[N];
    var dust = 0;
    for (var n=0; n<N; n++) {
        feeShare[n] = Allocation(M);
        feeShare[n].pool <== pool[n];
        for (var i=0; i<M; i++) feeShare[n].units[i] <== lp[i][n];
        dust += feeShare[n].dust;
    }

    // 5 and 6. Reserve today's pot and settle earlier decisions.
    component snapshot = SnapshotRoot();
    snapshot.fields[0] <== context;
    snapshot.fields[1] <== day;
    snapshot.fields[2] <== oldTree.out;
    snapshot.fields[3] <== terms[0].out;
    snapshot.fields[4] <== funding + carry;
    snapshot.fields[5] <== snapshotSalt;
    component pastLeaf[P][M];
    component pastTree[P];
    component pastRoot[P];
    component score[P];
    component gross[P][scored];
    component perPoint[P];
    component payback[P][N];
    component pastShare[P][N];
    component owner[P][N];
    component ownerGross[P][N];
    component pointBound[P][scored];
    // Shape A: one owner amount per node. Shape B: one per member.
    signal ownerGrant[P][OWN == 1 ? 1 : N][M];
    signal ownerCut[P][N][M];
    signal ownerDays[P][N][M];
    signal ownerDuration[P][M];
    var nextCarry = 0;
    for (var p=0; p<P; p++) {
        pastTree[p] = DenseRoot(M, D);
        for (var i=0; i<M; i++) {
            pastLeaf[p][i] = AccountLeaf(N);
            pastLeaf[p][i].index <== i;
            pastLeaf[p][i].beneficiary <== pastBeneficiary[p][i];
            pastLeaf[p][i].key <== pastKey[p][i];
            pastLeaf[p][i].cash <== pastCash[p][i];
            for (var n=0; n<N; n++) pastLeaf[p][i].lp[n] <== pastLp[p][i][n];
            pastLeaf[p][i].salt <== pastAccountSalt[p][i];
            pastTree[p].leaves[i] <== pastLeaf[p][i].out;
        }
        pastRoot[p] = SnapshotRoot();
        pastRoot[p].fields[0] <== context;
        pastRoot[p].fields[1] <== pastDay[p];
        pastRoot[p].fields[2] <== pastTree[p].out;
        pastRoot[p].fields[3] <== terms[1+p].out;
        pastRoot[p].fields[4] <== pastPot[p];
        pastRoot[p].fields[5] <== pastSalt[p];
        score[p] = Wide(4 + scored);
        score[p].fields[0] <== 28;
        score[p].fields[1] <== context;
        score[p].fields[2] <== pastDay[p];
        score[p].fields[3] <== scoreSalt[p];
        var allPoints = 0;
        for (var n=0; n<scored; n++) {
            pointBound[p][n] = Range(32);
            pointBound[p][n].x <== points[p][n];
            score[p].fields[4+n] <== points[p][n];
            allPoints += points[p][n];
        }
        var unspent = pastPot[p];
        perPoint[p] = Reciprocal();
        perPoint[p].of <== allPoints;
        for (var n=0; n<scored; n++) {
            gross[p][n] = Floor(64);
            gross[p][n].a <== pastPot[p] * points[p][n];
            gross[p][n].b <== allPoints;
            gross[p][n].reciprocal <== perPoint[p].out;
            unspent -= gross[p][n].q;
        }
        for (var n=0; n<N; n++) {
            owner[p][n] = Select(M);
            owner[p][n].index <== catalog[1+p][n][0];
            payback[p][n] = Floor(14);
            if (OWN == 1) {
                // The backed node earns what its owner's points earned.
                ownerGross[p][n] = Read(M);
                for (var i=0; i<M; i++) {
                    ownerGross[p][n].hot[i] <== owner[p][n].hot[i];
                    ownerGross[p][n].values[i] <== gross[p][i].q;
                }
                payback[p][n].a <== ownerGross[p][n].out * catalog[1+p][n][4];
            } else {
                payback[p][n].a <== gross[p][n].q * catalog[1+p][n][4];
            }
            payback[p][n].b <== 10000;
            payback[p][n].reciprocal <== (1 << 128) \ 10000;
            pastShare[p][n] = Allocation(M);
            pastShare[p][n].pool <== payback[p][n].q;
            for (var i=0; i<M; i++) {
                pastShare[p][n].units[i] <== pastLp[p][i][n];
                if (OWN == 1) {
                    ownerCut[p][n][i] <== owner[p][n].hot[i] * payback[p][n].q;
                    ownerDays[p][n][i] <== owner[p][n].hot[i] * (catalog[1+p][n][5] - 800);
                } else {
                    ownerCut[p][n][i] <== 0;
                    ownerDays[p][n][i] <== 0;
                    ownerGrant[p][n][i] <== owner[p][n].hot[i] * (gross[p][n].q - payback[p][n].q);
                }
            }
            dust += pastShare[p][n].dust;
        }
        for (var i=0; i<M; i++) {
            var cut = 0;
            var days = 800;
            for (var n=0; n<N; n++) {
                cut += ownerCut[p][n][i];
                days += ownerDays[p][n][i];
            }
            ownerDuration[p][i] <== days;
            if (OWN == 1) ownerGrant[p][0][i] <== gross[p][i].q - cut;
        }
        nextCarry += unspent;
    }

    // 7. Key records, then deposits.
    component exchange[LANES];
    component derived[LANES];
    component lane[LANES];
    component lanePoint[LANES];
    component laneRoot = DenseRoot(LANES, ceilLog2(LANES));
    signal laneWrite[LANES][ENC == 0 ? 1 : M][2];
    signal recordPoint[M][2];
    component keyLeaf[ENC == 0 ? M : 0];
    component keyTree;
    for (var e=0; e<LANES; e++) {
        exchange[e] = Exchange();
        exchange[e].secret <== laneSecret[e];
        exchange[e].viewer[0] <== laneViewer[e][0];
        exchange[e].viewer[1] <== laneViewer[e][1];
        derived[e] = Poseidon(3);
        derived[e].inputs[0] <== 15;
        derived[e].inputs[1] <== exchange[e].shared[0];
        derived[e].inputs[2] <== exchange[e].shared[1];
        lanePoint[e] = Poseidon(2);
        lanePoint[e].inputs[0] <== exchange[e].ephemeral[0];
        lanePoint[e].inputs[1] <== exchange[e].ephemeral[1];
        laneRoot.leaves[e] <== lanePoint[e].out;
    }
    if (ENC == 0) {
        // Every member's viewing key has to come from the key tree.
        keyTree = DenseRoot(M, D);
        for (var i=0; i<M; i++) {
            laneIndex[i] === i;
            laneBeneficiary[i] === beneficiary[i];
            keyLeaf[i] = KeyLeaf();
            keyLeaf[i].index <== i;
            keyLeaf[i].beneficiary <== beneficiary[i];
            keyLeaf[i].epoch <== laneEpoch[i];
            keyLeaf[i].recovery <== laneRecovery[i];
            for (var j=0; j<2; j++) {
                keyLeaf[i].keys[j] <== laneSpender[i][j];
                keyLeaf[i].keys[2+j] <== laneViewer[i][j];
                laneWrite[i][0][j] <== 0;
                recordPoint[i][j] <== exchange[i].ephemeral[j];
            }
            keyTree.leaves[i] <== keyLeaf[i].out;
            nowKey[i] = derived[i].out;
        }
        keyTree.out === keyRoot;
    } else {
        for (var e=0; e<LANES; e++) {
            lane[e] = Select(M);
            lane[e].index <== laneIndex[e];
            for (var i=0; i<M; i++) {
                laneWrite[e][i][0] <== lane[e].hot[i] * (derived[e].out - nowKey[i]);
                laneWrite[e][i][1] <== lane[e].hot[i] * (laneBeneficiary[e] - nowBeneficiary[i]);
                nowKey[i] += laneWrite[e][i][0];
                nowBeneficiary[i] += laneWrite[e][i][1];
            }
        }
        for (var i=0; i<M; i++) {
            for (var j=0; j<2; j++) recordPoint[i][j] <== 0;
        }
    }
    component depositTarget[K];
    component depositBound[K];
    component match[K][M];
    signal credit[K][M];
    var deposits = 0;
    for (var k=0; k<K; k++) {
        depositTarget[k] = Poseidon(3);
        depositTarget[k].inputs[0] <== 27;
        depositTarget[k].inputs[1] <== depositBeneficiary[k];
        depositTarget[k].inputs[2] <== depositSalt[k];
        depositBound[k] = Range(64);
        depositBound[k].x <== depositAmount[k];
        deposits += depositAmount[k];
        var matches = 0;
        for (var i=0; i<M; i++) {
            match[k][i] = IsZero();
            match[k][i].in <== depositBeneficiary[k] - nowBeneficiary[i];
            matches += match[k][i].out;
            credit[k][i] <== match[k][i].out * depositAmount[k];
            nowCash[i] += credit[k][i];
        }
        matches === 1;
    }

    // 8. Outputs for every member, changed or not.
    component newLeaf[M];
    component newSalt[M];
    component newTree = DenseRoot(M, D);
    component grant[M][1+P];
    component grantSalt[M][1+P];
    component batch = DenseRoot(places, B);
    component balanceBound[PACK == 1 ? M : 0][1+N];
    component ownerBound[PACK == 1 ? M : 0][P][J-N];
    component exitBound[PACK == 1 ? F : 0];
    if (PACK == 1) {
        for (var f=0; f<F; f++) {
            exitBound[f] = Range(64);
            exitBound[f].x <== leaveAmount[f];
        }
    }
    component record[M];
    component records = DenseRoot(M, D);
    for (var i=0; i<M; i++) {
        newSalt[i] = Salt();
        newSalt[i].key <== nowKey[i];
        newSalt[i].attempt <== attempt;
        newSalt[i].position <== places + i;
        newLeaf[i] = AccountLeaf(N);
        newLeaf[i].index <== i;
        newLeaf[i].beneficiary <== nowBeneficiary[i];
        newLeaf[i].key <== nowKey[i];
        newLeaf[i].cash <== nowCash[i];
        for (var n=0; n<N; n++) newLeaf[i].lp[n] <== nowLp[n][i];
        newLeaf[i].salt <== newSalt[i].out;
        newTree.leaves[i] <== newLeaf[i].out;
        for (var r=0; r<=P; r++) {
            grantSalt[i][r] = Salt();
            grantSalt[i][r].key <== nowKey[i];
            grantSalt[i][r].attempt <== attempt;
            grantSalt[i][r].position <== i*(1+P) + r;
            grant[i][r] = Grant(U, J);
            grant[i][r].context <== context;
            grant[i][r].paid <== 0;
            grant[i][r].salt <== grantSalt[i][r].out;
            if (r == 0) {
                grant[i][r].beneficiary <== beneficiary[i];
                grant[i][r].day <== day;
                grant[i][r].settlement <== 0;
            } else {
                grant[i][r].beneficiary <== pastBeneficiary[r-1][i];
                grant[i][r].day <== pastDay[r-1];
                grant[i][r].settlement <== pastNumber[r-1] + 1;
            }
            for (var n=0; n<N; n++) {
                grant[i][r].durations[n] <== catalog[r][n][5];
                if (r == 0) {
                    grant[i][r].amounts[n] <== feeShare[n].grants[i];
                } else {
                    grant[i][r].amounts[n] <== pastShare[r-1][n].grants[i];
                }
            }
            for (var j=N; j<J; j++) {
                if (r == 0) grant[i][r].amounts[j] <== 0;
                else grant[i][r].amounts[j] <== ownerGrant[r-1][j-N][i];
            }
            if (OWN == 1) {
                if (r == 0) grant[i][r].durations[N] <== 800;
                else grant[i][r].durations[N] <== ownerDuration[r-1][i];
            }
            batch.leaves[i*(1+P) + r] <== grant[i][r].out;
        }
        record[i] = Row(L, ENC == 9 ? 1 : 0);
        record[i].key[0] <== nowKey[i];
        record[i].key[1] <== attempt;
        record[i].nonce <== sequence;
        for (var j=0; j<2; j++) record[i].ephemeral[j] <== recordPoint[i][j];
        var value[sums];
        value[0] = nowCash[i];
        for (var n=0; n<N; n++) {
            value[1+n] = nowLp[n][i];
            value[1+N+n] = feeShare[n].grants[i];
            for (var p=0; p<P; p++) value[1+2*N+J*p+n] = pastShare[p][n].grants[i];
        }
        for (var p=0; p<P; p++) {
            for (var j=N; j<J; j++) value[1+2*N+J*p+j] = ownerGrant[p][j-N][i];
        }
        if (PACK == 1) {
            // Award shares are quotients and already bounded. Final balances
            // and owner amounts are bounded here.
            for (var n=0; n<=N; n++) {
                balanceBound[i][n] = Range(64);
                balanceBound[i][n].x <== value[n];
            }
            for (var p=0; p<P; p++) {
                for (var j=0; j<J-N; j++) {
                    ownerBound[i][p][j] = Range(64);
                    ownerBound[i][p][j].x <== ownerGrant[p][j][i];
                }
            }
            var words = (sums + 2) \ 3;
            for (var w=0; w<words; w++) {
                var packed = 0;
                for (var j=0; j<3; j++) {
                    if (3*w+j < sums) packed += value[3*w+j] * (1 << (64*j));
                }
                record[i].words[w] <== packed;
            }
            // Action and result codes are small constants, the amount is bounded.
            for (var s=0; s<=O; s++) {
                record[i].words[words + 2*s] <== own[4*s][i] + own[4*s+1][i] * (1 << 64) + own[4*s+2][i] * (1 << 128);
                record[i].words[words + 2*s + 1] <== own[4*s+3][i];
            }
        } else {
            for (var w=0; w<sums; w++) record[i].words[w] <== value[w];
            for (var w=0; w<4*O+4; w++) record[i].words[sums+w] <== own[w][i];
        }
        records.leaves[i] <== record[i].out;
    }
    for (var s=0; s<O; s++) {
        batch.leaves[M*(1+P) + 2*s] <== slot[s].remainder;
        batch.leaves[M*(1+P) + 2*s + 1] <== slot[s].ticket;
    }
    for (var f=0; f<F; f++) batch.leaves[M*(1+P) + 2*O + f] <== leavePlace[f].out;

    component ledger[2];
    for (var i=0; i<2; i++) {
        ledger[i] = LedgerRoot();
        ledger[i].salt <== restSalt[i];
    }
    ledger[0].accounts <== oldTree.out;
    ledger[0].carry <== carry;
    ledger[0].residue <== residue;
    ledger[1].accounts <== newTree.out;
    ledger[1].carry <== nextCarry;
    ledger[1].residue <== residue + dust;
    component bulletin = Poseidon(5);
    bulletin.inputs[0] <== 38;
    bulletin.inputs[1] <== attempt;
    bulletin.inputs[2] <== ledger[1].rest;
    bulletin.inputs[3] <== laneRoot.out;
    bulletin.inputs[4] <== records.out;

    component statement = Digest(Q);
    statement.fields[0] <== context;
    statement.fields[1] <== 1;
    statement.fields[2] <== sequence;
    statement.fields[3] <== day;
    statement.fields[4] <== ledger[0].out;
    statement.fields[5] <== total;
    statement.fields[6] <== terms[0].out;
    statement.fields[7] <== keyRoot;
    statement.fields[8] <== inbox.out;
    statement.fields[9] <== noteRoot;
    statement.fields[10] <== funding;
    statement.fields[11] <== ledger[1].out;
    statement.fields[12] <== total + deposits + funding - tickets;
    statement.fields[13] <== batch.out;
    statement.fields[14] <== snapshot.out;
    statement.fields[15] <== bulletin.out;
    statement.fields[16] <== tickets;
    statement.fields[17] <== 0; // spent mask
    statement.fields[18] <== 0; // returned mask
    statement.fields[19] <== 0;
    var at = 20;
    for (var k=0; k<K; k++) {
        statement.fields[at] <== depositAmount[k];
        statement.fields[at+1] <== depositTarget[k].out;
        at += 2;
    }
    for (var e=0; e<queue; e++) {
        statement.fields[at] <== laneIndex[e] + 1;
        statement.fields[at+1] <== laneBeneficiary[e];
        statement.fields[at+2] <== laneViewer[e][0];
        statement.fields[at+3] <== laneViewer[e][1];
        at += 4;
    }
    for (var f=0; f<F; f++) {
        statement.fields[at] <== forcedUsed[f] * (forcedIndex[f] + 1);
        statement.fields[at+1] <== forcedDestination[f];
        at += 2;
    }
    for (var p=0; p<P; p++) {
        statement.fields[at] <== pastNumber[p] + 1;
        statement.fields[at+1] <== pastDay[p];
        statement.fields[at+2] <== 0;
        statement.fields[at+3] <== pastRoot[p].out;
        statement.fields[at+4] <== score[p].out;
        statement.fields[at+5] <== 0;
        at += 6;
    }
    for (var s=0; s<O; s++) statement.fields[at+s] <== slot[s].marker;
    word <== statement.out;
}

// One member's exit over X notes. The member proves this alone, so it has no
// joint proving. Only its size is measured. A note is a grant or a balance.
template Exit(X, M, N, B, T) {
    var D = ceilLog2(M);
    signal input context;
    signal input source;
    signal input sequence;
    signal input clock;
    signal input clockDay;
    signal input amount;
    signal input destination;
    signal input secret;
    signal input index;
    signal input epoch;
    signal input keys[4];
    signal input recovery;
    signal input keySiblings[D];
    signal input signature[3];
    signal input preimages[4];
    signal input noteRoot;
    signal input used[X];
    signal input isBalance[X];
    signal input noteDay[X];
    signal input settlement[X];
    signal input paid[X];
    signal input salt[X];
    signal input durations[X][N];
    signal input amounts[X][2*N];
    signal input position[X];
    signal input siblings[X][B+T];
    signal input account[3+N]; // key, cash, salt, LP
    signal input accountSiblings[D];
    signal input carry;
    signal input residue;
    signal input restSalt;
    signal output word;
    component forms[3];
    for (var i=0; i<3; i++) {
        forms[i] = IsEqual();
        forms[i].in[0] <== source;
        forms[i].in[1] <== i + 1;
    }
    forms[0].out + forms[1].out + forms[2].out === 1;
    component subject = Poseidon(2);
    subject.inputs[0] <== 12;
    subject.inputs[1] <== secret;
    component indexBits = Num2Bits(D);
    indexBits.in <== index;
    component keyLeaf = KeyLeaf();
    keyLeaf.index <== index;
    keyLeaf.beneficiary <== subject.out;
    keyLeaf.epoch <== epoch;
    keyLeaf.recovery <== recovery;
    for (var i=0; i<4; i++) keyLeaf.keys[i] <== keys[i];
    component keyPath = Path(D);
    component accountPath = Path(D);
    keyPath.leaf <== keyLeaf.out;

    component leaf = AccountLeaf(N);
    leaf.index <== index;
    leaf.beneficiary <== subject.out;
    leaf.key <== account[0];
    leaf.cash <== account[1];
    leaf.salt <== account[2];
    var held = account[1];
    for (var n=0; n<N; n++) {
        leaf.lp[n] <== account[3+n];
        held += account[3+n];
    }
    accountPath.leaf <== leaf.out;
    for (var l=0; l<D; l++) {
        keyPath.bits[l] <== indexBits.out[l];
        keyPath.siblings[l] <== keySiblings[l];
        accountPath.bits[l] <== indexBits.out[l];
        accountPath.siblings[l] <== accountSiblings[l];
    }
    component ledger = LedgerRoot();
    ledger.accounts <== accountPath.out;
    ledger.carry <== carry;
    ledger.residue <== residue;
    ledger.salt <== restSalt;

    // Right 0 is the account for source 1. Notes follow the listed order.
    component grant[X];
    component balance[X];
    component path[X];
    component mark[X];
    component vested[X];
    component available[X];
    component short[X];
    component more[X];
    component empty[X];
    component restSaltOf[X];
    component restGrant[X];
    component restBalance[X];
    component leftover = DenseRoot(X, ceilLog2(X));
    component accountMark = Poseidon(3);
    accountMark.inputs[0] <== 25;
    accountMark.inputs[1] <== secret;
    accountMark.inputs[2] <== sequence;
    signal commitment[X];
    signal marker[X];
    signal value[X][3];
    signal take[X];
    signal due[X+1];
    signal active[X];
    signal rootCheck[X];
    signal vestedPart[X];
    signal vestedNow[X];
    signal full[X];
    signal afterNote[X];
    signal afterRight[X];
    signal markPart[X];
    due[0] <== amount;
    component amountBound = Range(64);
    amountBound.x <== amount;
    for (var x=0; x<X; x++) {
        used[x] * (1 - used[x]) === 0;
        isBalance[x] * (1 - isBalance[x]) === 0;
        grant[x] = Grant(N, 2*N);
        restGrant[x] = Grant(N, 2*N);
        vested[x] = Vested(N, 2*N);
        var most = 0;
        for (var n=0; n<N; n++) {
            grant[x].durations[n] <== durations[x][n];
            restGrant[x].durations[n] <== durations[x][n];
            vested[x].durations[n] <== durations[x][n];
        }
        for (var j=0; j<2*N; j++) {
            grant[x].amounts[j] <== amounts[x][j];
            restGrant[x].amounts[j] <== amounts[x][j];
            vested[x].amounts[j] <== amounts[x][j];
            most += amounts[x][j];
        }
        grant[x].context <== context;
        grant[x].beneficiary <== subject.out;
        grant[x].day <== noteDay[x];
        grant[x].settlement <== settlement[x];
        grant[x].paid <== paid[x];
        grant[x].salt <== salt[x];
        vested[x].elapsed <== clockDay - noteDay[x];
        balance[x] = Poseidon(6);
        balance[x].inputs[0] <== 21;
        balance[x].inputs[1] <== context;
        balance[x].inputs[2] <== subject.out;
        balance[x].inputs[3] <== amounts[x][0];
        balance[x].inputs[4] <== 0;
        balance[x].inputs[5] <== salt[x];
        commitment[x] <== grant[x].out + isBalance[x] * (balance[x].out - grant[x].out);
        path[x] = NotePath(B, T);
        path[x].note <== commitment[x];
        path[x].position <== position[x];
        for (var l=0; l<B+T; l++) path[x].siblings[l] <== siblings[x][l];
        active[x] <== used[x] * forms[1].out;
        rootCheck[x] <== active[x] * (path[x].out - noteRoot);
        rootCheck[x] === 0;
        mark[x] = Poseidon(3);
        mark[x].inputs[0] <== 24;
        mark[x].inputs[1] <== secret;
        mark[x].inputs[2] <== commitment[x];
        markPart[x] <== active[x] * mark[x].out;
        vestedNow[x] <== isBalance[x] * (amounts[x][0] - vested[x].out);
        full[x] <== isBalance[x] * (amounts[x][0] - most);
        value[x][0] <== active[x] * (vested[x].out + vestedNow[x] - paid[x]);
        value[x][1] <== active[x] * (most + full[x] - paid[x]);
        if (x == 0) {
            value[x][2] <== forms[0].out * held;
            marker[x] <== markPart[x] + forms[0].out * accountMark.out;
        } else {
            value[x][2] <== 0;
            marker[x] <== markPart[x];
        }
        // take = min(available, still due)
        available[x] = Range(64);
        available[x].x <== value[x][0] + value[x][2];
        short[x] = LessThan(64);
        short[x].in[0] <== value[x][0] + value[x][2];
        short[x].in[1] <== due[x];
        take[x] <== due[x] + short[x].out * (value[x][0] + value[x][2] - due[x]);
        due[x+1] <== due[x] - take[x];
        empty[x] = IsZero();
        empty[x].in <== value[x][1] + value[x][2] - take[x];
        restSaltOf[x] = Poseidon(3);
        restSaltOf[x].inputs[0] <== 31;
        restSaltOf[x].inputs[1] <== secret;
        restSaltOf[x].inputs[2] <== marker[x];
        restGrant[x].context <== context;
        restGrant[x].beneficiary <== subject.out;
        restGrant[x].day <== noteDay[x];
        restGrant[x].settlement <== settlement[x];
        restGrant[x].paid <== paid[x] + take[x];
        restGrant[x].salt <== restSaltOf[x].out;
        restBalance[x] = Poseidon(6);
        restBalance[x].inputs[0] <== 21;
        restBalance[x].inputs[1] <== context;
        restBalance[x].inputs[2] <== subject.out;
        restBalance[x].inputs[3] <== value[x][1] + value[x][2] - take[x];
        restBalance[x].inputs[4] <== 0;
        restBalance[x].inputs[5] <== restSaltOf[x].out;
        more[x] = OR();
        more[x].a <== isBalance[x];
        if (x == 0) more[x].b <== forms[0].out;
        else more[x].b <== 0;
        afterNote[x] <== restGrant[x].out + more[x].out * (restBalance[x].out - restGrant[x].out);
        afterRight[x] <== (1 - empty[x].out) * afterNote[x];
        leftover.leaves[x] <== afterRight[x];
    }
    due[X] === 0;

    component messageHash = Digest(X + 9);
    component statement = Digest(X + 13);
    signal finalLedger;
    signal finalNotes;
    finalLedger <== forms[0].out * ledger.out;
    finalNotes <== forms[1].out * noteRoot;
    messageHash.fields[0] <== 37;
    messageHash.fields[1] <== context;
    messageHash.fields[2] <== source;
    messageHash.fields[3] <== sequence;
    messageHash.fields[4] <== clock;
    messageHash.fields[5] <== amount;
    messageHash.fields[6] <== destination;
    messageHash.fields[7] <== leftover.out;
    messageHash.fields[8] <== forms[2].out * (index + 1);
    statement.fields[0] <== 39;
    statement.fields[1] <== context;
    statement.fields[2] <== 4;
    statement.fields[3] <== source;
    statement.fields[4] <== finalLedger;
    statement.fields[5] <== sequence;
    statement.fields[6] <== finalNotes;
    statement.fields[7] <== keyPath.out;
    statement.fields[8] <== clock;
    statement.fields[9] <== amount;
    statement.fields[10] <== destination;
    statement.fields[11] <== leftover.out;
    statement.fields[12] <== forms[2].out * (index + 1);
    for (var x=0; x<X; x++) {
        messageHash.fields[9+x] <== marker[x];
        statement.fields[13+x] <== marker[x];
    }
    component sign = Signature();
    for (var i=0; i<2; i++) sign.signer[i] <== keys[i];
    for (var i=0; i<3; i++) sign.signature[i] <== signature[i];
    for (var i=0; i<4; i++) sign.preimages[i] <== preimages[i];
    sign.message <== messageHash.out;
    // The day of a clock given in seconds.
    component dayBound = Range(32);
    dayBound.x <== clockDay;
    component secondsLow = Range(17);
    component secondsHigh = Range(17);
    secondsLow.x <== clock - clockDay * 86400;
    secondsHigh.x <== 86399 - clock + clockDay * 86400;
    word <== statement.out;
}

// One batch of G encrypted records for the split design. It opens the plain
// commitments made by a Day proof with ENC 9 and encrypts them.
template Batch(G, M, O, N, P) {
    var L = 1 + 2*N + 2*N*P + 4*O + 4;
    var S = ceilLog2(G);
    var U = ceilLog2(M) - S;
    signal input sequence;
    signal input attempt;
    signal input position;
    signal input siblings[U];
    signal input key[G];
    signal input records[G][L];
    signal output words[6];
    component plain[G];
    component sealed[G];
    component plainTree = DenseRoot(G, S);
    component sealedTree = DenseRoot(G, S);
    for (var i=0; i<G; i++) {
        plain[i] = Plain(L);
        sealed[i] = Record(L);
        sealed[i].nonce <== sequence;
        plain[i].key[0] <== key[i];
        sealed[i].key[0] <== key[i];
        plain[i].key[1] <== attempt;
        sealed[i].key[1] <== attempt;
        for (var j=0; j<2; j++) sealed[i].ephemeral[j] <== 0;
        for (var j=0; j<L; j++) {
            plain[i].words[j] <== records[i][j];
            sealed[i].words[j] <== records[i][j];
        }
        plainTree.leaves[i] <== plain[i].out;
        sealedTree.leaves[i] <== sealed[i].out;
    }
    component bits = Num2Bits(U);
    bits.in <== position;
    component path = Path(U);
    path.leaf <== plainTree.out;
    for (var l=0; l<U; l++) {
        path.bits[l] <== bits.out[l];
        path.siblings[l] <== siblings[l];
    }
    component roots[2];
    for (var i=0; i<2; i++) roots[i] = Limbs();
    roots[0].value <== path.out;
    roots[1].value <== sealedTree.out;
    for (var i=0; i<2; i++) {
        words[2*i] <== roots[i].low;
        words[2*i+1] <== roots[i].high;
    }
    words[4] <== sequence;
    words[5] <== position;
}
