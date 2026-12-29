pragma circom 2.2.0;
include "note.circom";

// Adds a batch to a tree. Anyone can prove this, because every input is public.
// The batch fills a whole subtree of depth B, and empty places stay 0. WIDTH is 1
// for the tree of notes and 5 for the tree of saved records.
template Append(B, D, WIDTH) {
    signal input point;
    signal output digest;
    signal output value;
    signal input before;
    signal input after;
    signal input batch;
    signal input x[1 << B][WIDTH];
    signal input siblings[D-B];

    component tree = Tree(1 << B, B);
    component words = Words(3 + WIDTH*(1 << B));
    words.point <== point;
    words.x[0] <== before;
    words.x[1] <== after;
    words.x[2] <== batch;
    for (var i=0; i<1<<B; i++) {
        for (var j=0; j<WIDTH; j++) words.x[3 + WIDTH*i + j] <== x[i][j];
    }
    if (WIDTH == 1) {
        for (var i=0; i<1<<B; i++) tree.leaves[i] <== x[i][0];
    } else {
        component saved[1 << B];
        component none[1 << B];
        for (var i=0; i<1<<B; i++) {
            saved[i] = Saved();
            for (var j=0; j<5; j++) saved[i].word[j] <== x[i][j];
            none[i] = IsZero(); // a record has a node and an epoch
            none[i].in <== x[i][0];
            tree.leaves[i] <== (1 - none[i].out) * saved[i].leaf;
        }
    }
    var empty = 0;
    component blank[B];
    for (var l=0; l<B; l++) {
        blank[l] = P();
        blank[l].a <== l == 0 ? 0 : blank[l-1].out;
        blank[l].b <== l == 0 ? 0 : blank[l-1].out;
    }
    component old = At(D-B);
    component new = At(D-B);
    old.leaf <== blank[B-1].out;
    new.leaf <== tree.out;
    old.place <== batch;
    new.place <== batch;
    for (var l=0; l<D-B; l++) {
        old.siblings[l] <== siblings[l];
        new.siblings[l] <== siblings[l];
    }
    old.root === before;
    new.root === after;
    digest <== words.digest;
    value <== words.value;
}
