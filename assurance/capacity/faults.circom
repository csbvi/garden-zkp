pragma circom 2.2.0;

// The smallest circuits that the pinned prover (co-circom 0.10.0) gets wrong,
// each next to a form it handles. Ordinary circom computes all of them
// correctly. `bench.py check` runs both forms.

template Add(k) {
    signal input in;
    signal output out;
    out <== in * in + k;
}

template Squares(n, m) {
    signal input in[n][m];
    signal output out[n][m];
    for (var i=0; i<n; i++) for (var j=0; j<m; j++) out[i][j] <== in[i][j] * in[i][j];
}

// Fault 1. The prover sets signals aside for every place in an array, used or
// not, while the compiler numbers only the used ones. After an unused place,
// components write over the signals of the next ones (components are laid out by
// name) and the values are silently wrong.
template Gap(last) {
    signal input a;
    signal output b;
    component step[last+1];
    component then;
    step[0] = Add(1);
    step[last] = Add(1);
    then = Add(1);
    step[0].in <== a;
    step[last].in <== step[0].out;
    then.in <== step[last].out;
    b <== then.out;
}

// The same fault with nothing after the array: the write ends beyond the last
// signal and the run stops.
template GapAtEnd(last) {
    signal input a;
    signal output b;
    component step[last+1];
    step[0] = Add(1);
    step[last] = Add(1);
    step[0].in <== a;
    step[last].in <== step[0].out;
    b <== step[last].out;
}

// Fault 2. When the components of one array come from different templates, or
// from one template with different parameters, the prover reads only the last
// index of an input or output with several dimensions.
template Unlike(width) {
    signal input a[3][2];
    signal output b;
    component square[2];
    square[0] = Squares(3, 2);
    square[1] = Squares(3, width);
    for (var i=0; i<3; i++) for (var j=0; j<2; j++) square[0].in[i][j] <== a[i][j];
    for (var i=0; i<3; i++) for (var j=0; j<width; j++) square[1].in[i][j] <== square[0].out[i][j];
    b <== square[1].out[2][0] + 10*square[1].out[1][0] + 100*square[1].out[0][0];
}

// Fault 2 again: an input without an index takes its place from whatever the
// prover computed before. With nothing there, the run stops.
template UnlikeSingle(k) {
    signal input a;
    signal output b;
    component step[2];
    step[0] = Add(1);
    step[1] = Add(k);
    step[0].in <== a;
    step[1].in <== step[0].out;
    b <== step[1].out;
}
