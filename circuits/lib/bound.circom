pragma circom 2.2.0;
include "bitify.circom";
include "comparators.circom";

// Bounds, selection and exact division.

// x is below 2^n, for n at most 253.
template Range(n) {
    signal input x;
    component bits = Num2Bits(n);
    bits.in <== x;
}

template Bool() {
    signal input x;
    x * (1 - x) === 0;
}

// Whether any field element at all is below 2^n, and the value or else 0.
template Fits(n) {
    signal input x;
    signal output ok;
    signal output value;
    signal output bit[n];
    component bits = Num2Bits_strict();
    bits.in <== x;
    var high = 0;
    for (var i=n; i<254; i++) high += bits.out[i];
    component none = IsZero();
    none.in <== high;
    ok <== none.out;
    value <== ok * x;
    for (var i=0; i<n; i++) bit[i] <== ok * bits.out[i];
}

// a <= b for values below 2^n.
template AtMost(n) {
    signal input a;
    signal input b;
    signal output out;
    component bits = Num2Bits(n+1);
    bits.in <== b + (1 << n) - a;
    out <== bits.out[n];
}

// One bit per place, set where x is that place. All are 0 for any other x.
template Find(n) {
    signal input x;
    signal output hot[n];
    signal output found;
    component same[n];
    var sum = 0;
    for (var i=0; i<n; i++) {
        same[i] = IsZero();
        same[i].in <== x - i;
        hot[i] <== same[i].out;
        sum += same[i].out;
    }
    found <== sum;
}

template Read(n) {
    signal input hot[n];
    signal input values[n];
    signal output out;
    signal part[n];
    var sum = 0;
    for (var i=0; i<n; i++) {
        part[i] <== hot[i] * values[i];
        sum += part[i];
    }
    out <== sum;
}

// 1 when every input is 1.
template All(n) {
    signal input x[n];
    signal output out;
    var sum = 0;
    for (var i=0; i<n; i++) sum += x[i];
    component same = IsZero();
    same.in <== n - sum;
    out <== same.out;
}

// A hint for Floor: 2^128 / of, rounded down. Nothing constrains it. A joint
// division sends megabytes, so each divisor is divided into only once.
template Reciprocal() {
    signal input of;
    signal output out;
    out <-- (1 << 128) \ of;
}

// q is floor(a / b), for 0 < b < 2^R, q below 2^64 and a below 2^128. No
// other q has a witness.
template Quotient(R) {
    signal input a;
    signal input b;
    signal input q;
    signal r;
    r <== a - q * b;
    component whole = Range(64);
    component low = Range(R);
    component high = Range(R);
    whole.x <== q;
    low.x <== r;
    high.x <== b - 1 - r;
}

// The guess from the reciprocal is the quotient or one less.
template Floor(R) {
    signal input a;
    signal input b;
    signal input reciprocal;
    signal output q;
    var guess = (a * reciprocal) >> 128;
    q <-- guess + ((a - guess * b - b + (1 << 64)) >> 64);
    component exact = Quotient(R);
    exact.a <== a;
    exact.b <== b;
    exact.q <== q;
}
