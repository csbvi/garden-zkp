pragma circom 2.2.0;

// Every operation that a witness may use on secret values, and the ways that
// circom has of placing components and signals.

function pick(first, second, which) {
    var chosen[2];
    if (which) {
        chosen[0] = first;
        chosen[1] = second;
    } else {
        chosen[0] = second;
    }
    return chosen;
}

function cube(x) {
    var y = x;
    for (var i=0; i<2; i++) y *= x;
    return y;
}

bus Point() {
    signal x;
    signal y;
}

template Hints() {
    signal input a;
    signal input b;
    signal input zero;
    signal input bit;
    signal output out[24];
    out[0] <-- a >> 128;
    out[1] <-- (a >> 5) & 1;
    out[2] <-- (a >> 3) & 22;
    out[3] <-- a & ((1 << 64) - 1);
    out[4] <-- ((a >> 7) >> 9) + (a >> 300);
    out[5] <-- a / b;
    out[6] <-- a \ b;
    out[7] <-- a % b;
    out[8] <-- (1 << 200) \ b;
    out[9] <-- b != 0 ? 1 / b : 0;
    out[10] <-- zero != 0 ? 1 / zero : 7;
    out[11] <-- a == b;
    out[12] <-- (a != b) + 2 * !zero;
    out[13] <-- (a && zero) + 2 * (a || zero) + 4 * (bit && b);
    out[14] <-- a ** 7;
    out[15] <-- cube(a) * cube(b);
    var picked[2] = pick(a, b, bit);
    out[16] <-- picked[0];
    out[17] <-- picked[1];
    var kept = 3;
    if (a == 1) { kept = a; if (bit) kept = 4; } else if (!zero) { kept += b; }
    out[18] <-- kept;
    out[19] <-- -a;
    // On constants, as circom does it: the upper half of the field is negative.
    out[20] <-- a + (-1 < 1) + 2 * ((-8) >> 1 == -4) + 4 * (3 << 253) + (12 ^ 5) + (12 | 5) + (~0 & 255);
    out[21] <-- (a >> 253) + ((a >> 250) & 15);
    out[22] <-- (a - a * a * a * a * a) * (b * b * b + b);
    out[23] <-- (a - b) \ (a + b);
}

template Constant() {
    signal output out;
    out <== 5;
}

template Matrix(n, m) {
    signal input in[n][m];
    signal input scale;
    signal output out[m][n];
    signal output sum;
    var total = 0;
    for (var i=0; i<n; i++) for (var j=0; j<m; j++) {
        out[j][i] <== in[i][j] * scale;
        total += out[j][i];
    }
    sum <== total * total;
}

template Move() {
    input Point() from;
    output Point() to;
    to.x <== from.x * from.y;
    to.y <== from.x + 1;
}

template Operations() {
    signal input a;
    signal input b;
    signal input zero;
    signal input bit;
    signal input grid[2][3];
    signal output out[24];
    signal output sums[4];
    signal output corner;
    component hints = Hints();
    hints.a <== a;
    hints.b <== b;
    hints.zero <== zero;
    hints.bit <== bit;
    out <== hints.out;
    zero === 0;
    bit * (bit - 1) === 0;

    // Four templates in one array, one of them twice, and two places unused.
    component matrix[6];
    matrix[0] = Matrix(2, 3);
    matrix[2] = Matrix(3, 2);
    matrix[3] = Matrix(2, 1);
    matrix[5] = Matrix(2, 3);
    matrix[0].in <== grid;
    matrix[0].scale <== a;
    matrix[2].in <== matrix[0].out;
    matrix[2].scale <== b;
    for (var i=0; i<2; i++) matrix[3].in[i][0] <== matrix[2].out[i][2];
    matrix[3].scale <== a;
    matrix[5].in <== matrix[2].out;
    component five = Constant();
    matrix[5].scale <== five.out;
    sums <== [matrix[0].sum, matrix[2].sum, matrix[3].sum, matrix[5].sum];

    component move[2];
    for (var i=0; i<2; i++) move[i] = Move();
    move[0].from.x <== a;
    move[0].from.y <== b;
    move[1].from <== move[0].to;
    corner <== move[1].to.x * matrix[5].out[2][1];
}
