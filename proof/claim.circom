pragma circom 2.2.0;
include "./poseidon.circom";
include "./bounds.circom";

// Holder-local proof for a single frozen grant and one change note.
// Public outputs precede the 26 words serialized by GardenVault.spend.
template GrantSpend() {
    signal input statement[26];
    signal input beneficiary;
    signal input key;
    signal input epoch;
    signal input serial;
    signal input face;
    signal input paid;
    signal input start;
    signal input duration;
    signal output note;
    signal output authorization;

    statement[0] === 370463296596;
    statement[1] === 1;
    statement[2] === 393402133025997798000961;
    statement[3] === 0;
    statement[10] === 1;
    statement[11] === 4;

    component authority = Poseidon(4);
    authority.inputs[0] <== 6;
    authority.inputs[1] <== beneficiary;
    authority.inputs[2] <== key;
    authority.inputs[3] <== epoch;
    // The adapter enforces canonical external u256 roots.
    authority.out === statement[15] + (1 << 128) * statement[16];

    component old = Poseidon(7);
    old.inputs[0] <== 10;
    old.inputs[1] <== beneficiary;
    old.inputs[2] <== serial;
    old.inputs[3] <== face;
    old.inputs[4] <== paid;
    old.inputs[5] <== start;
    old.inputs[6] <== duration;
    note <== old.out;

    component marker = Poseidon(4);
    marker.inputs[0] <== 7;
    marker.inputs[1] <== serial;
    marker.inputs[2] <== statement[2];
    marker.inputs[3] <== statement[4] + (1 << 128) * statement[5];
    signal upper;
    upper <-- marker.out >> 128;
    component unique = CanonicalRoot();
    unique.value <== marker.out;
    unique.low <== statement[18];
    unique.high <== upper;

    // X is the nonzero u64 payment checked by the vault. All amounts
    // and paid counters fit in 64 bits, the vesting products in 74.
    component a = Bounded(64);
    component b = Bounded(64);
    component c = Bounded(64);
    component origin = Bounded(64);
    a.x <== face;
    b.x <== paid;
    c.x <== statement[20] - 1;
    origin.x <== start;
    component durationLow = Bounded(10);
    component durationHigh = Bounded(10);
    durationLow.x <== duration - 125;
    durationHigh.x <== 800 - duration;
    signal elapsed;
    elapsed <== statement[25] - start;
    // The bounded day count and remainder force elapsed to be nonnegative.
    signal days;
    days <-- elapsed \ 86400;
    component dayLimit = Bounded(48);
    dayLimit.x <== days;
    component rem = Bounded(17);
    component complement = Bounded(17);
    rem.x <== elapsed - days * 86400;
    complement.x <== 86399 - (elapsed - days * 86400);
    component delta = Bounded(49);
    delta.x <== (1 << 48) + days - duration;
    signal capped;
    capped <== days + delta.bits[48] * (duration - days);
    signal after;
    after <== paid + statement[20];
    signal accrued;
    accrued <== capped * face;
    component available = Bounded(74);
    available.x <== accrued - after * duration;
    signal remaining;
    remaining <== face - after;
    // capped <= duration and available >= 0 imply 0 <= remaining <= face.

    signal change;
    signal inverse;
    inverse <-- remaining == 0 ? 0 : 1 / remaining;
    change <== remaining * inverse;
    remaining * (1 - change) === 0;

    component nextSerial = Poseidon(4);
    nextSerial.inputs[0] <== 8;
    nextSerial.inputs[1] <== serial;
    nextSerial.inputs[2] <== after;
    nextSerial.inputs[3] <== start;
    component next = Poseidon(7);
    next.inputs[0] <== 10;
    next.inputs[1] <== beneficiary;
    next.inputs[2] <== nextSerial.out;
    next.inputs[3] <== face;
    next.inputs[4] <== after;
    next.inputs[5] <== start;
    next.inputs[6] <== duration;
    change * next.out === statement[21] + (1 << 128) * statement[22];

    // Tie possession to the entire payment, including destination and archive.
    component first = Poseidon(13);
    component second = Poseidon(13);
    for (var i=0; i<13; i++) {
        first.inputs[i] <== statement[i];
        second.inputs[i] <== statement[i+13];
    }
    component signature = Poseidon(4);
    signature.inputs[0] <== 9;
    signature.inputs[1] <== key;
    signature.inputs[2] <== first.out;
    signature.inputs[3] <== second.out;
    authorization <== signature.out;
}

component main {public [statement]} = GrantSpend();
