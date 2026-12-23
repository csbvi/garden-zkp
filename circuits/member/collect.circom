pragma circom 2.2.0;
include "../lib/record.circom";

// Kind 3: pays a ticket to the address fixed when it was issued.
template Collect(B, T) {
    signal input statement;
    signal input context;
    signal input root;
    signal input secret;
    signal input amount;
    signal input destination;
    signal input sequence;
    signal input place;
    signal input salt;
    signal input position;
    signal input inner[B];
    signal input outer[T];

    component subject = Subject();
    subject.secret <== secret;
    component ticket = Ticket();
    ticket.context <== context;
    ticket.beneficiary <== subject.out;
    ticket.amount <== amount;
    ticket.destination <== destination;
    ticket.sequence <== sequence;
    ticket.place <== place;
    ticket.salt <== salt;
    // A ticket is only ever in the batch of a close.
    component there = NoteAt(B, T);
    there.note <== ticket.out;
    there.position <== position;
    there.root <== root;
    there.check <== 1;
    there.exit <== 0;
    there.none <== 0;
    there.found <== ticket.out;
    for (var l=0; l<B; l++) there.inner[l] <== inner[l];
    for (var l=0; l<T; l++) there.outer[l] <== outer[l];
    there.out === 1;
    component marker = W(MARK_TAG(), 2);
    marker.x[0] <== secret;
    marker.x[1] <== ticket.out;

    component words = H(STATEMENT_TAG(), 6);
    words.x[0] <== context;
    words.x[1] <== 3;
    words.x[2] <== root;
    words.x[3] <== marker.out;
    words.x[4] <== amount;
    words.x[5] <== destination;
    words.out === statement;
}
