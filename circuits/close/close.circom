pragma circom 2.2.0;
include "slot.circom";

// The daily close, for kinds 1 (seal) and 2 (missed).
//
// M members, N nodes, O slots, K deposits, R refresh entries, F forced exits,
// P decisions, T depth of the note tree. MIN_ORDER and NO_ROUND come from the
// profile. The one public value is the statement. Everything else is computed
// from private inputs, so a result that breaks a rule gives another statement
// or no witness.

function closePlaces(M, O, F, P) {
    return M*(1 + P) + 2*O + F;
}

// Three 64-bit values per word, first value lowest.
function packedWords(n) {
    return (n + 2) \ 3;
}

template PackedList(TAG, K, S) {
    // K packed 64-bit fields, then S whole fields.
    signal input small[K];
    signal input wide[S];
    signal output out;
    component hash = H(TAG, packedWords(K) + S);
    for (var w=0; w<packedWords(K); w++) {
        var word = 0;
        for (var j=0; j<3; j++) {
            if (3*w + j < K) word += small[3*w + j] * (1 << (64*j));
        }
        hash.x[w] <== word;
    }
    for (var i=0; i<S; i++) hash.x[packedWords(K) + i] <== wide[i];
    out <== hash.out;
}

template Close(M, N, O, K, R, F, P, T, MIN_ORDER, NO_ROUND) {
    var D = ceilLog2(M);
    var places = closePlaces(M, O, F, P);
    var B = ceilLog2(places);
    var values = 1 + 2*N + P*(N + 1);
    var L = packedWords(values) + 2*(O + 1);
    var LP = 3*packedWords(L); // plaintext padded to whole blocks

    signal input statement;

    // The context, opened because orders may not pay the vault or the asset.
    signal input chain;
    signal input vault;
    signal input asset;
    signal input rules;
    signal input missed;
    signal input sequence;
    signal input day;
    signal input funding;
    signal input previousTotal;
    signal input keyRoot;
    signal input inboxRoot;
    signal input noteRoot;
    signal input spentMask[O];

    // Opening accounts and what else the ledger holds.
    signal input active[M];
    signal input beneficiary[M];
    signal input key[M];
    signal input cash[M];
    signal input lp[M][N];
    signal input salt[M];
    signal input carry;
    signal input residue;
    signal input restSalt[2]; // before, after
    signal input snapshotSalt;
    signal input catalog[1+P][N][8]; // today's, then each decision's

    signal input empty[O];
    signal input number[O];
    signal input dated[O];
    signal input action[O];
    signal input index[O];
    signal input epoch[O];
    signal input node[O];
    signal input round[O];
    signal input amount[O];
    signal input minimum[O];
    signal input recipient[O];
    signal input note[O];
    signal input seen[O];
    signal input signature[O][2][3];
    signal input noteOwner[O];
    signal input noteDay[O];
    signal input noteSettlement[O];
    signal input notePaid[O];
    signal input noteSalt[O];
    signal input noteDurations[O][N+1];
    signal input noteAmounts[O][N+1];
    signal input position[O];
    signal input secret[O];
    signal input random[O];
    signal input keyExists[O][2];
    signal input keyBeneficiary[O][2];
    signal input keyEpoch[O][2];
    signal input keys[O][2][4];
    signal input keyRecovery[O][2];
    signal input keySiblings[O][2][D];
    signal input noteExit[O];
    signal input noteNone[O];
    signal input noteFound[O];
    signal input noteInner[O][B];
    signal input noteOuter[O][T];
    signal input filler[O];

    signal input forcedIndex[F]; // index + 1, or 0
    signal input forcedDestination[F];

    signal input decisionNumber[P]; // number + 1, or 0
    signal input decisionDay[P];
    signal input decisionType[P];
    signal input correction[P];
    signal input decisionSnapshot[P];
    signal input decisionScore[P];
    signal input pastActive[P][M];
    signal input pastBeneficiary[P][M];
    signal input pastKey[P][M];
    signal input pastCash[P][M];
    signal input pastLp[P][M][N];
    signal input pastSalt[P][M];
    signal input pastPot[P];
    signal input pastSnapshotSalt[P];
    signal input basis[P];
    signal input scoreSalt[P];
    signal input points[P][M];

    signal input refreshIndex[R]; // index + 1, or 0
    signal input refreshBeneficiary[R];
    signal input refreshView[R][2];
    signal input exchangeSecret[R];

    signal input depositAmount[K];
    signal input depositTarget[K];
    signal input depositCredited[K];
    signal input depositIndex[K];
    signal input depositSalt[K];

    signal input attempt;
    signal input unused[places]; // randomness for the places that hold no note

    component contextHash = H(CTX_TAG(), 5);
    contextHash.x[0] <== 1;
    contextHash.x[1] <== chain;
    contextHash.x[2] <== vault;
    contextHash.x[3] <== asset;
    contextHash.x[4] <== rules;
    signal context;
    context <== contextHash.out;
    component missedBit = Bool();
    missedBit.x <== missed;

    // The state left by the previous close.
    component opening = Accounts(M, N, D);
    var nowActive[M];
    var nowBeneficiary[M];
    var nowKey[M];
    var nowCash[M];
    var nowLp[M][N];
    var freeCash[M];
    var freeLp[M][N];
    var last[M];
    var backing[N];
    for (var n=0; n<N; n++) backing[n] = 0;
    for (var i=0; i<M; i++) {
        opening.active[i] <== active[i];
        opening.beneficiary[i] <== beneficiary[i];
        opening.key[i] <== key[i];
        opening.cash[i] <== cash[i];
        opening.salt[i] <== salt[i];
        nowActive[i] = active[i];
        nowBeneficiary[i] = beneficiary[i];
        nowKey[i] = key[i];
        nowCash[i] = cash[i];
        freeCash[i] = cash[i];
        last[i] = 0;
        for (var n=0; n<N; n++) {
            opening.lp[i][n] <== lp[i][n];
            nowLp[i][n] = lp[i][n];
            freeLp[i][n] = lp[i][n];
            backing[n] += lp[i][n];
        }
    }
    component before = Ledger();
    before.accounts <== opening.out;
    before.carry <== carry;
    before.residue <== residue;
    before.salt <== restSalt[0];

    component terms[1+P];
    for (var p=0; p<=P; p++) {
        terms[p] = Catalog(N);
        for (var n=0; n<N; n++) {
            for (var f=0; f<8; f++) terms[p].entry[n][f] <== catalog[p][n][f];
        }
    }

    // 1. Slots, in order.
    component slot[O];
    component inbox = Tree(O, ceilLog2(O));
    component maskBit[O];
    signal lpGain[O][N];
    signal lpLoss[O][N];
    signal feePart[O][N];
    signal gainAt[O][M];
    signal cashLoss[O][M];
    signal cashGain[O][M];
    signal lpLossAt[O][M][N];
    signal lpGainAt[O][M][N];
    signal lastAt[O][M];
    signal sows[O][N];
    signal toldFirst[O][M];
    signal toldSecond[O][M];
    var pool[N];
    var seeded[N];
    for (var n=0; n<N; n++) {
        pool[n] = 0;
        seeded[n] = 0;
    }
    var spentWord = 0;
    for (var s=0; s<O; s++) {
        slot[s] = Slot(M, N, O, D, B, T, MIN_ORDER);
        missed * (1 - empty[s]) === 0;
        maskBit[s] = Bool();
        maskBit[s].x <== spentMask[s];
        spentWord += spentMask[s] * (1 << s);
        slot[s].context <== context;
        slot[s].vault <== vault;
        slot[s].asset <== asset;
        slot[s].sequence <== sequence;
        slot[s].day <== day;
        slot[s].place <== s;
        slot[s].keyRoot <== keyRoot;
        slot[s].noteRoot <== noteRoot;
        for (var n=0; n<N; n++) {
            for (var f=0; f<8; f++) slot[s].catalog[n][f] <== catalog[0][n][f];
            slot[s].terms[n] <== terms[0].terms[n];
            slot[s].backing[n] <== backing[n];
            slot[s].seeded[n] <== seeded[n];
        }
        for (var i=0; i<M; i++) {
            slot[s].active[i] <== active[i];
            slot[s].cash[i] <== freeCash[i];
            slot[s].last[i] <== last[i];
            for (var n=0; n<N; n++) slot[s].lp[i][n] <== freeLp[i][n];
        }
        slot[s].spent <== spentMask[s];
        for (var t=0; t<O; t++) {
            if (t < s) {
                slot[s].earlier[t] <== slot[t].marker;
                slot[s].claimed[t] <== slot[t].claim;
            } else {
                slot[s].earlier[t] <== 0;
                slot[s].claimed[t] <== 0;
            }
        }
        slot[s].empty <== empty[s];
        slot[s].number <== number[s];
        slot[s].dated <== dated[s];
        slot[s].action <== action[s];
        slot[s].index <== index[s];
        slot[s].epoch <== epoch[s];
        slot[s].node <== node[s];
        slot[s].round <== round[s];
        slot[s].amount <== amount[s];
        slot[s].minimum <== minimum[s];
        slot[s].recipient <== recipient[s];
        slot[s].note <== note[s];
        slot[s].seen <== seen[s];
        slot[s].noteOwner <== noteOwner[s];
        slot[s].noteDay <== noteDay[s];
        slot[s].noteSettlement <== noteSettlement[s];
        slot[s].notePaid <== notePaid[s];
        slot[s].noteSalt <== noteSalt[s];
        for (var n=0; n<=N; n++) {
            slot[s].noteDurations[n] <== noteDurations[s][n];
            slot[s].noteAmounts[n] <== noteAmounts[s][n];
        }
        slot[s].position <== position[s];
        slot[s].secret <== secret[s];
        slot[s].random <== random[s];
        for (var i=0; i<2; i++) {
            for (var j=0; j<3; j++) slot[s].signature[i][j] <== signature[s][i][j];
            slot[s].keyExists[i] <== keyExists[s][i];
            slot[s].keyBeneficiary[i] <== keyBeneficiary[s][i];
            slot[s].keyEpoch[i] <== keyEpoch[s][i];
            for (var j=0; j<4; j++) slot[s].keys[i][j] <== keys[s][i][j];
            slot[s].keyRecovery[i] <== keyRecovery[s][i];
            for (var l=0; l<D; l++) slot[s].keySiblings[i][l] <== keySiblings[s][i][l];
        }
        slot[s].noteExit <== noteExit[s];
        slot[s].noteNone <== noteNone[s];
        slot[s].noteFound <== noteFound[s];
        for (var l=0; l<B; l++) slot[s].noteInner[l] <== noteInner[s][l];
        for (var l=0; l<T; l++) slot[s].noteOuter[l] <== noteOuter[s][l];
        slot[s].filler <== filler[s];
        inbox.leaves[s] <== slot[s].leaf;

        for (var n=0; n<N; n++) {
            feePart[s][n] <== slot[s].nodes[n] * slot[s].fee;
            pool[n] += feePart[s][n];
            sows[s][n] <== slot[s].nodes[n] * slot[s].seed;
            seeded[n] += sows[s][n];
            lpGain[s][n] <== slot[s].nodes[n] * (slot[s].lpIn + slot[s].lpMoved);
            lpLoss[s][n] <== slot[s].nodes[n] * slot[s].lpOut;
        }
        for (var i=0; i<M; i++) {
            cashLoss[s][i] <== slot[s].from[i] * slot[s].cashOut;
            cashGain[s][i] <== slot[s].from[i] * slot[s].cashIn;
            freeCash[i] -= cashLoss[s][i];
            nowCash[i] += cashGain[s][i] - cashLoss[s][i];
            // Bought LP goes to the sender and moved LP to the recipient.
            gainAt[s][i] <== slot[s].from[i] + slot[s].transfer * (slot[s].to[i] - slot[s].from[i]);
            for (var n=0; n<N; n++) {
                lpGainAt[s][i][n] <== gainAt[s][i] * lpGain[s][n];
                lpLossAt[s][i][n] <== slot[s].from[i] * lpLoss[s][n];
                freeLp[i][n] -= lpLossAt[s][i][n];
                nowLp[i][n] += lpGainAt[s][i][n] - lpLossAt[s][i][n];
            }
            lastAt[s][i] <== slot[s].from[i] * slot[s].step;
            last[i] += lastAt[s][i];
        }
    }
    signal inboxOpened;
    inboxOpened <== (1 - missed) * inbox.out;
    inboxOpened === inboxRoot;

    // 2. Forced exits. Each turns all cash and LP into one ticket.
    component forcedNone[F];
    component leaving[F];
    component leaveBound[F];
    component leaveSmall[F];
    component leaveEmpty[F];
    signal leaveHot[F][M];
    signal leaveCash[F][M];
    signal leaveLp[F][M][N];
    signal toldForced[F][M];
    signal toldWhere[F][M];
    var leaveAmount[F];
    var toldLeave[M];
    var toldPlace[M];
    for (var i=0; i<M; i++) {
        toldLeave[i] = 0;
        toldPlace[i] = 0;
    }
    for (var f=0; f<F; f++) {
        leaveSmall[f] = Range(8);
        leaveSmall[f].x <== forcedIndex[f];
        leaving[f] = Find(M);
        leaving[f].x <== forcedIndex[f] - 1;
        forcedNone[f] = IsZero();
        forcedNone[f].in <== forcedIndex[f];
        leaving[f].found === 1 - forcedNone[f].out;
        leaveAmount[f] = 0;
        for (var i=0; i<M; i++) {
            leaveHot[f][i] <== leaving[f].hot[i];
            leaveCash[f][i] <== leaveHot[f][i] * nowCash[i];
            nowCash[i] -= leaveCash[f][i];
            leaveAmount[f] += leaveCash[f][i];
            for (var n=0; n<N; n++) {
                leaveLp[f][i][n] <== leaveHot[f][i] * nowLp[i][n];
                nowLp[i][n] -= leaveLp[f][i][n];
                leaveAmount[f] += leaveLp[f][i][n];
            }
        }
        leaveBound[f] = Range(64);
        leaveBound[f].x <== leaveAmount[f];
        leaveEmpty[f] = IsZero();
        leaveEmpty[f].in <== leaveAmount[f];
        for (var i=0; i<M; i++) {
            // The action code 7, reason 0 and the amount, then the destination.
            toldLeave[i] += leaveHot[f][i] * 7;
            toldForced[f][i] <== leaveHot[f][i] * leaveAmount[f];
            toldLeave[i] += toldForced[f][i] * (1 << 128);
            toldWhere[f][i] <== leaveHot[f][i] * forcedDestination[f];
            toldPlace[i] += toldWhere[f][i];
        }
    }

    // 3. A node in its last phase turns all LP into cash.
    component ended[N];
    signal returned[M][N];
    for (var n=0; n<N; n++) {
        ended[n] = IsZero();
        ended[n].in <== catalog[0][n][7] - 3;
        for (var i=0; i<M; i++) {
            returned[i][n] <== ended[n].out * nowLp[i][n];
            nowLp[i][n] -= returned[i][n];
            nowCash[i] += returned[i][n];
        }
    }

    // 4. Entry fees go to the opening LP of the same node.
    component feeShare[N];
    var nextResidue = residue;
    for (var n=0; n<N; n++) {
        feeShare[n] = Share(M);
        feeShare[n].pool <== pool[n];
        for (var i=0; i<M; i++) feeShare[n].units[i] <== lp[i][n];
        nextResidue += feeShare[n].left;
    }

    // 5. Today's pot takes the whole carry.
    component snapshot = Snapshot();
    snapshot.context <== context;
    snapshot.day <== day;
    snapshot.accounts <== opening.out;
    snapshot.catalog <== terms[0].out;
    snapshot.pot <== funding + carry;
    snapshot.salt <== snapshotSalt;

    // 6. Decisions, each against its own snapshot.
    component decisionNone[P];
    component decisionBound[P][2];
    component correctionBound[P];
    component typeBit[P];
    component past[P];
    component pastSnapshot[P];
    component scores[P];
    component award[P];
    signal settled[P];
    signal pot[P];
    signal decided[P];
    var nextCarry = 0;
    var corrections = 0;
    for (var p=0; p<P; p++) {
        decisionNone[p] = IsZero();
        decisionNone[p].in <== decisionNumber[p];
        settled[p] <== 1 - decisionNone[p].out;
        decisionBound[p][0] = Range(32);
        decisionBound[p][0].x <== decisionNumber[p];
        decisionBound[p][1] = Range(32);
        decisionBound[p][1].x <== decisionDay[p];
        typeBit[p] = Bool();
        typeBit[p].x <== decisionType[p];
        correctionBound[p] = Range(64);
        correctionBound[p].x <== correction[p];
        past[p] = Accounts(M, N, D);
        award[p] = Award(M, N, NO_ROUND);
        scores[p] = W(SCORES_TAG(), M + 4);
        scores[p].x[0] <== context;
        scores[p].x[1] <== decisionDay[p];
        scores[p].x[2] <== basis[p];
        scores[p].x[3] <== scoreSalt[p];
        for (var i=0; i<M; i++) {
            past[p].active[i] <== pastActive[p][i];
            past[p].beneficiary[i] <== pastBeneficiary[p][i];
            past[p].key[i] <== pastKey[p][i];
            past[p].cash[i] <== pastCash[p][i];
            past[p].salt[i] <== pastSalt[p][i];
            award[p].points[i] <== points[p][i];
            award[p].active[i] <== pastActive[p][i];
            for (var n=0; n<N; n++) {
                past[p].lp[i][n] <== pastLp[p][i][n];
                award[p].lp[i][n] <== pastLp[p][i][n];
            }
            scores[p].x[4+i] <== points[p][i];
        }
        pastSnapshot[p] = Snapshot();
        pastSnapshot[p].context <== context;
        pastSnapshot[p].day <== decisionDay[p];
        pastSnapshot[p].accounts <== past[p].out;
        pastSnapshot[p].catalog <== terms[1+p].out;
        pastSnapshot[p].pot <== pastPot[p];
        pastSnapshot[p].salt <== pastSnapshotSalt[p];
        settled[p] * (pastSnapshot[p].out - decisionSnapshot[p]) === 0;
        settled[p] * (scores[p].out - decisionScore[p]) === 0;
        pot[p] <== pastPot[p] + decisionType[p] * (correction[p] - pastPot[p]);
        decided[p] <== settled[p] * pot[p];
        award[p].pot <== decided[p];
        for (var n=0; n<N; n++) {
            award[p].owner[n] <== catalog[1+p][n][0];
            award[p].payback[n] <== catalog[1+p][n][4];
            award[p].duration[n] <== catalog[1+p][n][5];
        }
        nextCarry += award[p].carry;
        nextResidue += award[p].residue;
        // An ordinary or missing decision has no correction amount.
        (1 - decisionType[p]) * correction[p] === 0;
        decisionNone[p].out * decisionType[p] === 0;
        corrections += correction[p];
    }

    // 7. Queued key records, then deposits.
    component refreshNone[R];
    component refreshSmall[R];
    component refreshed[R];
    component exchange[R];
    component recordKey[R];
    component point[R];
    component exchanged = Tree(R, ceilLog2(R));
    signal renews[R];
    signal viewer[R][2];
    signal keyWrite[R][M];
    signal beneficiaryWrite[R][M];
    signal activeWrite[R][M];
    for (var e=0; e<R; e++) {
        refreshSmall[e] = Range(8);
        refreshSmall[e].x <== refreshIndex[e];
        refreshNone[e] = IsZero();
        refreshNone[e].in <== refreshIndex[e];
        renews[e] <== 1 - refreshNone[e].out;
        refreshed[e] = Find(M);
        refreshed[e].x <== refreshIndex[e] - 1;
        refreshed[e].found === renews[e];
        viewer[e][0] <== renews[e] * (refreshView[e][0] - BASE_X()) + BASE_X();
        viewer[e][1] <== renews[e] * (refreshView[e][1] - BASE_Y()) + BASE_Y();
        exchange[e] = Exchange();
        exchange[e].secret <== exchangeSecret[e];
        exchange[e].viewer[0] <== viewer[e][0];
        exchange[e].viewer[1] <== viewer[e][1];
        recordKey[e] = W(RECORD_TAG(), 2);
        recordKey[e].x[0] <== exchange[e].shared[0];
        recordKey[e].x[1] <== exchange[e].shared[1];
        point[e] = P();
        point[e].a <== exchange[e].point[0];
        point[e].b <== exchange[e].point[1];
        exchanged.leaves[e] <== renews[e] * point[e].out;
        for (var i=0; i<M; i++) {
            keyWrite[e][i] <== refreshed[e].hot[i] * (recordKey[e].out - nowKey[i]);
            beneficiaryWrite[e][i] <== refreshed[e].hot[i] * (refreshBeneficiary[e] - nowBeneficiary[i]);
            activeWrite[e][i] <== refreshed[e].hot[i] * (1 - nowActive[i]);
            nowKey[i] += keyWrite[e][i];
            nowBeneficiary[i] += beneficiaryWrite[e][i];
            nowActive[i] += activeWrite[e][i];
        }
    }
    component depositBound[K];
    component depositNone[K];
    component creditBit[K];
    component payee[K];
    component payeeOwner[K];
    component payeeActive[K];
    component credit[K];
    signal credited[K];
    signal creditAt[K][M];
    var deposits = 0;
    var returnedWord = 0;
    for (var k=0; k<K; k++) {
        depositBound[k] = Range(64);
        depositBound[k].x <== depositAmount[k];
        depositNone[k] = IsZero();
        depositNone[k].in <== depositAmount[k];
        creditBit[k] = Bool();
        creditBit[k].x <== depositCredited[k];
        depositCredited[k] * depositNone[k].out === 0;
        payee[k] = Find(M);
        payee[k].x <== depositIndex[k];
        payeeOwner[k] = Read(M);
        payeeActive[k] = Read(M);
        for (var i=0; i<M; i++) {
            payeeOwner[k].hot[i] <== payee[k].hot[i];
            payeeOwner[k].values[i] <== nowBeneficiary[i];
            payeeActive[k].hot[i] <== payee[k].hot[i];
            payeeActive[k].values[i] <== nowActive[i];
        }
        credit[k] = W(CREDIT_TAG(), 2);
        credit[k].x[0] <== payeeOwner[k].out;
        credit[k].x[1] <== depositSalt[k];
        depositCredited[k] * (1 - payeeActive[k].out) === 0;
        depositCredited[k] * (credit[k].out - depositTarget[k]) === 0;
        credited[k] <== depositCredited[k] * depositAmount[k];
        deposits += credited[k];
        returnedWord += (1 - depositNone[k].out - depositCredited[k]) * (1 << k);
        for (var i=0; i<M; i++) {
            creditAt[k][i] <== payee[k].hot[i] * credited[k];
            nowCash[i] += creditAt[k][i];
        }
    }

    // 8. Every account, note and record, changed or not. Salts and records use
    // the record key as it is after step 7.
    component batch = Tree(places, B);
    component place[M][1+P];
    component grant[M][1+P];
    component grantSalt[M][1+P];
    component newSalt[M];
    component closing = Accounts(M, N, D);
    component balance[M][N+1];
    component ownBound[M][P];
    component cipher[M];
    component envelope[M];
    component records = Tree(M, D);
    signal granted[M][P];
    for (var i=0; i<M; i++) {
        for (var r=0; r<=P; r++) {
            grantSalt[i][r] = Salt();
            grantSalt[i][r].key <== nowKey[i];
            grantSalt[i][r].attempt <== attempt;
            grantSalt[i][r].position <== i*(1+P) + r;
            grant[i][r] = Grant(N);
            grant[i][r].context <== context;
            grant[i][r].paid <== 0;
            grant[i][r].salt <== grantSalt[i][r].out;
            for (var n=0; n<N; n++) grant[i][r].durations[n] <== catalog[r][n][5];
            place[i][r] = Place();
            place[i][r].random <== unused[i*(1+P) + r];
            if (r == 0) {
                grant[i][r].beneficiary <== beneficiary[i];
                grant[i][r].day <== day;
                grant[i][r].settlement <== 0;
                for (var n=0; n<N; n++) grant[i][r].amounts[n] <== feeShare[n].grants[i];
                grant[i][r].durations[N] <== NO_ROUND;
                grant[i][r].amounts[N] <== 0;
                place[i][r].used <== active[i];
            } else {
                grant[i][r].beneficiary <== pastBeneficiary[r-1][i];
                grant[i][r].day <== decisionDay[r-1];
                grant[i][r].settlement <== decisionNumber[r-1];
                for (var n=0; n<N; n++) grant[i][r].amounts[n] <== award[r-1].shares[i][n];
                grant[i][r].durations[N] <== award[r-1].days[i];
                grant[i][r].amounts[N] <== award[r-1].own[i];
                granted[i][r-1] <== settled[r-1] * pastActive[r-1][i];
                place[i][r].used <== granted[i][r-1];
            }
            place[i][r].note <== grant[i][r].out;
            batch.leaves[i*(1+P) + r] <== place[i][r].out;
        }
        newSalt[i] = Salt();
        newSalt[i].key <== nowKey[i];
        newSalt[i].attempt <== attempt;
        newSalt[i].position <== places + i;
        closing.active[i] <== nowActive[i];
        closing.beneficiary[i] <== nowBeneficiary[i];
        closing.key[i] <== nowKey[i];
        closing.cash[i] <== nowCash[i];
        for (var n=0; n<N; n++) closing.lp[i][n] <== nowLp[i][n];
        closing.salt[i] <== newSalt[i].out;

        // The record: balances, grants, then what became of the member's own
        // orders. Shares are quotients and already bounded.
        var word[values];
        word[0] = nowCash[i];
        for (var n=0; n<N; n++) {
            word[1+n] = nowLp[i][n];
            word[1+N+n] = feeShare[n].grants[i];
            for (var p=0; p<P; p++) word[1 + 2*N + p*(N+1) + n] = award[p].shares[i][n];
        }
        for (var p=0; p<P; p++) {
            word[1 + 2*N + p*(N+1) + N] = award[p].own[i];
            ownBound[i][p] = Range(64);
            ownBound[i][p].x <== award[p].own[i];
        }
        for (var n=0; n<=N; n++) {
            balance[i][n] = Range(64);
            balance[i][n].x <== word[n];
        }
        cipher[i] = Cipher(LP);
        cipher[i].key[0] <== nowKey[i];
        cipher[i].key[1] <== attempt;
        cipher[i].nonce <== sequence + (1 + missed) * (1 << 64);
        var at = 0;
        for (var w=0; w<packedWords(values); w++) {
            var packed = 0;
            for (var j=0; j<3; j++) {
                if (3*w + j < values) packed += word[3*w + j] * (1 << (64*j));
            }
            cipher[i].words[at] <== packed;
            at++;
        }
        for (var s=0; s<O; s++) {
            toldFirst[s][i] <== slot[s].from[i] * (slot[s].shown + slot[s].reason * (1 << 64)
                + slot[s].value * (1 << 128));
            toldSecond[s][i] <== slot[s].from[i] * slot[s].target;
            cipher[i].words[at] <== toldFirst[s][i];
            cipher[i].words[at+1] <== toldSecond[s][i];
            at += 2;
        }
        cipher[i].words[at] <== toldLeave[i];
        cipher[i].words[at+1] <== toldPlace[i];
        at += 2;
        for (var w=at; w<LP; w++) cipher[i].words[w] <== 0;
        envelope[i] = W(ENVELOPE_TAG(), LP + 1);
        for (var w=0; w<=LP; w++) envelope[i].x[w] <== cipher[i].cipher[w];
        records.leaves[i] <== nowActive[i] * envelope[i].out;
    }

    // Claim remainders and tickets.
    component slotKey[O];
    component slotOwner[O];
    component restSaltOf[O];
    component rest[O];
    component restPlace[O];
    component ticketSalt[O+F];
    component ticket[O+F];
    component ticketPlace[O+F];
    component leaveKey[F];
    component leaveOwner[F];
    signal ticketAmount[O];
    var issued = 0;
    for (var s=0; s<O; s++) {
        slotKey[s] = Read(M);
        slotOwner[s] = Read(M);
        for (var i=0; i<M; i++) {
            slotKey[s].hot[i] <== slot[s].from[i];
            slotKey[s].values[i] <== nowKey[i];
            slotOwner[s].hot[i] <== slot[s].from[i];
            slotOwner[s].values[i] <== nowBeneficiary[i];
        }
        restSaltOf[s] = Salt();
        restSaltOf[s].key <== slotKey[s].out;
        restSaltOf[s].attempt <== attempt;
        restSaltOf[s].position <== M*(1+P) + 2*s;
        rest[s] = Grant(N);
        rest[s].context <== context;
        rest[s].beneficiary <== noteOwner[s];
        rest[s].day <== noteDay[s];
        rest[s].settlement <== noteSettlement[s];
        rest[s].paid <== notePaid[s] + slot[s].value;
        rest[s].salt <== restSaltOf[s].out;
        for (var n=0; n<=N; n++) {
            rest[s].durations[n] <== noteDurations[s][n];
            rest[s].amounts[n] <== noteAmounts[s][n];
        }
        restPlace[s] = Place();
        restPlace[s].used <== slot[s].claim;
        restPlace[s].note <== rest[s].out;
        restPlace[s].random <== unused[M*(1+P) + 2*s];
        batch.leaves[M*(1+P) + 2*s] <== restPlace[s].out;
        ticketAmount[s] <== slot[s].withdraw * slot[s].value;
        issued += ticketAmount[s];
    }
    for (var t=0; t<O+F; t++) {
        var at = t < O ? M*(1+P) + 2*t + 1 : M*(1+P) + O + t;
        ticketSalt[t] = Salt();
        ticketSalt[t].attempt <== attempt;
        ticketSalt[t].position <== at;
        ticket[t] = Ticket();
        ticket[t].context <== context;
        ticket[t].sequence <== sequence;
        ticket[t].place <== at;
        ticketPlace[t] = Place();
        ticketPlace[t].random <== unused[at];
        if (t < O) {
            ticketSalt[t].key <== slotKey[t].out;
            ticket[t].beneficiary <== slotOwner[t].out;
            ticket[t].amount <== slot[t].value;
            ticket[t].destination <== recipient[t];
            ticketPlace[t].used <== slot[t].withdraw;
        } else {
            var f = t - O;
            leaveKey[f] = Read(M);
            leaveOwner[f] = Read(M);
            for (var i=0; i<M; i++) {
                leaveKey[f].hot[i] <== leaveHot[f][i];
                leaveKey[f].values[i] <== nowKey[i];
                leaveOwner[f].hot[i] <== leaveHot[f][i];
                leaveOwner[f].values[i] <== nowBeneficiary[i];
            }
            ticketSalt[t].key <== leaveKey[f].out;
            ticket[t].beneficiary <== leaveOwner[f].out;
            ticket[t].amount <== leaveAmount[f];
            ticket[t].destination <== forcedDestination[f];
            ticketPlace[t].used <== 1 - leaveEmpty[f].out;
            issued += leaveAmount[f];
        }
        ticket[t].salt <== ticketSalt[t].out;
        ticketPlace[t].note <== ticket[t].out;
        batch.leaves[at] <== ticketPlace[t].out;
    }

    component after = Ledger();
    after.accounts <== closing.out;
    after.carry <== nextCarry;
    after.residue <== nextResidue;
    after.salt <== restSalt[1];
    component bulletin = W(BULLETIN_TAG(), 6);
    bulletin.x[0] <== attempt;
    bulletin.x[1] <== after.rest;
    bulletin.x[2] <== exchanged.out;
    bulletin.x[3] <== records.out;
    bulletin.x[4] <== closing.out;
    bulletin.x[5] <== batch.out;

    // The public statement. Every field in a packed word is bounded, so a word
    // has one reading.
    signal nextTotal;
    nextTotal <== previousTotal + deposits + funding + corrections - issued;
    component bounds[5];
    for (var i=0; i<5; i++) bounds[i] = Range(64);
    bounds[0].x <== sequence;
    bounds[1].x <== issued;
    bounds[2].x <== previousTotal;
    bounds[3].x <== funding;
    bounds[4].x <== nextTotal;
    component dayBound = Range(32);
    dayBound.x <== day;

    component depositList = PackedList(DEPOSITS_TAG(), K, K);
    for (var k=0; k<K; k++) {
        depositList.small[k] <== depositAmount[k];
        depositList.wide[k] <== depositTarget[k];
    }
    component refreshList = H(REFRESH_TAG(), 1 + 3*R);
    var refreshWord = 0;
    for (var e=0; e<R; e++) {
        refreshWord += refreshIndex[e] * (1 << (8*e));
        refreshList.x[1 + 3*e] <== refreshBeneficiary[e];
        refreshList.x[2 + 3*e] <== refreshView[e][0];
        refreshList.x[3 + 3*e] <== refreshView[e][1];
    }
    refreshList.x[0] <== refreshWord;
    component forcedList = H(FORCED_TAG(), 1 + F);
    var forcedWord = 0;
    for (var f=0; f<F; f++) {
        forcedWord += forcedIndex[f] * (1 << (8*f));
        forcedList.x[1+f] <== forcedDestination[f];
    }
    forcedList.x[0] <== forcedWord;
    component decisionList = H(DECISIONS_TAG(), 3*P);
    for (var p=0; p<P; p++) {
        decisionList.x[3*p] <== decisionNumber[p] + decisionDay[p] * (1 << 32) + decisionType[p] * (1 << 64)
            + correction[p] * (1 << 72);
        decisionList.x[3*p+1] <== decisionSnapshot[p];
        decisionList.x[3*p+2] <== decisionScore[p];
    }
    component markerList = H(MARKERS_TAG(), O);
    for (var s=0; s<O; s++) markerList.x[s] <== slot[s].marker;

    component words = H(STATEMENT_TAG(), 18);
    words.x[0] <== context;
    words.x[1] <== 1 + missed;
    words.x[2] <== sequence + day * (1 << 64) + issued * (1 << 96) + returnedWord * (1 << 160) + spentWord * (1 << 176);
    words.x[3] <== previousTotal + funding * (1 << 64) + nextTotal * (1 << 128);
    words.x[4] <== before.out;
    words.x[5] <== terms[0].out;
    words.x[6] <== keyRoot;
    words.x[7] <== inboxRoot;
    words.x[8] <== noteRoot;
    words.x[9] <== after.out;
    words.x[10] <== batch.out;
    words.x[11] <== snapshot.out;
    words.x[12] <== bulletin.out;
    words.x[13] <== depositList.out;
    words.x[14] <== refreshList.out;
    words.x[15] <== forcedList.out;
    words.x[16] <== decisionList.out;
    words.x[17] <== markerList.out;
    words.out === statement;
}
