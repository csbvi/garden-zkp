//! Checks a list against a proof without hashing it in BN254.
use core::circuit::{
    AddInputResultTrait, CircuitElement, CircuitInput, CircuitInputs, CircuitModulus,
    CircuitOutputsTrait, EvalCircuitTrait, circuit_add, circuit_mul, u384,
};
use sepolia_asset::hashing::MODULUS;

/// The sum of word i times point^(i+1).
#[inline(never)]
pub fn evaluate(words: Span<u256>, point: felt252) -> u256 {
    let whole: u384 = MODULUS.into();
    let modulus: CircuitModulus = [whole.limb0, whole.limb1, whole.limb2, whole.limb3]
        .try_into()
        .unwrap();
    let point: u384 = point.into();
    let mut rest = words;
    let mut sum: u384 = 0_u128.into();
    while !rest.is_empty() {
        // Only the first step, at the end of the list, can have missing words. They are 0.
        let present = match rest.len() % 8 {
            0 => 8,
            short => short,
        };
        let mut next: Array<u384> = array![];
        for _ in present..8 {
            next.append(0_u128.into());
        }
        for _ in 0..present {
            let word = *rest.pop_back().unwrap();
            assert(word < MODULUS, 'field');
            next.append(word.into());
        }
        sum = eight(sum, point, next.span(), modulus);
    }
    sum.try_into().unwrap()
}

/// Eight times `sum = (sum + word) * point`.
#[inline(never)]
fn eight(sum: u384, point: u384, words: Span<u384>, modulus: CircuitModulus) -> u384 {
    let s = CircuitElement::<CircuitInput<0>> {};
    let p = CircuitElement::<CircuitInput<1>> {};
    let a = CircuitElement::<CircuitInput<2>> {};
    let b = CircuitElement::<CircuitInput<3>> {};
    let c = CircuitElement::<CircuitInput<4>> {};
    let d = CircuitElement::<CircuitInput<5>> {};
    let e = CircuitElement::<CircuitInput<6>> {};
    let f = CircuitElement::<CircuitInput<7>> {};
    let g = CircuitElement::<CircuitInput<8>> {};
    let h = CircuitElement::<CircuitInput<9>> {};
    let s = circuit_mul(circuit_add(s, a), p);
    let s = circuit_mul(circuit_add(s, b), p);
    let s = circuit_mul(circuit_add(s, c), p);
    let s = circuit_mul(circuit_add(s, d), p);
    let s = circuit_mul(circuit_add(s, e), p);
    let s = circuit_mul(circuit_add(s, f), p);
    let s = circuit_mul(circuit_add(s, g), p);
    let s = circuit_mul(circuit_add(s, h), p);
    let done = (s,)
        .new_inputs()
        .next(sum)
        .next(point)
        .next(*words[0])
        .next(*words[1])
        .next(*words[2])
        .next(*words[3])
        .next(*words[4])
        .next(*words[5])
        .next(*words[6])
        .next(*words[7])
        .done()
        .eval(modulus)
        .unwrap();
    done.get_output(s)
}
