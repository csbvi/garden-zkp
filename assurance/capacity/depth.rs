//! Appended to the prover's VM by `run.sh`: a run without secrets that counts
//! network hops.
//!
//! The released VM finishes each secret operation before it starts the next, so
//! its waits add up. This driver adds up the same waits (`in_order`) and also
//! follows which value needs which (`ready`). The largest `ready` is the wait
//! that would remain if every independent operation shared its messages, with
//! the circuit and the protocol of each operation left as they are.
//!
//! A hop is one message from one operator to another. `HOPS` was measured with
//! `check.rs` on circuits with a single operation.

use std::{cell::RefCell, collections::BTreeMap, fmt, rc::Rc};

use ark_ff::PrimeField;
use eyre::{Result, bail};
use itertools::Itertools;

use super::{VMConfig, WitnessExtension, WitnessExtensionCtx};
use crate::{
    accelerator::{MpcAccelerator, MpcAcceleratorConfig},
    mpc::{VmCircomWitnessExtension, plain::CircomPlainVmWitnessExtension},
    types::CoCircomCompilerParsed,
};

const HOPS: [(&str, u64); 9] = [
    ("mul", MUL),
    ("inverse", INVERSE),
    ("bits", BITS),
    ("equal", EQUAL),
    ("assert", ASSERT),
    ("compare", COMPARE),
    ("shift", SHIFT),
    ("int_div", INT_DIV),
    ("sqrt", SQRT),
];
const MUL: u64 = 1;
const INVERSE: u64 = 1;
const BITS: u64 = 3;
const EQUAL: u64 = 13;
const ASSERT: u64 = 11;
const COMPARE: u64 = 15;
const SHIFT: u64 = 6;
const INT_DIV: u64 = 4;
const SQRT: u64 = 9;

/// What a run counted.
#[derive(Default, Debug, Clone)]
pub struct Count {
    /// Operations on secret values, by kind
    pub operations: BTreeMap<&'static str, u64>,
    /// Hops when each operation waits for the one before
    pub in_order: u64,
    /// Hops when an operation waits only for the values it needs
    pub ready: u64,
    /// Operations that could start at each hop, for the size of a batch
    pub starts: BTreeMap<u64, u64>,
}

/// A value, and the hop at which every operator holds its share.
#[derive(Clone, Copy)]
pub struct Timed<F> {
    value: F,
    ready: u64,
    secret: bool,
}

impl<F: fmt::Debug> fmt::Debug for Timed<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.value.fmt(f)
    }
}

impl<F> From<F> for Timed<F> {
    fn from(value: F) -> Self {
        Self {
            value,
            ready: 0,
            secret: false,
        }
    }
}

/// A secret input, known to the operators from the start.
pub fn secret<F>(value: F) -> Timed<F> {
    Timed {
        value,
        ready: 0,
        secret: true,
    }
}

/// The counting driver.
pub struct Depth<F: PrimeField> {
    plain: CircomPlainVmWitnessExtension<F>,
    count: Rc<RefCell<Count>>,
}

impl<F: PrimeField> Depth<F> {
    fn local(&self, value: F, from: &[Timed<F>]) -> Timed<F> {
        Timed {
            value,
            ready: from.iter().map(|x| x.ready).max().unwrap_or(0),
            secret: from.iter().any(|x| x.secret),
        }
    }

    fn joint(&self, kind: &'static str, value: F, from: &[Timed<F>]) -> Timed<F> {
        let mut out = self.local(value, from);
        if out.secret {
            let hops = HOPS.iter().find(|x| x.0 == kind).expect("a known kind").1;
            let mut count = self.count.borrow_mut();
            *count.operations.entry(kind).or_default() += 1;
            *count.starts.entry(out.ready).or_default() += 1;
            count.in_order += hops;
            out.ready += hops;
            count.ready = count.ready.max(out.ready);
        }
        out
    }

    fn product(&self, value: F, a: Timed<F>, b: Timed<F>) -> Timed<F> {
        if a.secret && b.secret {
            self.joint("mul", value, &[a, b])
        } else {
            self.local(value, &[a, b])
        }
    }
}

macro_rules! binary {
    ($($name:ident $kind:expr),*) => {$(
        fn $name(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
            let value = self.plain.$name(a.value, b.value)?;
            Ok(self.joint($kind, value, &[a, b]))
        }
    )*};
}

macro_rules! refused {
    ($($name:ident),*) => {$(
        fn $name(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
            if a.secret || b.secret {
                bail!(concat!("no measured cost for ", stringify!($name)));
            }
            Ok(self.plain.$name(a.value, b.value)?.into())
        }
    )*};
}

impl<F: PrimeField> VmCircomWitnessExtension<F> for Depth<F> {
    type Public = F;
    type ArithmeticShare = F;
    type VmType = Timed<F>;

    binary!(int_div "int_div", lt "compare", le "compare", gt "compare", ge "compare", eq "equal", neq "equal");
    refused!(pow, shift_l, bit_xor, bit_or);

    fn add(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        Ok(self.local(a.value + b.value, &[a, b]))
    }

    fn sub(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        Ok(self.local(a.value - b.value, &[a, b]))
    }

    fn mul(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        Ok(self.product(a.value * b.value, a, b))
    }

    fn div(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        let inverse = self.plain.div(F::one(), b.value)?;
        let inverse = self.joint("inverse", inverse, &[b]);
        self.mul(a, inverse)
    }

    fn modulo(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        let value = self.plain.modulo(a.value, b.value)?;
        Ok(self.joint("int_div", value, &[a, b]))
    }

    fn shift_r(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        let value = self.plain.shift_r(a.value, b.value)?;
        Ok(self.joint("shift", value, &[a, b]))
    }

    fn bit_and(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        let value = self.plain.bit_and(a.value, b.value)?;
        Ok(self.joint("shift", value, &[a, b]))
    }

    fn sqrt(&mut self, a: Timed<F>) -> Result<Timed<F>> {
        let value = self.plain.sqrt(a.value)?;
        Ok(self.joint("sqrt", value, &[a]))
    }

    fn neg(&mut self, a: Timed<F>) -> Result<Timed<F>> {
        Ok(self.local(-a.value, &[a]))
    }

    fn bool_not(&mut self, a: Timed<F>) -> Result<Timed<F>> {
        Ok(self.local(F::one() - a.value, &[a]))
    }

    fn bool_and(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        self.mul(a, b)
    }

    fn bool_or(&mut self, a: Timed<F>, b: Timed<F>) -> Result<Timed<F>> {
        Ok(self.product(a.value + b.value - a.value * b.value, a, b))
    }

    fn cmux(&mut self, cond: Timed<F>, truthy: Timed<F>, falsy: Timed<F>) -> Result<Timed<F>> {
        if cond.secret {
            let change = self.sub(truthy, falsy)?;
            let change = self.mul(cond, change)?;
            self.add(falsy, change)
        } else {
            Ok(if cond.value.is_one() { truthy } else { falsy })
        }
    }

    fn is_zero(&mut self, a: Timed<F>, allow_secret_inputs: bool) -> Result<bool> {
        if a.secret && !allow_secret_inputs {
            bail!("the circuit branches on a secret value");
        }
        self.joint("assert", a.value, &[a]);
        self.plain.is_zero(a.value, false)
    }

    fn is_shared(&mut self, a: &Timed<F>) -> Result<bool> {
        Ok(a.secret)
    }

    fn to_index(&mut self, a: Timed<F>) -> Result<usize> {
        self.plain.to_index(a.value)
    }

    fn open(&mut self, a: Timed<F>) -> Result<F> {
        Ok(a.value)
    }

    fn to_share(&mut self, a: Timed<F>) -> Result<F> {
        Ok(a.value)
    }

    fn public_one(&self) -> Timed<F> {
        F::one().into()
    }

    fn public_zero(&self) -> Timed<F> {
        F::from(0u64).into()
    }

    fn compare_vm_config(&mut self, _config: &VMConfig) -> Result<()> {
        Ok(())
    }

    fn num2bits(&mut self, a: Timed<F>, bits: usize) -> Result<Vec<Timed<F>>> {
        let out = self.joint("bits", a.value, &[a]);
        let bits = self.plain.num2bits(a.value, bits)?;
        Ok(bits
            .into_iter()
            .map(|bit| Timed { value: bit, ..out })
            .collect())
    }

    fn addbits(
        &mut self,
        _a: Vec<Timed<F>>,
        _b: Vec<Timed<F>>,
    ) -> Result<(Vec<Timed<F>>, Timed<F>)> {
        bail!("no measured cost for addbits")
    }

    fn log(&mut self, _a: Timed<F>, _allow_leaky_logs: bool) -> Result<String> {
        Ok("secret".to_string())
    }
}

/// Build the counting VM. The count is complete once the run has returned.
pub fn build<F: PrimeField>(
    parser: &CoCircomCompilerParsed<F>,
) -> (WitnessExtension<F, Depth<F>>, Rc<RefCell<Count>>) {
    let count = Rc::<RefCell<Count>>::default();
    let driver = Depth {
        plain: CircomPlainVmWitnessExtension::default(),
        count: count.clone(),
    };
    let mut signals = vec![Timed::from(F::from(0u64)); parser.amount_signals];
    signals[0] = F::one().into();
    let vm = WitnessExtension {
        driver,
        signal_to_witness: parser.signal_to_witness.clone(),
        main: parser.main.clone(),
        ctx: WitnessExtensionCtx::new(
            signals,
            parser
                .constant_table
                .iter()
                .map(|x| Timed::from(*x))
                .collect_vec(),
            parser.fun_decls.clone(),
            parser.templ_decls.clone(),
            parser.string_table.clone(),
            MpcAccelerator::from_config(MpcAcceleratorConfig::from_env()),
        ),
        main_inputs: parser.main_inputs,
        main_outputs: parser.main_outputs,
        main_input_list: parser.main_input_list.clone(),
        output_mapping: parser.output_mapping.clone(),
        config: VMConfig::default(),
    };
    (vm, count)
}
