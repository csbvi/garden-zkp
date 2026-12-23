//! Read a circom circuit once and list its operations.
//!
//! This walks the circom compiler's own tree of instructions with constants
//! for public values and names for secret ones. The bytecode of the released
//! prover leaves out where the components of an array belong and the sizes of
//! their signals, so it gets some circuits wrong. The tree still has both.
//!
//! What is not supported is refused with the line of the circuit. Nothing is
//! approximated.

use std::{collections::HashMap, path::Path, str::FromStr};

use ark_bn254::Fr;
use ark_ff::{BigInteger, Field, One, PrimeField, Zero};
use circom_compiler::{
    circuit_design::template::TemplateCodeInfo,
    compiler_interface::{Circuit, CompilationFlags},
    intermediate_representation::ir_interface::{
        AccessType, AddressType, CallBucket, ComputeBucket, CreateCmpBucket, Instruction,
        InstructionList, LoadBucket, LocationRule, OperatorType, ReturnType, SizeOption,
        StoreBucket, ValueType,
    },
};
use circom_constraint_generation::BuildConfig;
use circom_program_structure::error_definition::Report;
use circom_type_analysis::check_types;
use eyre::{Result, bail, ensure, eyre};
use num_bigint::BigUint;

use crate::plan::{Check, Op, Operations, Value};

const VERSION: &str = "2.2.2";
const BITS: u32 = Fr::MODULUS_BIT_SIZE;

/// Run circom's front end as `circom --O2` does. The proving key must come from
/// the same level.
fn compile(file: &Path) -> Result<(Circuit, Vec<String>)> {
    let prime = circom_compiler::num_bigint::BigInt::from_bytes_be(
        circom_compiler::num_bigint::Sign::Plus,
        &Fr::MODULUS.to_bytes_be(),
    );
    let file = file.display().to_string();
    let (mut program, warnings) = circom_parser::run_parser(file, VERSION, vec![], &prime, false)
        .map_err(|(files, errors)| {
        Report::print_reports(&errors, &files);
        eyre!("circom could not parse the circuit")
    })?;
    Report::print_reports(&warnings, &program.file_library);
    match check_types::check_types(&mut program) {
        Ok(warnings) => Report::print_reports(&warnings, &program.file_library),
        Err(errors) => {
            Report::print_reports(&errors, &program.file_library);
            bail!("circom found a type error in the circuit");
        }
    }
    let public = program.public_inputs.clone();
    let config = BuildConfig {
        no_rounds: usize::MAX,
        flag_json_sub: false,
        json_substitutions: String::new(),
        flag_s: false,
        flag_f: false,
        flag_p: false,
        flag_verbose: false,
        flag_old_heuristics: false,
        inspect_constraints: false,
        prime: "bn128".to_string(),
    };
    let (_, program) = circom_constraint_generation::build_circuit(program, config)
        .map_err(|()| eyre!("circom could not build the circuit"))?;
    let flags = CompilationFlags {
        main_inputs_log: false,
        wat_flag: false,
        constraint_assert_disabled_flag: false,
        no_asm_flag: false,
    };
    Ok((Circuit::build(program, flags, VERSION), public))
}

fn number(x: Fr) -> BigUint {
    x.into()
}

fn negative(x: Fr) -> bool {
    x.into_bigint() > Fr::MODULUS_MINUS_ONE_DIV_TWO
}

/// circom orders the upper half of the field below zero.
fn order(x: Fr) -> (bool, BigUint) {
    (!negative(x), number(x))
}

/// circom shifts left within 254 bits, and right by a negative number.
fn shift(x: Fr, by: Fr) -> Fr {
    let size = |by: Fr| {
        if by < Fr::from(BITS) {
            number(by).iter_u32_digits().sum()
        } else {
            BITS
        }
    };
    if negative(by) {
        return (number(x) >> size(-by)).into();
    }
    let all = (BigUint::from(1u8) << BITS) - 1u8;
    ((number(x) << size(by)) & all).into()
}

/// A value during the walk.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Val {
    /// The same for everyone: a place in the constants
    Known(u32),
    /// The result of an operation on shares
    Secret(u32),
    /// A secret shifted right by some bits. Most often a few bits of it are
    /// taken next, and then the rest is never computed.
    Shifted(u32, u8),
}

/// The variables of one template or function call.
struct Frame {
    vars: Vec<Val>,
    /// The component whose signals are in reach. Functions have none.
    component: Option<usize>,
    /// For each open branch on a secret, what it overwrote
    undo: Vec<Vec<(Place, Option<Val>)>>,
    /// Zero or one: whether this code runs, if that is secret
    condition: Option<Val>,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Place {
    Var(usize),
    Signal(usize),
}

impl Place {
    fn after(self, by: usize) -> Self {
        match self {
            Place::Var(at) => Place::Var(at + by),
            Place::Signal(at) => Place::Signal(at + by),
        }
    }
}

struct Component {
    template: usize,
    /// First of its signals
    start: usize,
    missing_inputs: usize,
    children: Vec<Option<usize>>,
}

/// Whether a list of instructions reached its end or returned.
enum Flow {
    Next,
    Return(Vec<Val>),
}

struct Walk<'a> {
    circuit: &'a Circuit,
    templates: HashMap<&'a str, usize>,
    functions: HashMap<&'a str, usize>,
    /// Where the constants of the circuit are in `out.constants`
    table: Vec<u32>,
    known: HashMap<Fr, u32>,
    out: Operations,
    /// Operations whose result is zero or one
    boolean: Vec<bool>,
    bits: HashMap<(u32, u8, u8), u32>,
    inverses: HashMap<u32, u32>,
    zeros: HashMap<u32, u32>,
    /// Functions have no side effects, so a call on constants is made once.
    calls: HashMap<(usize, Vec<Val>), Vec<Val>>,
    signals: Vec<Option<Val>>,
    components: Vec<Component>,
    checks: bool,
}

/// The operations of a circuit. With `checks`, also its `===` and `assert`.
pub fn read(file: &Path, checks: bool) -> Result<Operations> {
    // Templates nest deeply, and a thread's default stack is small.
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn_scoped(scope, || {
                let (circuit, public) = compile(file)?;
                Walk::new(&circuit, checks)?.run(public)
            })?
            .join()
            .map_err(|_| eyre!("the circuit could not be read"))?
    })
}

impl<'a> Walk<'a> {
    fn new(circuit: &'a Circuit, checks: bool) -> Result<Self> {
        let templates = circuit.templates.iter().enumerate();
        let functions = circuit.functions.iter().enumerate();
        let mut walk = Self {
            circuit,
            templates: templates.map(|(i, x)| (x.header.as_str(), i)).collect(),
            functions: functions.map(|(i, x)| (x.header.as_str(), i)).collect(),
            table: vec![],
            known: HashMap::new(),
            out: Operations::default(),
            boolean: vec![],
            bits: HashMap::new(),
            inverses: HashMap::new(),
            zeros: HashMap::new(),
            calls: HashMap::new(),
            signals: vec![None; circuit.c_producer.total_number_of_signals],
            components: vec![],
            checks,
        };
        for word in circuit.c_producer.get_field_constant_list() {
            let value = Fr::from_str(word)
                .map_err(|()| eyre!("circom gave a constant that is no field element"))?;
            let at = walk.constant(value);
            walk.table.push(at);
        }
        Ok(walk)
    }

    fn run(mut self, public_inputs: Vec<String>) -> Result<Operations> {
        let c = &self.circuit.c_producer;
        self.signals[0] = Some(self.one());
        let mut inputs = c.main_input_list.clone();
        inputs.sort_by_key(|input| input.start);
        let mut public = c.number_of_main_outputs + 1;
        for input in &inputs {
            for at in input.start..input.start + input.size {
                self.signals[at] = Some(self.secret(Op::Input));
            }
            if public_inputs.contains(&input.name) {
                public += input.size;
            }
            self.out
                .inputs
                .push((input.name.clone(), u32::try_from(input.size)?));
        }
        self.out.public_inputs = public_inputs;
        let main = self.template(&c.main_header)?;
        let main = self.create(main, 1);
        self.run_component(main)?;

        for (at, signal) in c.witness_to_signal_list.iter().enumerate() {
            let value = self.signals[*signal].ok_or_else(|| {
                eyre!("the circuit never sets signal {signal}, which the proof uses")
            })?;
            let value = self.result(value);
            if at < public {
                &mut self.out.public
            } else {
                &mut self.out.witness
            }
            .push(value);
        }
        Ok(self.out)
    }

    fn template(&self, header: &str) -> Result<usize> {
        self.templates
            .get(header)
            .copied()
            .ok_or_else(|| eyre!("no template {header}"))
    }

    fn code(&self, component: usize) -> &'a TemplateCodeInfo {
        &self.circuit.templates[self.components[component].template]
    }

    fn create(&mut self, template: usize, start: usize) -> usize {
        let code = &self.circuit.templates[template];
        self.components.push(Component {
            template,
            start,
            missing_inputs: code.number_of_inputs,
            children: vec![None; code.number_of_components],
        });
        self.components.len() - 1
    }

    fn run_component(&mut self, component: usize) -> Result<()> {
        let code = self.code(component);
        let mut frame = Frame {
            vars: vec![self.zero(); code.var_stack_depth],
            component: Some(component),
            undo: vec![],
            condition: None,
        };
        match self.list(&code.body, &mut frame) {
            Ok(Flow::Next) => Ok(()),
            Ok(Flow::Return(_)) => bail!("template {} returns a value", code.name),
            Err(error) => Err(error.wrap_err(format!("in template {}", code.name))),
        }
    }

    // Operations. Each works on constants at once.

    fn constant(&mut self, value: Fr) -> u32 {
        let next = self.out.constants.len() as u32;
        *self.known.entry(value).or_insert_with(|| {
            self.out.constants.push(value);
            next
        })
    }

    fn known(&mut self, value: Fr) -> Val {
        Val::Known(self.constant(value))
    }

    fn zero(&mut self) -> Val {
        self.known(Fr::zero())
    }

    fn one(&mut self) -> Val {
        self.known(Fr::one())
    }

    fn get(&self, at: u32) -> Fr {
        self.out.constants[at as usize]
    }

    fn push(&mut self, op: Op) -> u32 {
        let boolean = |x: u32| self.boolean[x as usize];
        self.boolean.push(match op {
            Op::Bits(_, _, 1) | Op::IsZero(_) => true,
            Op::Mul(a, b) => boolean(a) && boolean(b),
            Op::SubFrom(c, a) => boolean(a) && self.get(c).is_one(),
            _ => false,
        });
        self.out.ops.push(op);
        self.out.ops.len() as u32 - 1
    }

    fn secret(&mut self, op: Op) -> Val {
        Val::Secret(self.push(op))
    }

    /// Part of a value's bits, as a number.
    fn part(&mut self, x: u32, from: u32, size: u32) -> Val {
        if from >= BITS || size == 0 {
            return self.zero();
        }
        let key = (x, from as u8, size.min(BITS - from) as u8);
        if let Some(at) = self.bits.get(&key) {
            return Val::Secret(*at);
        }
        let at = self.push(Op::Bits(key.0, key.1, key.2));
        self.bits.insert(key, at);
        Val::Secret(at)
    }

    /// Finish a pending shift.
    fn whole(&mut self, value: Val) -> Val {
        match value {
            Val::Shifted(x, by) => self.part(x, by as u32, BITS),
            value => value,
        }
    }

    /// The number of an operation with this value, for operations that have no
    /// form with a constant.
    fn shared(&mut self, value: Val) -> u32 {
        match self.whole(value) {
            Val::Known(c) => self.push(Op::Constant(c)),
            Val::Secret(x) | Val::Shifted(x, _) => x,
        }
    }

    fn result(&mut self, value: Val) -> Value {
        match self.whole(value) {
            Val::Known(c) => Value::Constant(c),
            Val::Secret(x) | Val::Shifted(x, _) => Value::Shared(x),
        }
    }

    fn add(&mut self, a: Val, b: Val) -> Val {
        match (self.whole(a), self.whole(b)) {
            (Val::Known(a), Val::Known(b)) => self.known(self.get(a) + self.get(b)),
            (Val::Known(c), x) | (x, Val::Known(c)) if self.get(c).is_zero() => x,
            (Val::Known(c), x) | (x, Val::Known(c)) => {
                let x = self.shared(x);
                self.secret(Op::AddConstant(x, c))
            }
            (a, b) => {
                let (a, b) = (self.shared(a), self.shared(b));
                self.secret(Op::Add(a, b))
            }
        }
    }

    fn sub(&mut self, a: Val, b: Val) -> Val {
        match (self.whole(a), self.whole(b)) {
            (x, Val::Known(c)) => {
                let minus = self.known(-self.get(c));
                self.add(x, minus)
            }
            (Val::Known(c), x) => {
                let x = self.shared(x);
                self.secret(Op::SubFrom(c, x))
            }
            (a, b) if a == b => self.zero(),
            (a, b) => {
                let (a, b) = (self.shared(a), self.shared(b));
                self.secret(Op::Sub(a, b))
            }
        }
    }

    fn mul(&mut self, a: Val, b: Val) -> Val {
        match (self.whole(a), self.whole(b)) {
            (Val::Known(a), Val::Known(b)) => self.known(self.get(a) * self.get(b)),
            (Val::Known(c), _) | (_, Val::Known(c)) if self.get(c).is_zero() => Val::Known(c),
            (Val::Known(c), x) | (x, Val::Known(c)) if self.get(c).is_one() => x,
            (Val::Known(c), x) | (x, Val::Known(c)) => {
                let x = self.shared(x);
                self.secret(Op::Scale(x, c))
            }
            (a, b) => {
                let (a, b) = (self.shared(a), self.shared(b));
                self.secret(Op::Mul(a, b))
            }
        }
    }

    /// Zero or one: whether the value is zero.
    fn is_zero(&mut self, value: Val) -> Val {
        let x = match self.whole(value) {
            Val::Known(c) => return self.known(Fr::from(self.get(c).is_zero())),
            value => self.shared(value),
        };
        if self.boolean[x as usize] {
            let one = self.one();
            return self.sub(one, Val::Secret(x));
        }
        if let Some(at) = self.zeros.get(&x) {
            return Val::Secret(*at);
        }
        let at = self.push(Op::IsZero(x));
        self.zeros.insert(x, at);
        Val::Secret(at)
    }

    /// Zero or one: circom takes every value but zero as true.
    fn truth(&mut self, value: Val) -> Val {
        match self.whole(value) {
            Val::Secret(x) if self.boolean[x as usize] => Val::Secret(x),
            value => {
                let zero = self.is_zero(value);
                self.is_zero(zero)
            }
        }
    }

    fn divide(&mut self, a: Val, b: Val, frame: &Frame) -> Result<Val> {
        let mut b = self.whole(b);
        if let Some(condition) = frame.condition {
            // The side of a branch that does not run may divide by zero. It
            // divides by one instead.
            let one = self.one();
            let change = self.sub(b, one);
            let change = self.mul(condition, change);
            b = self.add(one, change);
        }
        let inverse = match b {
            Val::Known(c) => {
                let inverse = self
                    .get(c)
                    .inverse()
                    .ok_or_else(|| eyre!("division by zero"))?;
                self.known(inverse)
            }
            b => {
                let x = self.shared(b);
                let at = match self.inverses.get(&x) {
                    Some(at) => *at,
                    None => self.push(Op::Invert(x)),
                };
                self.inverses.insert(x, at);
                Val::Secret(at)
            }
        };
        Ok(self.mul(a, inverse))
    }

    fn quotient(&mut self, a: Val, b: Val, frame: &Frame) -> Result<Val> {
        if let Val::Known(c) = b {
            ensure!(!self.get(c).is_zero(), "division by zero");
        }
        ensure!(
            frame.condition.is_none(),
            "an integer division on one side of a branch on a secret is not supported"
        );
        let (a, b) = (self.shared(a), self.shared(b));
        Ok(self.secret(Op::Divide(a, b)))
    }

    fn compute(&mut self, at: &'a ComputeBucket, frame: &Frame) -> Result<Val> {
        if let OperatorType::Eq(size) = &at.op {
            let size = self.size(size, None)?;
            let mut equal = self.one();
            for difference in self.differences(at, size, frame)? {
                let zero = self.is_zero(difference);
                equal = self.mul(equal, zero);
            }
            return Ok(equal);
        }
        match &at.stack[..] {
            [a] => {
                let a = self.value(a, frame)?;
                match at.op {
                    OperatorType::PrefixSub => {
                        let zero = self.zero();
                        Ok(self.sub(zero, a))
                    }
                    OperatorType::BoolNot => Ok(self.is_zero(a)),
                    OperatorType::Complement => match a {
                        Val::Known(a) => {
                            let flipped =
                                number(self.get(a)) ^ ((BigUint::from(1u8) << BITS) - 1u8);
                            Ok(self.known(flipped.into()))
                        }
                        _ => bail!("a complement of a secret value is not supported"),
                    },
                    _ => bail!("this operator on one value is not supported"),
                }
            }
            [a, b] => match (self.value(a, frame)?, self.value(b, frame)?) {
                (Val::Known(a), Val::Known(b)) => self.compute_known(&at.op, a, b),
                (a, b) => self.compute_secret(&at.op, a, b, frame),
            },
            _ => bail!("an operator with an unexpected number of operands"),
        }
    }

    fn compute_known(&mut self, op: &OperatorType, a: u32, b: u32) -> Result<Val> {
        use OperatorType::*;
        let (a, b) = (self.get(a), self.get(b));
        ensure!(
            !(matches!(op, Div | IntDiv | Mod) && b.is_zero()),
            "division by zero"
        );
        let value = match op {
            Mul => a * b,
            Div => a / b,
            Add => a + b,
            Sub => a - b,
            Pow => a.pow(b.into_bigint()),
            IntDiv => (number(a) / number(b)).into(),
            Mod => (number(a) % number(b)).into(),
            ShiftL => shift(a, b),
            ShiftR => shift(a, -b),
            LesserEq => Fr::from(order(a) <= order(b)),
            GreaterEq => Fr::from(order(a) >= order(b)),
            Lesser => Fr::from(order(a) < order(b)),
            Greater => Fr::from(order(a) > order(b)),
            NotEq => Fr::from(a != b),
            BoolOr => Fr::from(!a.is_zero() || !b.is_zero()),
            BoolAnd => Fr::from(!a.is_zero() && !b.is_zero()),
            BitOr => (number(a) | number(b)).into(),
            BitAnd => (number(a) & number(b)).into(),
            BitXor => (number(a) ^ number(b)).into(),
            _ => bail!("this operator is not supported"),
        };
        Ok(self.known(value))
    }

    /// At least one operand is secret.
    fn compute_secret(&mut self, op: &OperatorType, a: Val, b: Val, frame: &Frame) -> Result<Val> {
        Ok(match (op, a, b) {
            (OperatorType::Mul, a, b) => self.mul(a, b),
            (OperatorType::Add, a, b) => self.add(a, b),
            (OperatorType::Sub, a, b) => self.sub(a, b),
            (OperatorType::Div, a, b) => self.divide(a, b, frame)?,
            (OperatorType::IntDiv, a, b) => self.quotient(a, b, frame)?,
            (OperatorType::Mod, a, b) => {
                let quotient = self.quotient(a, b, frame)?;
                let product = self.mul(quotient, b);
                self.sub(a, product)
            }
            (OperatorType::NotEq, a, b) => {
                let difference = self.sub(a, b);
                let equal = self.is_zero(difference);
                self.is_zero(equal)
            }
            (OperatorType::BoolAnd, a, b) => {
                let (a, b) = (self.truth(a), self.truth(b));
                self.mul(a, b)
            }
            (OperatorType::BoolOr, a, b) => {
                let (a, b) = (self.is_zero(a), self.is_zero(b));
                let neither = self.mul(a, b);
                self.is_zero(neither)
            }
            (OperatorType::Pow, a, Val::Known(k)) => {
                let k = self.get(k).into_bigint();
                let mut power = self.one();
                for bit in (0..k.num_bits() as usize).rev() {
                    power = self.mul(power, power);
                    if k.get_bit(bit) {
                        power = self.mul(power, a);
                    }
                }
                power
            }
            (OperatorType::ShiftR, a, Val::Known(k)) => {
                let k = self.get(k).into_bigint();
                // circom reads such a number as negative and shifts left.
                ensure!(
                    k <= Fr::MODULUS_MINUS_ONE_DIV_TWO,
                    "a shift of a secret value by a negative number is not supported"
                );
                let k = if k.num_bits() > 8 {
                    BITS
                } else {
                    k.0[0] as u32
                };
                let (x, by) = match a {
                    Val::Shifted(x, by) => (x, by as u32),
                    a => (self.shared(a), 0),
                };
                if by + k >= BITS {
                    self.zero()
                } else {
                    Val::Shifted(x, (by + k) as u8)
                }
            }
            (OperatorType::BitAnd, Val::Known(mask), a)
            | (OperatorType::BitAnd, a, Val::Known(mask)) => {
                let (x, by) = match a {
                    Val::Shifted(x, by) => (x, by as u32),
                    a => (self.shared(a), 0),
                };
                // One part for each run of ones in the mask.
                let mask = self.get(mask).into_bigint();
                let ones = |bit: u32| mask.get_bit(bit as usize);
                let mut sum = self.zero();
                let mut from = 0;
                while from < BITS {
                    let size = (from..BITS).take_while(|bit| ones(*bit)).count() as u32;
                    if size > 0 {
                        let part = self.part(x, by + from, size);
                        let weight = self.known(Fr::from(2u64).pow([from as u64]));
                        let part = self.mul(part, weight);
                        sum = self.add(sum, part);
                    }
                    from += size + 1;
                }
                sum
            }
            _ => bail!("this operator on secret values is not supported"),
        })
    }

    /// The operands of an equality, subtracted value by value.
    fn differences(
        &mut self,
        at: &'a ComputeBucket,
        size: usize,
        frame: &Frame,
    ) -> Result<Vec<Val>> {
        let [a, b] = &at.stack[..] else {
            bail!("an equality with an unexpected number of operands")
        };
        let (a, b) = (self.values(a, size, frame)?, self.values(b, size, frame)?);
        Ok(a.into_iter().zip(b).map(|(a, b)| self.sub(a, b)).collect())
    }

    // Places.

    /// Some sizes depend on the template of the component they belong to.
    fn size(&self, size: &SizeOption, component: Option<usize>) -> Result<usize> {
        match size {
            SizeOption::Single(size) => Ok(*size),
            SizeOption::Multiple(sizes) => {
                let template = component.map(|x| self.code(x).id);
                let size = sizes.iter().find(|(id, _)| Some(*id) == template);
                size.map(|x| x.1)
                    .ok_or_else(|| eyre!("a value whose size is not known"))
            }
        }
    }

    fn index(&mut self, at: &'a Instruction, frame: &Frame) -> Result<usize> {
        match at {
            Instruction::Value(value) if value.parse_as == ValueType::U32 => Ok(value.value),
            Instruction::Compute(compute) => match (&compute.op, &compute.stack[..]) {
                (OperatorType::AddAddress, [a, b]) => {
                    Ok(self.index(a, frame)? + self.index(b, frame)?)
                }
                (OperatorType::MulAddress, [a, b]) => {
                    Ok(self.index(a, frame)? * self.index(b, frame)?)
                }
                (OperatorType::ToAddress, [a]) => match self.value(a, frame)? {
                    Val::Known(c) => {
                        let index = self.get(c).into_bigint();
                        ensure!(index.num_bits() <= 32, "an index is out of range");
                        Ok(index.0[0] as usize)
                    }
                    _ => bail!("an index depends on a secret value"),
                },
                _ => bail!("an unexpected index"),
            },
            _ => bail!("an unexpected index"),
        }
    }

    /// The component that an instruction reads from or writes to, if that is
    /// not the running one.
    fn child(&mut self, address: &'a AddressType, frame: &Frame) -> Result<Option<usize>> {
        match address {
            AddressType::SubcmpSignal { cmp_address, .. } => {
                self.child_at(cmp_address, frame).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn child_at(&mut self, address: &'a Instruction, frame: &Frame) -> Result<usize> {
        let at = self.index(address, frame)?;
        let parent = frame
            .component
            .ok_or_else(|| eyre!("a function uses a component"))?;
        let child = self.components[parent].children.get(at).copied().flatten();
        child.ok_or_else(|| eyre!("a component is used before it is created"))
    }

    fn place(
        &mut self,
        kind: &AddressType,
        rule: &'a LocationRule,
        child: Option<usize>,
        frame: &Frame,
    ) -> Result<Place> {
        let offset = match rule {
            LocationRule::Indexed { location, .. } => self.index(location, frame)?,
            LocationRule::Mapped {
                signal_code,
                indexes,
            } => {
                let template = self
                    .code(child.ok_or_else(|| eyre!("an unexpected place"))?)
                    .id;
                let signals = self.circuit.c_producer.io_map.get(&template);
                let signal = signals
                    .and_then(|signals| signals.iter().find(|x| x.code == *signal_code))
                    .ok_or_else(|| eyre!("a signal whose place is not known"))?;
                match &indexes[..] {
                    [] => signal.offset,
                    [AccessType::Indexed(access)] => {
                        self.offset(&access.indexes, &signal.lengths, frame)? * signal.size
                            + signal.offset
                    }
                    _ => bail!("a bus in an array of different components is not supported"),
                }
            }
        };
        if let AddressType::Variable = kind {
            return Ok(Place::Var(offset));
        }
        let owner = child
            .or(frame.component)
            .ok_or_else(|| eyre!("a function uses a signal"))?;
        Ok(Place::Signal(self.components[owner].start + offset))
    }

    /// The place in an array. Indexes that are not given count as zero.
    fn offset(
        &mut self,
        indexes: &'a [Box<Instruction>],
        lengths: &[usize],
        frame: &Frame,
    ) -> Result<usize> {
        ensure!(indexes.len() <= lengths.len(), "too many indexes");
        let mut offset = 0;
        for (i, length) in lengths.iter().enumerate() {
            offset *= length;
            if let Some(index) = indexes.get(i) {
                let index = self.index(index, frame)?;
                ensure!(index < *length, "an index is out of range");
                offset += index;
            }
        }
        Ok(offset)
    }

    fn load(&mut self, at: &'a LoadBucket, size: Option<usize>, frame: &Frame) -> Result<Vec<Val>> {
        let child = self.child(&at.address_type, frame)?;
        let own = self.size(&at.context.size, child)?;
        let size = size.map_or(own, |size| size.min(own));
        match self.place(&at.address_type, &at.src, child, frame)? {
            Place::Var(first) => {
                let vars = frame.vars.get(first..first + size);
                Ok(vars
                    .ok_or_else(|| eyre!("a variable is out of range"))?
                    .to_vec())
            }
            Place::Signal(first) => {
                let signals = self.signals.get(first..first + size);
                let signals = signals.ok_or_else(|| eyre!("a signal is out of range"))?;
                let values: Option<Vec<Val>> = signals.iter().copied().collect();
                values.ok_or_else(|| eyre!("a signal is used before it is set"))
            }
        }
    }

    fn value(&mut self, at: &'a Instruction, frame: &Frame) -> Result<Val> {
        match at {
            Instruction::Value(value) if value.parse_as == ValueType::BigInt => {
                Ok(Val::Known(self.table[value.value]))
            }
            Instruction::Compute(compute) => self.compute(compute, frame),
            Instruction::Load(load) => match self.load(load, None, frame)?[..] {
                [value] => Ok(value),
                _ => bail!("an array where one value belongs"),
            },
            _ => bail!("an unexpected expression"),
        }
    }

    fn values(&mut self, at: &'a Instruction, size: usize, frame: &Frame) -> Result<Vec<Val>> {
        let values = match at {
            Instruction::Load(load) => self.load(load, Some(size), frame)?,
            Instruction::Value(value) if value.parse_as == ValueType::BigInt => {
                let table = self.table.get(value.value..value.value + size);
                let table = table.ok_or_else(|| eyre!("a constant is out of range"))?;
                table.iter().map(|c| Val::Known(*c)).collect()
            }
            _ if size == 1 => vec![self.value(at, frame)?],
            _ => bail!("an unexpected array"),
        };
        ensure!(values.len() == size, "an array has an unexpected size");
        Ok(values)
    }

    // Instructions.

    fn list(&mut self, list: &'a InstructionList, frame: &mut Frame) -> Result<Flow> {
        for at in list {
            if let Flow::Return(values) = self.step(at, frame)? {
                return Ok(Flow::Return(values));
            }
        }
        Ok(Flow::Next)
    }

    fn step(&mut self, at: &'a Instruction, frame: &mut Frame) -> Result<Flow> {
        let line = match at {
            Instruction::Store(x) => x.line,
            Instruction::Call(x) => x.line,
            Instruction::Return(x) => x.line,
            Instruction::Assert(x) => x.line,
            Instruction::CreateCmp(x) => x.line,
            Instruction::Loop(x) => x.line,
            Instruction::Branch(x) => x.line,
            _ => 0,
        };
        self.instruction(at, frame).map_err(|error| {
            // Only the innermost instruction names its line.
            if error.chain().any(|x| x.to_string().starts_with("line ")) {
                error
            } else {
                error.wrap_err(format!("line {line}"))
            }
        })
    }

    fn instruction(&mut self, at: &'a Instruction, frame: &mut Frame) -> Result<Flow> {
        match at {
            Instruction::Store(store) => self.store(store, frame)?,
            Instruction::Call(call) => self.call(call, frame)?,
            Instruction::CreateCmp(create) => self.create_children(create, frame)?,
            Instruction::Loop(at) => loop {
                match self.value(&at.continue_condition, frame)? {
                    Val::Known(c) if self.get(c).is_zero() => break,
                    Val::Known(_) => {}
                    _ => bail!("the end of a loop depends on a secret value"),
                }
                if let Flow::Return(values) = self.list(&at.body, frame)? {
                    return Ok(Flow::Return(values));
                }
            },
            Instruction::Branch(branch) => {
                let (then, other) = (&branch.if_branch, &branch.else_branch);
                match self.value(&branch.cond, frame)? {
                    Val::Known(c) => {
                        return self.list(if self.get(c).is_zero() { other } else { then }, frame);
                    }
                    condition => {
                        let condition = self.truth(condition);
                        self.both(condition, then, other, frame)?;
                    }
                }
            }
            Instruction::Return(at) => {
                ensure!(
                    frame.condition.is_none(),
                    "a return that depends on a secret value is not supported"
                );
                return Ok(Flow::Return(self.values(&at.value, at.with_size, frame)?));
            }
            Instruction::Assert(at) => self.assert(&at.evaluate, at.line, frame)?,
            Instruction::Log(_) => {}
            _ => bail!("an unexpected instruction"),
        }
        Ok(Flow::Next)
    }

    /// Run both sides of a branch and choose between what they wrote.
    fn both(
        &mut self,
        condition: Val,
        then: &'a InstructionList,
        other: &'a InstructionList,
        frame: &mut Frame,
    ) -> Result<()> {
        let one = self.one();
        let otherwise = self.sub(one, condition);
        let outer = frame.condition;
        let mut wrote: Vec<HashMap<Place, Option<Val>>> = vec![];
        for (side, runs) in [(then, condition), (other, otherwise)] {
            frame.condition = Some(match outer {
                Some(outer) => self.mul(outer, runs),
                None => runs,
            });
            frame.undo.push(vec![]);
            self.list(side, frame)?;
            let undo = frame.undo.pop().expect("this branch");
            wrote.push(undo.iter().map(|(x, _)| (*x, self.at(*x, frame))).collect());
            for (place, old) in undo.into_iter().rev() {
                self.put(place, old, frame);
            }
        }
        frame.condition = outer;
        let mut places: Vec<Place> = wrote.iter().flat_map(|x| x.keys().copied()).collect();
        // A fixed order, so that everyone who makes a plan gets the same one.
        places.sort();
        places.dedup();
        let zero = self.zero();
        for place in places {
            let old = self.at(place, frame);
            let [a, b] = [0, 1].map(|side: usize| {
                wrote[side]
                    .get(&place)
                    .copied()
                    .unwrap_or(old)
                    .unwrap_or(zero)
            });
            let change = self.sub(a, b);
            let change = self.mul(condition, change);
            let value = self.add(b, change);
            self.write(place, value, frame)?;
        }
        Ok(())
    }

    fn at(&self, place: Place, frame: &Frame) -> Option<Val> {
        match place {
            Place::Var(at) => Some(frame.vars[at]),
            Place::Signal(at) => self.signals[at],
        }
    }

    fn put(&mut self, place: Place, value: Option<Val>, frame: &mut Frame) {
        match place {
            Place::Var(at) => frame.vars[at] = value.expect("variables have a value"),
            Place::Signal(at) => self.signals[at] = value,
        }
    }

    fn write(&mut self, place: Place, value: Val, frame: &mut Frame) -> Result<()> {
        match place {
            Place::Var(at) => ensure!(at < frame.vars.len(), "a variable is out of range"),
            Place::Signal(at) => {
                ensure!(at < self.signals.len(), "a signal is out of range");
                // Two components in one place would show here.
                ensure!(self.signals[at].is_none(), "a signal is set twice");
            }
        }
        let old = self.at(place, frame);
        if let Some(undo) = frame.undo.last_mut() {
            undo.push((place, old));
        }
        self.put(place, Some(value), frame);
        Ok(())
    }

    /// Write values from a place on, and run a component that now has all its
    /// inputs.
    fn write_all(
        &mut self,
        first: Place,
        values: Vec<Val>,
        child: Option<usize>,
        frame: &mut Frame,
    ) -> Result<()> {
        ensure!(
            child.is_none() || frame.condition.is_none(),
            "an input that depends on a branch on a secret is not supported"
        );
        let size = values.len();
        for (i, value) in values.into_iter().enumerate() {
            self.write(first.after(i), value, frame)?;
        }
        if let Some(child) = child.filter(|_| size > 0) {
            let missing = &mut self.components[child].missing_inputs;
            ensure!(size <= *missing, "a component gets too many inputs");
            *missing -= size;
            if *missing == 0 {
                self.run_component(child)?;
            }
        }
        Ok(())
    }

    fn store(&mut self, at: &'a StoreBucket, frame: &mut Frame) -> Result<()> {
        let child = self.child(&at.dest_address_type, frame)?;
        let source = match &at.src_address_type {
            Some(address) => Some(self.child_at(address, frame)?),
            None => None,
        };
        let size = self.size(&at.context.size, child)?;
        let size = size.min(self.size(&at.src_context.size, source)?);
        if size == 0 {
            return Ok(());
        }
        let place = self.place(&at.dest_address_type, &at.dest, child, frame)?;
        let values = self.values(&at.src, size, frame)?;
        self.write_all(place, values, child, frame)
    }

    fn call(&mut self, at: &'a CallBucket, frame: &mut Frame) -> Result<()> {
        let mut arguments = vec![];
        for (argument, kind) in at.arguments.iter().zip(&at.argument_types) {
            let size = self.size(&kind.size, None)?;
            arguments.extend(self.values(argument, size, frame)?);
        }
        let symbol = at.symbol.as_str();
        let function = self.functions.get(symbol).copied();
        let function = function.ok_or_else(|| eyre!("no function {symbol}"))?;
        let known = arguments.iter().all(|x| matches!(x, Val::Known(_)));
        ensure!(
            known || frame.condition.is_none(),
            "a call on one side of a branch on a secret is not supported"
        );
        let key = (function, arguments);
        let mut values = match self.calls.get(&key) {
            Some(values) => values.clone(),
            None => {
                let code = &self.circuit.functions[function];
                let mut vars = key.1.clone();
                vars.resize(code.max_number_of_vars.max(vars.len()), self.zero());
                let mut inner = Frame {
                    vars,
                    component: None,
                    undo: vec![],
                    condition: None,
                };
                let Flow::Return(values) = self
                    .list(&code.body, &mut inner)
                    .map_err(|error| error.wrap_err(format!("in function {}", code.name)))?
                else {
                    bail!("function {} returns nothing", code.name);
                };
                if known {
                    self.calls.insert(key, values.clone());
                }
                values
            }
        };
        let ReturnType::Final(to) = &at.return_info else {
            bail!("a call inside an expression is not supported");
        };
        let child = self.child(&to.dest_address_type, frame)?;
        values.truncate(self.size(&to.context.size, child)?);
        let place = self.place(&to.dest_address_type, &to.dest, child, frame)?;
        self.write_all(place, values, child, frame)
    }

    fn create_children(&mut self, at: &'a CreateCmpBucket, frame: &Frame) -> Result<()> {
        let parent = frame
            .component
            .ok_or_else(|| eyre!("a function creates a component"))?;
        ensure!(
            frame.condition.is_none(),
            "a component depends on a secret value"
        );
        let first = self.index(&at.sub_cmp_id, frame)?;
        let template = self.template(&at.symbol)?;
        let mut start = self.components[parent].start + at.signal_offset;
        // Signals are set aside only for the places that are used.
        let full = at.defined_positions.len() == at.number_of_cmp;
        for (i, (position, _)) in at.defined_positions.iter().enumerate() {
            let child = self.create(template, start);
            let place = first + if full { i } else { *position };
            let place = self.components[parent].children.get_mut(place);
            let place = place.ok_or_else(|| eyre!("a component is out of range"))?;
            ensure!(place.is_none(), "a component is created twice");
            *place = Some(child);
            start += at.signal_offset_jump;
            if self.components[child].missing_inputs == 0 {
                self.run_component(child)?;
            }
        }
        Ok(())
    }

    /// The proof enforces every `===`, so without `checks` a condition on
    /// secret values is left out. What only a condition needs is dropped later.
    fn assert(&mut self, at: &'a Instruction, line: usize, frame: &Frame) -> Result<()> {
        let conditions = match at {
            Instruction::Compute(compute) if matches!(compute.op, OperatorType::Eq(_)) => {
                let OperatorType::Eq(size) = &compute.op else {
                    unreachable!("matched above")
                };
                let size = self.size(size, None)?;
                self.differences(compute, size, frame).map(|x| (x, true))
            }
            _ => self.value(at, frame).map(|x| (vec![x], false)),
        };
        let (values, expected) = match conditions {
            Ok(conditions) => conditions,
            // An `assert` may use an operator that has no form on shares.
            Err(_) if !self.checks => return Ok(()),
            Err(error) => return Err(error),
        };
        for value in values {
            if let Val::Known(c) = value {
                // The side of a branch on a secret may not run at all.
                let holds = self.get(c).is_zero() == expected || frame.condition.is_some();
                ensure!(holds, "a condition of the circuit never holds");
            } else if self.checks {
                ensure!(
                    frame.condition.is_none(),
                    "a condition depends on a branch on a secret"
                );
                let value = self.is_zero(value);
                let value = self.result(value);
                self.out.checks.push(Check {
                    value,
                    expected,
                    line: line as u32,
                });
            }
        }
        Ok(())
    }
}
