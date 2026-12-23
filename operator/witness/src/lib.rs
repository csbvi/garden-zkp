//! Joint witness computation for three operators.
//!
//! The order of work in a circuit never depends on a secret value. `circuit`
//! reads a circuit once and lists its operations, `plan` puts independent
//! operations into the same step, and `run` lets three operators carry out the
//! steps, with one exchange of messages for everything in a step.

pub mod batch;
pub mod check;
#[cfg(feature = "planner")]
pub mod circuit;
pub mod plan;
pub mod proof;
pub mod run;
pub mod wire;
