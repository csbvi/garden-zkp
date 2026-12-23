//! The library's proof from a shared witness, checked before anyone sees it.

use std::io::BufRead;

use ark_bn254::{Bn254, Fr};
use circom_types::{
    groth16::{CircomGroth16Proof, ZKey},
    traits::CheckElement,
};
use co_circom_types::Rep3SharedWitness;
use co_groth16::{
    CircomReduction, ConstraintMatrices, Groth16, ProvingKey, Rep3CoGroth16, VerifyingKey,
};
use eyre::{Result, ensure, eyre};
use mpc_net::Network;

pub type Proof = CircomGroth16Proof<Bn254>;

pub struct Key {
    matrices: ConstraintMatrices<Fr>,
    key: ProvingKey<Bn254>,
}

impl Key {
    /// Read a proving key as snarkjs writes it. Its points are not checked, so
    /// it must come from the operator's own setup.
    pub fn read(file: impl BufRead + Send) -> Result<Self> {
        let (matrices, key) = ZKey::<Bn254>::from_reader(file, CheckElement::No)?.into();
        Ok(Self { matrices, key })
    }

    /// Prove together with the other operators. The proof enforces every
    /// `===` that the witness computation left out, so one that verifies also
    /// shows that the witness was right. An operator gets no other proof back.
    pub fn prove<N: Network>(
        &self,
        witness: Rep3SharedWitness<Fr>,
        nets: &[N; 2],
    ) -> Result<(Proof, Vec<Fr>)> {
        let public = witness.public_inputs[1..].to_vec();
        let (matrices, key) = (&self.matrices, &self.key);
        ensure!(
            public.len() + 1 == matrices.num_instance_variables
                && witness.witness.len() == matrices.num_witness_variables,
            "the proving key is for another circuit"
        );
        let proof = Rep3CoGroth16::<Bn254>::prove::<_, CircomReduction>(
            &nets[0], &nets[1], key, matrices, witness,
        )?;
        verify(&key.vk, &proof, &public)?;
        Ok((proof.into(), public))
    }

    pub fn verify(&self, proof: Proof, public: &[Fr]) -> Result<()> {
        verify(&self.key.vk, &proof.into(), public)
    }
}

fn verify(
    key: &VerifyingKey<Bn254>,
    proof: &co_groth16::Proof<Bn254>,
    public: &[Fr],
) -> Result<()> {
    Groth16::<Bn254>::verify(key, proof, public).map_err(|_| eyre!("the proof does not verify"))
}
