//! Compare three shares with ordinary circom's witness, value by value. For a
//! measurement with synthetic inputs, see `day.py`.
//!
//! `compare day.wtns witness0 witness1 witness2`

use std::{env::args_os, ffi::OsString, fs::File, io::BufReader};

use ark_bn254::Fr;
use circom_types::Witness;
use eyre::{Result, bail};
use witness::check::compare;

fn open(path: &OsString) -> Result<BufReader<File>> {
    Ok(BufReader::new(File::open(path)?))
}

fn main() -> Result<()> {
    let files: Vec<OsString> = args_os().skip(1).collect();
    let [wtns, shares @ ..] = &files[..] else {
        bail!("name the witness and three shares")
    };
    let expected = Witness::<Fr>::from_reader(open(wtns)?)?.values;
    let read = |path| Ok(bincode::deserialize_from(open(path)?)?);
    let shares = shares.iter().map(read).collect::<Result<Vec<_>>>()?;
    println!("{}", compare(&shares, &expected)?);
    Ok(())
}
