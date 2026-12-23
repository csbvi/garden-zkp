use anyhow::{bail, Result};
use daily::network::Network;
use daily::program::{Next, Program};
use std::path::Path;
use std::time::Duration;

const USAGE: &str = "\
daily network FOLDER BUILT SETTINGS [PORT]   start a local network and deploy the vault
daily run FOLDER                             run the vault until stopped
daily time FOLDER SECONDS                    move the network's clock forward
daily stop FOLDER                            stop the network";

fn run(folder: &Path) -> Result<()> {
    let mut program = Program::open(folder)?;
    let mut told = 0;
    loop {
        match program.step() {
            Ok(Next::Did(did)) => println!("{did}"),
            Ok(Next::Wait(until)) => {
                if told != until {
                    println!("nothing is due before {until}");
                    told = until;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            // Whatever failed is still due, so the next step tries it again.
            Err(e) => {
                eprintln!("{e:#}");
                std::thread::sleep(Duration::from_secs(10));
            }
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["network", folder, built, settings, ref port @ ..] => {
            let port = port.first().unwrap_or(&"5050").parse()?;
            let [folder, built, settings] = [folder, built, settings].map(Path::new);
            let network = Network::start(folder, built, settings, "daily", port)?;
            println!("vault {:#x} at {}", network.place.vault, network.place.rpc);
        }
        ["run", folder] => run(Path::new(folder))?,
        ["time", folder, seconds] => {
            let network = Network::open(Path::new(folder))?;
            network.move_to(network.place.chain()?.now()? + seconds.parse::<u64>()?)?;
        }
        ["stop", folder] => Network::open(Path::new(folder))?.stop()?,
        _ => bail!("{USAGE}"),
    }
    Ok(())
}
