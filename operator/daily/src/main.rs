use anyhow::{bail, Context, Result};
use daily::network::Network;
use daily::program::{Next, Program};
use daily::release::{classes, settings, Deployment, Release};
use std::path::Path;
use std::time::Duration;
use vault_kit::files;

const USAGE: &str = "\
daily network FOLDER BUILT SETTINGS [PORT]    start a local network and deploy a vault
daily copy FOLDER BUILT SETTINGS [PORT]       the same on a local copy of Sepolia, with short days
daily release BUILT SETTINGS                  print what a deployment to Sepolia would contain
daily deploy FOLDER BUILT RELEASE PAYER       deploy that release to Sepolia
daily check DEPLOYMENT                        compare a deployed vault with its deployment.json
daily run FOLDER                              run the vault until stopped
daily time FOLDER SECONDS                     move a local network's clock forward
daily stop FOLDER                             stop a local network";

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

fn deployed(network: Network) -> Result<()> {
    network.deployment.check()?;
    let place = &network.deployment.place;
    println!("vault {:#x} at {}", place.vault, place.rpc);
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args[..] {
        [how @ ("network" | "copy"), folder, built, given, ref port @ ..] => {
            let port = port.first().unwrap_or(&"5050").parse()?;
            let [folder, built, given] = [folder, built, given].map(Path::new);
            let copy = how == "copy";
            let settings = settings(given, if copy { "short" } else { "daily" })?;
            deployed(Network::start(folder, built, &settings, port, copy)?)?;
        }
        ["release", built, given] => {
            let settings = settings(Path::new(given), "short")?;
            let release = Release::new(&settings, &classes(Path::new(built), &settings, false)?)?;
            println!("{}", serde_json::to_string_pretty(&release)?);
        }
        ["deploy", folder, built, release, payer] => {
            let release: Release = files::read(Path::new(release))?.context("no release")?;
            let payer = files::read(Path::new(payer))?.context("no payer")?;
            let [folder, built] = [folder, built].map(Path::new);
            deployed(Network::sepolia(folder, built, &release, payer)?)?;
        }
        ["check", file] => {
            let deployment: Deployment = files::read(Path::new(file))?.context("no deployment")?;
            deployment.check()?;
            println!("the network holds this deployment");
        }
        ["run", folder] => run(Path::new(folder))?,
        ["time", folder, seconds] => {
            let network = Network::open(Path::new(folder))?;
            let now = network.deployment.place.chain()?.now()?;
            network.move_to(now + seconds.parse::<u64>()?)?;
        }
        ["stop", folder] => Network::open(Path::new(folder))?.stop()?,
        _ => bail!("{USAGE}"),
    }
    Ok(())
}
