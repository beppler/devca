// Command line interface: init and issue subcommands.
mod ca;
mod pemfile;

use std::net::IpAddr;
use std::path::Path;
use std::process;

use ca::filename::file_safe_name;
use ca::{
    Authority, Curve, Network, issue_certificate_authority, issue_code_signing, issue_server,
    new_certificate_authority,
};
use clap::{Args, CommandFactory, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "devca",
    version,
    about = "Manages Certificate Authorities and Certificates for development.",
    after_help = "For more information visit https://github.com/beppler/devca"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Initialize Certificate Authority
    Init(InitArgs),
    /// Issue Certificates
    Issue(IssueArgs),
}

#[derive(Args)]
struct InitArgs {
    /// Certificate authority name
    name: Option<String>,
    /// Allow overwrite of the authority certificate
    #[arg(short, long)]
    force: bool,
    /// Elliptic curve for the authority key (p256, p384 or p521)
    #[arg(short, long, default_value = "p384")]
    curve: String,
    /// Allowed domains for the authority
    #[arg(short = 'd', long = "domain")]
    domains: Vec<String>,
    /// Allowed networks for the authority
    #[arg(short = 'n', long = "network")]
    networks: Vec<String>,
}

#[derive(Parser)]
struct IssueArgs {
    #[command(subcommand)]
    command: Option<IssueCommand>,
}

#[derive(Subcommand)]
enum IssueCommand {
    /// Issue Subordinate Certificate Authority
    Ca(CaArgs),
    /// Issue Server Certificate
    Server(ServerArgs),
    /// Issue Code Signing Certificate
    #[command(name = "codesign")]
    CodeSign(CodeSignArgs),
}

#[derive(Args)]
struct CaArgs {
    /// Subordinate certificate authority name
    name: Option<String>,
    /// Allowed domains for the authority
    #[arg(short = 'd', long = "domain")]
    domains: Vec<String>,
    /// Allowed networks for the authority
    #[arg(short = 'n', long = "network")]
    networks: Vec<String>,
}

#[derive(Args)]
struct ServerArgs {
    /// Server host names
    host_names: Vec<String>,
    /// Server IP addresses
    #[arg(short = 'i', long = "ip")]
    ip_addresses: Vec<String>,
}

#[derive(Args)]
struct CodeSignArgs {
    /// Common name of the certificate subject
    name: Option<String>,
    /// Two-letter country code
    #[arg(short, long)]
    country: Option<String>,
    /// Organization name
    #[arg(short = 'o', long = "organization")]
    organization: Option<String>,
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        // go-arg's MustParse never fails on a missing subcommand, so the Go
        // binary printed help and exited with 255; mirror that.
        None => {
            Cli::command().print_help().ok();
            process::exit(255);
        }
        Some(Command::Init(args)) => init(args),
        Some(Command::Issue(args)) => match args.command {
            None => {
                IssueArgs::command().print_help().ok();
                process::exit(255);
            }
            Some(IssueCommand::Ca(args)) => issue_ca(args),
            Some(IssueCommand::Server(args)) => issue_server_certificate(args),
            Some(IssueCommand::CodeSign(args)) => issue_codesign(args),
        },
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        process::exit(2);
    }
}

fn init(args: InitArgs) -> Result<(), String> {
    if !args.force && Path::new("ca.crt").exists() {
        return Err("certificate authority already exist".to_string());
    }

    let ca_name = match args.name {
        Some(name) if !name.is_empty() => name,
        _ => {
            let hostname = std::env::var("HOSTNAME")
                .ok()
                .filter(|h| !h.is_empty())
                .or_else(|| hostname::get().ok()?.into_string().ok());
            match hostname {
                Some(hostname) => format!("{} Development CA", title_case(&hostname)),
                None => "Local Development CA".to_string(),
            }
        }
    };

    let curve = Curve::parse(&args.curve)?;

    let networks = parse_networks(&args.networks)?;

    new_certificate_authority(&ca_name, curve, &args.domains, &networks)
        .map_err(|e| format!("could not create CA certificate: {e}"))
        .and_then(|issued| {
            pemfile::save(issued.cert.der(), "ca.crt", &issued.key, "ca.key")
                .map_err(|e| format!("could not save CA certificate: {e}"))
        })
}

fn issue_ca(args: CaArgs) -> Result<(), String> {
    let Some(name) = args.name else {
        return Err("NAME is required".to_string());
    };

    let (ca_der, ca_key) = load_signer()?;

    let networks = parse_networks(&args.networks)?;

    let ca = Authority::parse(&ca_der, ca_key)
        .map_err(|e| format!("could not load signer certificate: {e}"))?;
    let issued = issue_certificate_authority(&ca, &name, &args.domains, &networks)
        .map_err(|e| format!("could not sign certificate authority: {e}"))?;

    save_issued(
        &issued,
        "ca",
        "could not save certificate authority certificate",
    )
}

fn issue_server_certificate(args: ServerArgs) -> Result<(), String> {
    if args.host_names.is_empty() {
        return Err("HOSTNAME is required".to_string());
    }

    let (ca_der, ca_key) = load_signer()?;

    let mut ip_addresses = Vec::new();
    for ip_address in &args.ip_addresses {
        let parsed: IpAddr = ip_address
            .parse()
            .map_err(|_| format!("invalid IP address: {ip_address}"))?;
        ip_addresses.push(parsed);
    }

    let ca = Authority::parse(&ca_der, ca_key)
        .map_err(|e| format!("could not load signer certificate: {e}"))?;
    let issued = issue_server(&ca, &args.host_names, &ip_addresses)
        .map_err(|e| format!("could not sign server certificate: {e}"))?;

    save_issued(&issued, "server", "could not save server certificate")
}

fn issue_codesign(args: CodeSignArgs) -> Result<(), String> {
    let Some(name) = args.name else {
        return Err("NAME is required".to_string());
    };

    let (ca_der, ca_key) = load_signer()?;

    let ca = Authority::parse(&ca_der, ca_key)
        .map_err(|e| format!("could not load signer certificate: {e}"))?;
    let issued = issue_code_signing(
        &ca,
        &name,
        args.country.as_deref().unwrap_or(""),
        args.organization.as_deref().unwrap_or(""),
    )
    .map_err(|e| format!("could not sign code signing certificate: {e}"))?;

    save_issued(
        &issued,
        "codesign",
        "could not save code signing certificate",
    )
}

fn load_signer() -> Result<(Vec<u8>, rcgen::KeyPair), String> {
    pemfile::load("ca.crt", "ca.key").map_err(|e| format!("could not load signer certificate: {e}"))
}

fn save_issued(
    issued: &ca::IssuedCertificate,
    default_name: &str,
    error: &str,
) -> Result<(), String> {
    let base_file_name = format!(
        "{}-{:x}",
        file_safe_name(&issued.common_name, default_name),
        issued.serial
    );
    pemfile::save(
        issued.cert.der(),
        &format!("{base_file_name}.crt"),
        &issued.key,
        &format!("{base_file_name}.key"),
    )
    .map_err(|e| format!("{error}: {e}"))
}

/// Parses the network constraints given on the command line as CIDR blocks.
fn parse_networks(networks: &[String]) -> Result<Vec<Network>, String> {
    let mut parsed = Vec::new();
    for network in networks {
        parsed.push(
            Network::parse(network)
                .map_err(|_| format!("invalid network constraint: {network}"))?,
        );
    }
    Ok(parsed)
}

/// Title-cases each word without lowercasing the rest, like Go's
/// cases.Title(language.Und, cases.NoLower).
fn title_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut upper_next = true;
    for c in s.chars() {
        if c.is_alphanumeric() {
            if upper_next {
                out.extend(c.to_uppercase());
            } else {
                out.push(c);
            }
            upper_next = false;
        } else {
            out.push(c);
            upper_next = true;
        }
    }
    out
}
