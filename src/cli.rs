//! # `minimina` Command-Line Interface (CLI)

pub use crate::install::apt::{Channel, KnownRepository};
pub use crate::load::ScenarioKind;
use clap::{Args, Parser, Subcommand, ValueEnum};
use mina_sdk::Currency;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionMode {
    Docker,
    Native,
}

impl std::fmt::Display for ExecutionMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ExecutionMode::Docker => "docker",
            ExecutionMode::Native => "native",
        })
    }
}

/// Build profile of the mina binaries (`Node_config` constants and signature kind).
///
/// Since 4.0 the daemon, archive and rosetta binaries are generic: they read the
/// profile at runtime from `MINA_PROFILE`, else from `/etc/coda/build_config/PROFILE`,
/// which only the `mina-<net>-profile` package installs. Older binaries ignore it.
#[derive(Debug, Clone, Copy, Default, ValueEnum, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    Dev,
    #[default]
    Devnet,
    Lightnet,
    Mainnet,
}

impl Profile {
    /// Environment variable the mina binaries read the profile from.
    pub const ENV: &'static str = "MINA_PROFILE";

    pub fn as_str(&self) -> &'static str {
        match self {
            Profile::Dev => "dev",
            Profile::Devnet => "devnet",
            Profile::Lightnet => "lightnet",
            Profile::Mainnet => "mainnet",
        }
    }
}

impl std::fmt::Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Parser)]
#[command(
    author,
    version,
    about = "MiniMina - A Command-line Tool for Spinning up Local Mina Networks"
)]
#[command(propagate_version = true)]
pub struct Cli {
    #[clap(subcommand)]
    pub command: Command,

    /// Execution mode: docker or native. `network create` defaults to docker;
    /// other commands use the mode the network was created with.
    #[clap(long, global = true)]
    pub mode: Option<ExecutionMode>,

    /// Path to mina binaries directory (native mode only).
    /// If omitted, minimina searches /usr/local/bin, /usr/bin, and PATH.
    #[clap(long, global = true)]
    pub bin_path: Option<PathBuf>,

    /// Installed mina version to run (`4.0.2`, `4.0.2-84b8d96` or `latest`):
    /// its binaries, as with --bin-path. Implies --mode native at create.
    /// See `minimina mina install`
    #[clap(long, global = true, conflicts_with = "bin_path")]
    pub mina_version: Option<String>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Manage local network
    #[clap(subcommand)]
    Network(NetworkCommand),

    /// Manage a single node
    #[clap(subcommand)]
    Node(NodeCommand),

    /// Manage mina versions for native mode
    #[clap(subcommand)]
    Mina(MinaCommand),

    /// Network spec files
    #[clap(subcommand)]
    Spec(SpecCommand),
}

#[derive(Subcommand)]
pub enum SpecCommand {
    /// Print a network spec (commented TOML) from node flags, to edit and
    /// pass to `network create --spec`
    Init(SpecInitArgs),
}

#[derive(Args, Debug, Clone)]
pub struct SpecInitArgs {
    /// Build profile written into the spec
    #[clap(long, value_enum)]
    pub profile: Option<Profile>,

    /// Seed written into the spec (`[keys] seed`): every create of the spec
    /// makes the same keys from it
    #[clap(long, value_name = "SEED")]
    pub key_seed: Option<String>,

    #[clap(flatten)]
    pub nodes: NodeFlags,
}

#[derive(Subcommand)]
pub enum MinaCommand {
    /// Download the generic packages of a mina version and unpack them into
    /// ~/.minimina/.tools/mina/<version>
    Install(MinaInstallArgs),
    /// Installed mina versions; with --available, those of the channel too
    List(MinaListArgs),
    /// Remove an installed mina version
    Uninstall(MinaUninstallArgs),
    /// Install the newest version of the channel
    Upgrade(MinaSourceArgs),
    /// What an installed mina version needs from this host: libraries its
    /// binaries cannot load, and packages it depends on that are not installed
    Check(MinaCheckArgs),
}

/// Where mina packages come from.
#[derive(Args, Debug, Clone)]
pub struct MinaSourceArgs {
    /// Repository to install from (one of these; there is no custom URL)
    #[clap(long, value_enum, default_value_t)]
    pub repository: KnownRepository,

    /// Channel of the repository: stable, unstable, alpha, beta, ...
    /// (the components of its Release file for the codename)
    #[clap(long, default_value_t)]
    pub channel: Channel,

    /// Distribution the packages are built for (noble, jammy, bookworm)
    /// [default: VERSION_CODENAME of /etc/os-release]
    #[clap(long)]
    pub codename: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct MinaInstallArgs {
    /// Version: `4.0.2`, `4.0.2-84b8d96` or `latest`
    // `version` is the id of --version
    #[clap(id = "release", value_name = "VERSION")]
    pub version: String,

    #[clap(flatten)]
    pub source: MinaSourceArgs,
}

#[derive(Args, Debug, Clone)]
pub struct MinaListArgs {
    /// Also list the versions the channel has
    #[clap(long)]
    pub available: bool,

    #[clap(flatten)]
    pub source: MinaSourceArgs,
}

#[derive(Args, Debug, Clone)]
pub struct MinaCheckArgs {
    /// Installed version: `4.0.2`, `4.0.2-84b8d96` or `latest`
    #[clap(id = "release", value_name = "VERSION")]
    pub version: String,
}

#[derive(Args, Debug, Clone)]
pub struct MinaUninstallArgs {
    /// Installed version: `4.0.2` or `4.0.2-84b8d96`
    #[clap(id = "release", value_name = "VERSION")]
    pub version: String,

    /// Remove it even when networks run it
    #[clap(long)]
    pub force: bool,
}

#[derive(Subcommand)]
pub enum NetworkCommand {
    /// Create a local network
    Create(CreateNetworkArgs),
    /// Delete a local network
    Delete(NetworkId),
    /// List local networks
    List,
    /// Get status of a local network
    Status(NetworkId),
    /// Get details of a local network
    Info(NetworkId),
    /// Start a local network
    Start(StartNetworkArgs),
    /// Stop a local network
    Stop(StopNetworkArgs),
    /// Hardfork of a network whose spec has [hardfork]
    #[clap(subcommand)]
    Hardfork(HardforkCommand),
    /// Check a running network (for example after a hardfork); exits 1 when a check fails
    #[clap(subcommand)]
    Check(CheckCommand),
    /// Payments between the test accounts, sent in the background
    #[clap(subcommand)]
    Load(LoadCommand),
}

#[derive(Subcommand)]
pub enum LoadCommand {
    /// Start a load in the background; prints it with its id
    Start(LoadStartArgs),
    /// The loads of a network
    List(NetworkId),
    /// Payments accepted and rejected, funds left, and why a load stopped
    Status(LoadIdArgs),
    /// Stop a load, or with --all every running load of the network
    Stop(LoadStopArgs),
    /// Run a load in the foreground: what `load start` runs in the background
    #[clap(hide = true)]
    Run(LoadIdArgs),
}

#[derive(Args, Debug, Clone)]
pub struct LoadStartArgs {
    #[clap(flatten)]
    pub network_id: NetworkId,

    /// once: one round; steady: a payment every 10 s; burst: 10 payments
    /// every 120 s
    #[clap(long, value_enum, default_value_t = ScenarioKind::Steady)]
    pub scenario: ScenarioKind,

    /// Payments per round [once: 1, steady: 1, burst: 10]
    #[clap(long)]
    pub count: Option<u32>,

    /// Seconds between rounds [steady: 10, burst: 120]
    #[clap(long)]
    pub interval: Option<u64>,

    /// Stop after this many rounds [once: 1, else until stopped]
    #[clap(long)]
    pub rounds: Option<u64>,

    /// Stop after this many seconds
    #[clap(long)]
    pub duration: Option<u64>,

    /// Test accounts to pay from, by key name (account-1) or public key,
    /// comma separated [default: all]. Each pays the next test account
    #[clap(long, value_delimiter = ',')]
    pub senders: Vec<String>,

    /// MINA per payment
    #[clap(long, default_value = "1", value_parser = parse_mina)]
    pub amount: Currency,

    /// Fee per payment, in MINA
    #[clap(long, default_value = "0.1", value_parser = parse_mina)]
    pub fee: Currency,

    /// Daemon to send through [default: the first block producer]
    #[clap(long)]
    pub node: Option<String>,

    /// When the daemon refuses a payment with After_slot_tx_end, wait for
    /// the postfork chain and go on, instead of stopping
    #[clap(long, default_value_t = false)]
    pub across_fork: bool,

    /// Failed payments (other than for funds) since the last accepted one
    /// after which the load gives up
    #[clap(long, default_value_t = 5)]
    pub max_failures: u32,
}

fn parse_mina(s: &str) -> Result<Currency, String> {
    Currency::from_mina(s).map_err(|e| e.to_string())
}

#[derive(Args, Debug, Clone)]
pub struct LoadIdArgs {
    #[clap(flatten)]
    pub network_id: NetworkId,

    /// Load id (load-1, ...)
    pub id: String,
}

#[derive(Args, Debug, Clone)]
pub struct LoadStopArgs {
    #[clap(flatten)]
    pub network_id: NetworkId,

    /// Load id (load-1, ...)
    #[clap(required_unless_present = "all", conflicts_with = "all")]
    pub id: Option<String>,

    /// Every running load of the network
    #[clap(long, default_value_t = false)]
    pub all: bool,
}

#[derive(Subcommand)]
pub enum CheckCommand {
    /// The timed accounts of the genesis ledger: the same vesting schedule in
    /// the fork config and on the daemon, and the locked balance of that
    /// schedule on the daemon and rosetta
    Vesting(NetworkId),
    /// rosetta-cli check:data: every balance change of every block, across a
    /// hardfork, reconciled against rosetta's /account/balance
    Rosetta(RosettaCheckArgs),
    /// After `hardfork apply`: every daemon runs the postfork genesis prepare
    /// made, the archive's genesis accounts are the fork ledger, the archive
    /// has one migrated chain across the fork, and the loads' payments are
    /// where they should be on both sides of it
    Fork(NetworkId),
}

#[derive(Args, Debug, Clone)]
pub struct RosettaCheckArgs {
    #[clap(flatten)]
    pub network_id: NetworkId,

    /// rosetta-cli to run [default: the last one under ~/.minimina/.tools/rosetta-cli,
    /// else one installed there from the mina-rosetta-cli deb]
    #[clap(long)]
    pub rosetta_cli: Option<PathBuf>,

    /// First block to sync [default: rosetta's genesis; 2 after a hardfork, to
    /// cross the fork]
    #[clap(long)]
    pub start_index: Option<u64>,

    /// After a hardfork, wait for the postfork chain to pass the orphaned
    /// prefork tip rosetta reports until then, instead of failing
    #[clap(long, default_value_t = false)]
    pub wait: bool,
}

#[derive(Subcommand)]
pub enum HardforkCommand {
    /// The fork schedule and the phase of the network now
    Status(NetworkId),
    /// Manual mode, after slot_chain_end: make the postfork config of every
    /// daemon from the running network, and check that they agree
    Prepare(PrepareHardforkArgs),
    /// Manual mode, after prepare: stop the network, install the postfork
    /// config, upgrade the archive database, and start the postfork binaries
    Apply(ApplyHardforkArgs),
}

#[derive(Args, Debug, Clone)]
pub struct PrepareHardforkArgs {
    #[clap(flatten)]
    pub network_id: NetworkId,

    /// Wait for slot_chain_end instead of failing before it
    #[clap(long, default_value_t = false)]
    pub wait: bool,

    /// Take the fork config of this daemon; other daemons that differ or do
    /// not answer are only warnings [default: all daemons must agree]
    #[clap(long)]
    pub source: Option<String>,
}

#[derive(Args, Debug, Clone)]
pub struct ApplyHardforkArgs {
    #[clap(flatten)]
    pub network_id: NetworkId,

    #[clap(flatten)]
    pub timeout: ShutdownTimeout,

    /// Seconds to wait for the seeds' libp2p ports before starting the other nodes
    #[clap(long, default_value_t = 900)]
    pub seed_timeout: u64,
}

#[derive(Args, Debug, Clone)]
pub struct NetworkId {
    /// Network identifier
    #[clap(short, long, default_value = "default", value_parser = crate::network_id::parse)]
    pub network_id: String,
}

/// Seconds to wait after SIGTERM before SIGKILL (native) or `docker compose stop -t` (docker).
#[derive(Args, Debug, Clone, Default)]
pub struct ShutdownTimeout {
    /// Seconds to wait for a graceful shutdown before killing
    /// [default: 60 in native mode, docker compose default in docker mode]
    #[clap(long = "timeout")]
    pub secs: Option<u64>,
}

#[derive(Args, Debug, Clone)]
pub struct StopNetworkArgs {
    #[clap(flatten)]
    pub network_id: NetworkId,

    #[clap(flatten)]
    pub timeout: ShutdownTimeout,
}

#[derive(Args, Clone)]
pub struct CreateNetworkArgs {
    /// Path to a (TOML) network spec: roles and counts of the nodes; minimina
    /// generates keys, ports, peers and the genesis ledger
    #[clap(short = 's', long)]
    pub spec: Option<std::path::PathBuf>,

    /// Network identifier
    #[clap(flatten)]
    pub network_id: NetworkId,

    /// Specify log level
    #[clap(short = 'l', long, default_value = "warn")]
    pub log_level: String,

    /// Build profile the mina processes run with (exported as MINA_PROFILE)
    /// [default: the spec's profile, else devnet]. Recorded at create; later
    /// commands use the recorded profile
    #[clap(long, value_enum)]
    pub profile: Option<Profile>,

    /// Make every key from this seed and the node or account name, so each
    /// create gives the same accounts and peer ids [default: the spec's
    /// `[keys] seed`; without one, new keys on every create]
    #[clap(long, value_name = "SEED")]
    pub key_seed: Option<String>,

    #[clap(flatten)]
    pub nodes: NodeFlags,
}

/// The nodes of a network as flags. On top of `--spec`, each one replaces
/// what the spec says for its role; without `--spec`, they change a network
/// of one seed and one block producer.
#[derive(Args, Debug, Clone, Default, PartialEq)]
#[clap(next_help_heading = "Nodes")]
pub struct NodeFlags {
    /// Seed nodes
    #[clap(long, value_name = "N")]
    pub seeds: Option<u16>,

    /// Block producers
    #[clap(long, visible_alias = "bps", value_name = "N")]
    pub block_producers: Option<u16>,

    /// Plain nodes: follow the chain, produce no blocks
    #[clap(long, visible_alias = "plains", value_name = "N")]
    pub plain_nodes: Option<u16>,

    /// An archive node (mina-archive and a postgres database)
    #[clap(long)]
    pub archive: bool,

    /// mina-rosetta (needs --archive, or an archive node in the spec)
    #[clap(long)]
    pub rosetta: bool,

    /// The archive node api (needs --archive, or an archive node in the spec)
    #[clap(long)]
    pub archive_node_api: bool,

    /// Snark workers, and the snark coordinator they work for (0: none)
    #[clap(long, value_name = "N")]
    pub snark_workers: Option<u16>,

    /// Funded test accounts with generated keys (account-1, ...)
    #[clap(long, value_name = "N")]
    pub accounts: Option<u16>,
}

impl NodeFlags {
    /// Whether no flag is given.
    pub fn is_empty(&self) -> bool {
        *self == NodeFlags::default()
    }
}

#[derive(Args, Clone)]
pub struct StartNetworkArgs {
    /// Network identifier
    #[clap(flatten)]
    pub network_id: NetworkId,

    /// Network identifier
    #[clap(short = 'v', long, default_value_t = false)]
    pub verbose: bool,

    /// Specify log level
    #[clap(short = 'l', long, default_value = "warn")]
    pub log_level: String,

    /// Native mode: seconds to wait for the seeds' libp2p ports before starting
    /// the other nodes (non-seed daemons exit if they find no peer at boot)
    #[clap(long, default_value_t = 900)]
    pub seed_timeout: u64,

    /// Return only when every daemon reports SYNCED (and the archive node
    /// api answers), asking their GraphQL every 10 s
    #[clap(long, default_value_t = false)]
    pub wait_synced: bool,

    /// Seconds `--wait-synced` waits
    #[clap(long, default_value_t = 1800, requires = "wait_synced")]
    pub sync_timeout: u64,
}

#[derive(Subcommand)]
pub enum NodeCommand {
    /// Start a node
    Start(StartNodeCommandArgs),
    /// Stop a node
    Stop(StopNodeArgs),
    /// Dump the node's logs to stdout
    Logs(NodeCommandArgs),
    /// Dump the node's precomputed blocks to stdout
    DumpPrecomputedBlocks(NodeCommandArgs),
    /// Dump an archive node's data
    DumpArchiveData(NodeCommandArgs),
    /// Run the replayer on an archive node's db
    RunReplayer(ReplayerArgs),
}

#[derive(Args, Debug)]
pub struct NodeId {
    /// Node identifier
    #[clap(short = 'i', long)]
    pub node_id: String,
}

#[derive(Args, Debug)]
pub struct NodeCommandArgs {
    /// Network identifier
    #[clap(flatten)]
    pub network_id: NetworkId,

    /// Node identifier
    #[clap(flatten)]
    pub node_id: NodeId,

    /// Log level filter
    #[clap(short = 'l', long, default_value = "warn")]
    pub log_level: String,

    /// Raw output (not wrapped in JSON)
    #[clap(short = 'r', long, default_value_t = false)]
    pub raw_output: bool,
}

#[derive(Args, Debug)]
pub struct StartNodeCommandArgs {
    /// Start node with fresh state
    #[clap(short = 'f', long, default_value_t = false)]
    pub fresh_state: bool,

    /// Import genesis accounts from network-keypairs
    #[clap(short = 'a', long, default_value_t = false)]
    pub import_accounts: bool,

    /// Start node with GraphQL filtered logs enabled
    #[clap(short = 'g', long, default_value_t = false)]
    pub graphql_filtered_logs: bool,

    #[clap(flatten)]
    pub node_args: NodeCommandArgs,
}

#[derive(Args, Debug)]
pub struct StopNodeArgs {
    #[clap(flatten)]
    pub node_args: NodeCommandArgs,

    #[clap(flatten)]
    pub timeout: ShutdownTimeout,
}

#[derive(Args, Debug)]
pub struct ReplayerArgs {
    /// Global slot since genesis
    #[clap(short = 's', long)]
    pub start_slot_since_genesis: u64,

    /// After `network hardfork apply`: what the prefork pass does to the
    /// ledger for the postfork pass [default: `compatible` when the archive's
    /// blocks have one transaction protocol version on both sides of the
    /// fork, else `mesa`]
    #[clap(long, value_enum)]
    pub hard_fork_target: Option<crate::replayer::HardForkTarget>,

    #[clap(flatten)]
    pub node_args: NodeCommandArgs,
}

pub trait DefaultLogLevel {
    fn log_level(&self) -> &str;
}

trait LogLevel {
    fn log_level(&self) -> &str;
}

pub trait CommandWithNetworkId {
    fn network_id(&self) -> &str;
}

pub trait CommandWithNodeId {
    fn node_id(&self) -> &str;
}

macro_rules! log_level {
    ($name:path) => {
        impl LogLevel for $name {
            fn log_level(&self) -> &str {
                &self.log_level
            }
        }
    };
}

macro_rules! network_id {
    ($name:path) => {
        impl CommandWithNetworkId for $name {
            fn network_id(&self) -> &str {
                &self.network_id.network_id
            }
        }
    };
}

macro_rules! node_id {
    ($name:path) => {
        impl CommandWithNodeId for $name {
            fn node_id(&self) -> &str {
                &self.node_id.node_id
            }
        }
    };
}

log_level!(StartNetworkArgs);
log_level!(CreateNetworkArgs);
log_level!(NodeCommandArgs);

network_id!(StartNetworkArgs);
network_id!(RosettaCheckArgs);
network_id!(CreateNetworkArgs);
network_id!(NodeCommandArgs);
network_id!(StopNetworkArgs);
network_id!(PrepareHardforkArgs);
network_id!(ApplyHardforkArgs);
network_id!(LoadStartArgs);
network_id!(LoadIdArgs);
network_id!(LoadStopArgs);

node_id!(NodeCommandArgs);

impl DefaultLogLevel for Command {
    fn log_level(&self) -> &str {
        match self {
            Command::Network(cmd) => match cmd {
                NetworkCommand::Create(args) => args.log_level(),
                NetworkCommand::Start(args) => args.log_level(),
                // the load's log
                NetworkCommand::Load(LoadCommand::Run(_)) => "info",
                _ => "warn",
            },
            Command::Node(cmd) => match cmd {
                NodeCommand::DumpArchiveData(args)
                | NodeCommand::DumpPrecomputedBlocks(args)
                | NodeCommand::Logs(args)
                | NodeCommand::Stop(StopNodeArgs {
                    node_args: args, ..
                }) => args.log_level(),
                NodeCommand::Start(args) => args.node_args.log_level(),
                NodeCommand::RunReplayer(args) => args.node_args.log_level(),
            },
            // downloads report their progress
            Command::Mina(MinaCommand::Install(_) | MinaCommand::Upgrade(_)) => "info",
            Command::Mina(_) => "warn",
            Command::Spec(_) => "warn",
        }
    }
}

impl Command {
    /// Network the command operates on; `None` for `network list` and `mina`.
    pub fn network_id(&self) -> Option<&str> {
        match self {
            Command::Network(cmd) => match cmd {
                NetworkCommand::Create(args) => Some(args.network_id()),
                NetworkCommand::Start(args) => Some(args.network_id()),
                NetworkCommand::Stop(args) => Some(args.network_id()),
                NetworkCommand::Delete(args)
                | NetworkCommand::Status(args)
                | NetworkCommand::Info(args)
                | NetworkCommand::Hardfork(HardforkCommand::Status(args)) => Some(&args.network_id),
                NetworkCommand::Hardfork(HardforkCommand::Prepare(args)) => Some(args.network_id()),
                NetworkCommand::Hardfork(HardforkCommand::Apply(args)) => Some(args.network_id()),
                NetworkCommand::Check(CheckCommand::Vesting(args) | CheckCommand::Fork(args)) => {
                    Some(&args.network_id)
                }
                NetworkCommand::Check(CheckCommand::Rosetta(args)) => Some(args.network_id()),
                NetworkCommand::Load(LoadCommand::Start(args)) => Some(args.network_id()),
                NetworkCommand::Load(LoadCommand::List(args)) => Some(&args.network_id),
                NetworkCommand::Load(LoadCommand::Status(args) | LoadCommand::Run(args)) => {
                    Some(args.network_id())
                }
                NetworkCommand::Load(LoadCommand::Stop(args)) => Some(args.network_id()),
                NetworkCommand::List => None,
            },
            Command::Node(cmd) => Some(match cmd {
                NodeCommand::Start(args) => args.node_args.network_id(),
                NodeCommand::Stop(args) => args.node_args.network_id(),
                NodeCommand::RunReplayer(args) => args.node_args.network_id(),
                NodeCommand::Logs(args)
                | NodeCommand::DumpPrecomputedBlocks(args)
                | NodeCommand::DumpArchiveData(args) => args.network_id(),
            }),
            Command::Mina(_) | Command::Spec(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_id_is_checked_by_every_command() {
        let err = Cli::try_parse_from(["minimina", "network", "status", "-n", "../etc"])
            .err()
            .unwrap();
        assert!(
            err.to_string().contains("invalid network id '../etc'"),
            "{err}"
        );
    }

    #[test]
    fn create_takes_a_spec() {
        let cli = Cli::try_parse_from(["minimina", "network", "create", "-s", "n.toml"]).unwrap();
        match cli.command {
            Command::Network(NetworkCommand::Create(args)) => {
                assert_eq!(args.spec.as_deref(), Some(std::path::Path::new("n.toml")));
                assert_eq!(args.profile, None);
                assert_eq!(args.key_seed, None);
            }
            _ => panic!("not a create"),
        }
    }

    #[test]
    fn node_flags_parse_with_their_aliases() {
        let cli = Cli::try_parse_from([
            "minimina",
            "network",
            "create",
            "--bps",
            "2",
            "--plains",
            "1",
            "--archive",
            "--snark-workers",
            "0",
        ])
        .unwrap();
        let Command::Network(NetworkCommand::Create(args)) = cli.command else {
            panic!("not a create");
        };
        assert_eq!(
            args.nodes,
            NodeFlags {
                block_producers: Some(2),
                plain_nodes: Some(1),
                archive: true,
                snark_workers: Some(0),
                ..Default::default()
            }
        );
        let cli =
            Cli::try_parse_from(["minimina", "spec", "init", "--block-producers", "3"]).unwrap();
        let Command::Spec(SpecCommand::Init(args)) = cli.command else {
            panic!("not spec init");
        };
        assert_eq!(args.nodes.block_producers, Some(3));
        let cli = Cli::try_parse_from([
            "minimina",
            "network",
            "create",
            "-s",
            "n.toml",
            "--key-seed",
            "lightnet",
        ])
        .unwrap();
        let Command::Network(NetworkCommand::Create(args)) = cli.command else {
            panic!("not a create");
        };
        assert_eq!(args.key_seed.as_deref(), Some("lightnet"));
        assert!(Cli::try_parse_from(["minimina", "network", "create", "--bps", "x"]).is_err());
    }

    #[test]
    fn mina_commands_parse() {
        let cli = Cli::try_parse_from([
            "minimina",
            "mina",
            "install",
            "4.0.2",
            "--channel",
            "alpha",
            "--codename",
            "jammy",
        ])
        .unwrap();
        match cli.command {
            Command::Mina(MinaCommand::Install(args)) => {
                assert_eq!(args.version, "4.0.2");
                assert_eq!(args.source.repository, KnownRepository::O1test);
                assert_eq!(args.source.channel.to_string(), "alpha");
                assert_eq!(args.source.codename.as_deref(), Some("jammy"));
            }
            _ => panic!("not an install"),
        }
        let cli = Cli::try_parse_from([
            "minimina",
            "mina",
            "list",
            "--available",
            "--repository",
            "unstable",
        ])
        .unwrap();
        match cli.command {
            Command::Mina(MinaCommand::List(args)) => {
                assert_eq!(args.source.repository, KnownRepository::Unstable);
            }
            _ => panic!("not a list"),
        }
        // only the known repositories, no URL
        assert!(Cli::try_parse_from([
            "minimina",
            "mina",
            "upgrade",
            "--repository",
            "https://example.com",
        ])
        .is_err());
        let cli = Cli::try_parse_from(["minimina", "mina", "upgrade"]).unwrap();
        assert_eq!(cli.command.log_level(), "info");
        assert_eq!(cli.command.network_id(), None);

        let err = Cli::try_parse_from([
            "minimina",
            "--bin-path",
            "/x",
            "--mina-version",
            "4.0.2",
            "network",
            "create",
        ])
        .err()
        .unwrap();
        assert_eq!(err.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_network_create_command() {
        let args = vec![
            "minimina",
            "network",
            "create",
            "--spec",
            "/path/to/net.toml",
            "--network-id",
            "test",
        ];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Network(NetworkCommand::Create(args)) => {
                assert_eq!(
                    args.spec,
                    Some(std::path::PathBuf::from("/path/to/net.toml"))
                );
                assert_eq!(args.network_id(), "test");
            }
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_network_delete_command() {
        let args = vec!["minimina", "network", "delete", "--network-id", "test"];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Network(NetworkCommand::Delete(args)) => {
                assert_eq!(args.network_id, "test");
            }
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_network_list_command() {
        let args = vec!["minimina", "network", "list"];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Network(NetworkCommand::List) => {}
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_network_start_command() {
        let args = vec!["minimina", "network", "start", "--network-id", "test"];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Network(NetworkCommand::Start(args)) => {
                assert_eq!(args.network_id(), "test");
            }
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_network_stop_command() {
        let args = vec!["minimina", "network", "stop", "--network-id", "test"];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Network(NetworkCommand::Stop(args)) => {
                assert_eq!(args.network_id(), "test");
                assert_eq!(args.timeout.secs, None);
            }
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_node_start_command() {
        let args = vec!["minimina", "node", "start", "--node-id", "test"];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Node(NodeCommand::Start(args)) => {
                assert_eq!(args.node_args.node_id(), "test");
                assert_eq!(args.node_args.network_id(), "default");
                assert!(!args.fresh_state);
            }
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_node_start_fresh_state() {
        let args = vec![
            "minimina",
            "node",
            "start",
            "--node-id",
            "test",
            "--fresh-state",
        ];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Node(NodeCommand::Start(args)) => {
                assert_eq!(args.node_args.node_id(), "test");
                assert_eq!(args.node_args.network_id(), "default");
                assert!(args.fresh_state);
            }
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_node_stop_command() {
        let args = vec![
            "minimina",
            "node",
            "stop",
            "--node-id",
            "test",
            "--network-id",
            "banana",
        ];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Node(NodeCommand::Stop(args)) => {
                assert_eq!(args.node_args.node_id(), "test");
                assert_eq!(args.node_args.network_id(), "banana");
            }
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_node_logs_command() {
        let args = vec!["minimina", "node", "logs", "--node-id", "test"];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Node(NodeCommand::Logs(args)) => {
                assert_eq!(args.node_id(), "test");
                assert_eq!(args.network_id(), "default");
            }
            _ => panic!("Unexpected command parsed"),
        }
    }

    #[test]
    fn test_node_dump_precomputed_blocks() {
        let args = vec![
            "minimina",
            "node",
            "dump-precomputed-blocks",
            "--node-id",
            "test_node",
            "--network-id",
            "test_network",
        ];

        let cli = Cli::parse_from(args);

        match cli.command {
            Command::Node(NodeCommand::DumpPrecomputedBlocks(args)) => {
                assert_eq!(args.node_id(), "test_node");
                assert_eq!(args.network_id(), "test_network");
            }
            _ => panic!("Unexpected command parsed"),
        }
    }
}
