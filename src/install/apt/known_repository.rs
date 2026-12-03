use super::Repository;
use clap::ValueEnum;

/// The repositories mina can be installed from (`--repository`).
///
/// A fixed set on purpose: there is no option for a custom URL, so every
/// install comes from a repository mina is published to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum KnownRepository {
    /// https://packages.o1test.net (unsigned; its channels are stable, unstable, alpha, beta, ...)
    #[default]
    O1test,
    /// https://stable.apt.packages.minaprotocol.com (channels: stable, beta)
    Stable,
    /// https://unstable.apt.packages.minaprotocol.com (channels: unstable, alpha, beta, ...)
    Unstable,
}

impl KnownRepository {
    pub fn url(self) -> &'static str {
        match self {
            KnownRepository::O1test => "https://packages.o1test.net",
            KnownRepository::Stable => "https://stable.apt.packages.minaprotocol.com",
            KnownRepository::Unstable => "https://unstable.apt.packages.minaprotocol.com",
        }
    }
}

impl From<KnownRepository> for Repository {
    fn from(known: KnownRepository) -> Self {
        Repository::new(known.url())
    }
}

/// The name `--repository` takes.
impl std::fmt::Display for KnownRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KnownRepository::O1test => "o1test",
            KnownRepository::Stable => "stable",
            KnownRepository::Unstable => "unstable",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_urls() {
        assert_eq!(KnownRepository::default().to_string(), "o1test");
        assert_eq!(
            Repository::from(KnownRepository::default()).release_url("noble"),
            "https://packages.o1test.net/dists/noble/Release"
        );
        assert_eq!(
            Repository::from(KnownRepository::Unstable).release_url("bookworm"),
            "https://unstable.apt.packages.minaprotocol.com/dists/bookworm/Release"
        );
        assert_eq!(
            KnownRepository::from_str("stable", false).unwrap().url(),
            "https://stable.apt.packages.minaprotocol.com"
        );
        // no custom repositories
        assert!(KnownRepository::from_str("https://example.com", false).is_err());
    }

    #[test]
    fn display_is_the_option_value() {
        for known in KnownRepository::value_variants() {
            assert_eq!(
                KnownRepository::from_str(&known.to_string(), false),
                Ok(*known)
            );
        }
    }
}
