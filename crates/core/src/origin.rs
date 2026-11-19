//! The origin of a web page and the rule that matches it to a Login URL.
//!
//! Chrome reports the origin of a page as `scheme://host[:port]`. A Login entry stores a free URL.
//! `url_matches` decides if the two belong together. The rule is in the design, section 6.2.

use url::{Host, Url};

/// The scheme of an origin. Only these two are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Https,
    Http,
}

impl Scheme {
    fn name(self) -> &'static str {
        match self {
            Scheme::Https => "https",
            Scheme::Http => "http",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Scheme::Https => 443,
            Scheme::Http => 80,
        }
    }

    fn from_name(name: &str) -> Option<Scheme> {
        match name {
            "https" => Some(Scheme::Https),
            "http" => Some(Scheme::Http),
            _ => None,
        }
    }
}

/// A web origin: scheme, host and port.
///
/// The host is ASCII (IDNA), lower case, with no trailing dot. The port is the explicit one or the
/// default of the scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    scheme: Scheme,
    host: String,
    port: u16,
}

impl Origin {
    /// Parse what Chrome puts in `sender.origin`: `scheme://host[:port]`, nothing else.
    ///
    /// The input must be the canonical form (lower case, no path, no user info, no query, no
    /// fragment, no white space). It refuses `"null"`, other schemes and a bad host.
    pub fn parse(s: &str) -> Option<Origin> {
        let rest = s
            .strip_prefix("https://")
            .or_else(|| s.strip_prefix("http://"))?;
        if rest.is_empty()
            || rest.chars().any(|c| {
                matches!(c, '/' | '\\' | '@' | '?' | '#') || c.is_whitespace() || c.is_control()
            })
        {
            return None;
        }
        let url = Url::parse(s).ok()?;
        let scheme = Scheme::from_name(url.scheme())?;
        let host = host_text(&url)?;
        let port = url.port_or_known_default()?;
        // The input must equal the canonical form: this refuses upper case, empty user info and
        // every other spelling that `Url::parse` would quietly normalize. Chrome sends this form.
        let plain = format!("{}://{host}", scheme.name());
        if s != plain && s != format!("{plain}:{port}") {
            return None;
        }
        Some(Origin { scheme, host, port })
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// True for `https`.
    pub fn is_secure(&self) -> bool {
        self.scheme == Scheme::Https
    }

    /// The URL that save-on-submit stores: `https://example.com`, with `:port` only if it is not
    /// the default of the scheme.
    pub fn to_entry_url(&self) -> String {
        if self.port == self.scheme.default_port() {
            format!("{}://{}", self.scheme.name(), self.host)
        } else {
            format!("{}://{}:{}", self.scheme.name(), self.host, self.port)
        }
    }
}

/// The host of a URL as text (IPv6 in brackets, no trailing dot). `None` if there is no host.
fn host_text(url: &Url) -> Option<String> {
    let host = match url.host()? {
        Host::Domain(d) => d.trim_end_matches('.').to_owned(),
        Host::Ipv4(a) => a.to_string(),
        Host::Ipv6(a) => format!("[{a}]"),
    };
    if host.is_empty() { None } else { Some(host) }
}

/// The registrable domain of a host name. `None` for an IP address, a single-label host, a public
/// suffix itself (`co.uk`) or a host the list cannot split. The private section of the list counts,
/// so `github.io` is a suffix.
fn registrable_domain(host: &str) -> Option<&str> {
    if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() || !host.contains('.') {
        return None;
    }
    let domain = psl::domain(host.as_bytes())?;
    std::str::from_utf8(domain.as_bytes()).ok()
}

/// Does the Login URL `entry_url` belong to the page `origin`?
///
/// Rules, in order: the schemes are equal; the ports are equal (no port means the default of the
/// scheme); the hosts are equal, or both are domain names with the same registrable domain. An IP
/// address or a single-label host matches only itself. A URL without `://` gets `https://`.
pub fn url_matches(entry_url: &str, origin: &Origin) -> bool {
    let text = entry_url.trim();
    if text.is_empty() {
        return false;
    }
    let owned;
    let text = if text.contains("://") {
        text
    } else {
        owned = format!("https://{text}");
        &owned
    };
    let Ok(url) = Url::parse(text) else {
        return false;
    };
    let Some(scheme) = Scheme::from_name(url.scheme()) else {
        return false;
    };
    if scheme != origin.scheme || url.port_or_known_default() != Some(origin.port) {
        return false;
    }
    let Some(host) = host_text(&url) else {
        return false;
    };
    if host == origin.host {
        return true;
    }
    match (registrable_domain(&host), registrable_domain(&origin.host)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// True if any of the URLs matches the origin.
pub fn entry_matches(urls: &[String], origin: &Origin) -> bool {
    urls.iter().any(|u| url_matches(u, origin))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROWS: &[(&str, &str, bool)] = &[
        ("https://example.com", "https://example.com", true),
        ("https://example.com/login?x=1", "https://example.com", true),
        (
            "https://WWW.Example.com/login?x=1 ",
            "https://example.com",
            true,
        ),
        ("example.com.", "https://example.com", true),
        ("example.com", "https://example.com", true),
        ("example.com", "http://example.com", false),
        ("http://example.com", "http://example.com", true),
        ("http://example.com", "https://example.com", false),
        ("https://example.com", "http://example.com", false),
        (
            "https://mail.google.com",
            "https://accounts.google.com",
            true,
        ),
        ("https://google.com", "https://evilgoogle.com", false),
        ("https://alice.github.io", "https://bob.github.io", false),
        ("https://alice.github.io/x", "https://alice.github.io", true),
        ("https://example.co.uk", "https://shop.example.co.uk", true),
        ("https://co.uk", "https://example.co.uk", false),
        ("https://example.com:8443", "https://example.com:8443", true),
        ("https://example.com:8443", "https://example.com", false),
        ("https://example.com", "https://example.com:8443", false),
        ("https://example.com:443", "https://example.com", true),
        ("http://172.16.16.11:8123", "http://172.16.16.11:8123", true),
        (
            "http://172.16.16.11:8123",
            "http://172.16.16.12:8123",
            false,
        ),
        ("http://[::1]:3000", "http://[::1]:3000", true),
        ("http://localhost:3000", "http://localhost:3000", true),
        ("http://router", "http://router", true),
        ("http://router", "http://other", false),
        (
            "https://bücher.example",
            "https://xn--bcher-kva.example",
            true,
        ),
        ("not a url at all", "https://example.com", false),
        ("ftp://example.com", "https://example.com", false),
        ("", "https://example.com", false),
    ];

    #[test]
    fn match_table() {
        for (entry, origin, expected) in ROWS {
            let o = Origin::parse(origin).unwrap_or_else(|| panic!("origin {origin} must parse"));
            assert_eq!(
                url_matches(entry, &o),
                *expected,
                "entry {entry:?} origin {origin:?}"
            );
        }
    }

    #[test]
    fn parse_refuses() {
        for s in [
            "null",
            "file:///x",
            "chrome-extension://abc",
            "https://example.com/path",
            "https://user@example.com",
            "https://",
            "https://example.com/",
            "https://example.com/a/..",
            "https://@example.com",
            "https://u:p@example.com",
            "https://example.com?x",
            "https://example.com#f",
            "https:example.com",
            "https:\\\\example.com",
            " https://example.com",
            "https://example.com ",
            "https://EXAMPLE.com:8443",
        ] {
            assert!(Origin::parse(s).is_none(), "{s:?} must be refused");
        }
    }

    #[test]
    fn parse_keeps_port() {
        let o = Origin::parse("https://example.com:8443").unwrap();
        assert_eq!(o.host(), "example.com");
        assert_eq!(o.port(), 8443);
        assert_eq!(o.scheme(), Scheme::Https);
        assert!(o.is_secure());
        assert!(!Origin::parse("http://example.com").unwrap().is_secure());
    }

    #[test]
    fn to_entry_url_omits_default_port() {
        let o = Origin::parse("https://example.com:443").unwrap();
        assert_eq!(o.to_entry_url(), "https://example.com");
        let o = Origin::parse("http://x:8080").unwrap();
        assert_eq!(o.to_entry_url(), "http://x:8080");
    }

    #[test]
    fn entry_matches_any_url() {
        let o = Origin::parse("https://example.com").unwrap();
        let urls = vec![
            "https://other.org".to_owned(),
            "example.com/login".to_owned(),
        ];
        assert!(entry_matches(&urls, &o));
        assert!(!entry_matches(&[], &o));
    }
}
