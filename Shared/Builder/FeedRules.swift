import Foundation

// The feed-building rules, shared by the command-line builder and its tests.
//
// This is a Swift port of `scripts/build_feeds.py`. It is kept in the app's
// source tree rather than in the tool so that the hostname rules come from
// `URLNormalizer`, the same code the engine uses to match requests. If the
// builder and the engine ever disagreed about a host, a rule would compile that
// the engine never matches, and nothing would fail loudly.

// MARK: - Specs

public enum FeedFormat: String, Sendable {
    /// One host (or comment) per line.
    case domains
    /// A hosts file: an address column, then one or more host names.
    case hosts
}

/// One upstream source and the rules it has to satisfy.
public struct FeedSpec: Sendable, Equatable {
    public let identifier: String
    public let name: String
    public let category: String
    public let mirrors: [String]
    public let format: FeedFormat
    public let minEntries: Int
    public let attribution: String
    public let licence: String
    /// `nil` disables the freshness check.
    public let maxAgeDays: Int?
    /// Reject a build where the feed lost more than this fraction of its entries.
    public let maxShrink: Double
    /// A feed whose upstream has stopped updating. Shipped, but labelled as such.
    public let snapshot: Bool

    public init(
        identifier: String,
        name: String,
        category: String,
        mirrors: [String],
        format: FeedFormat,
        minEntries: Int,
        attribution: String,
        licence: String,
        maxAgeDays: Int? = 7,
        maxShrink: Double = 0.5,
        snapshot: Bool = false
    ) {
        self.identifier = identifier
        self.name = name
        self.category = category
        self.mirrors = mirrors
        self.format = format
        self.minEntries = minEntries
        self.attribution = attribution
        self.licence = licence
        self.maxAgeDays = maxAgeDays
        self.maxShrink = maxShrink
        self.snapshot = snapshot
    }
}

/// The feeds BrowseGuard publishes. Keep in step with `FEEDS` in `build_feeds.py`
/// until the Python builder is retired.
public enum FeedCatalog {
    public static let all: [FeedSpec] = [
        FeedSpec(
            identifier: "malware",
            name: "Online Malicious Domains (urlhaus-filter)",
            category: "malware",
            mirrors: [
                "https://malware-filter.gitlab.io/urlhaus-filter/urlhaus-filter-domains-online.txt",
                "https://malware-filter.pages.dev/urlhaus-filter-domains-online.txt",
                "https://curbengh.github.io/urlhaus-filter/urlhaus-filter-domains-online.txt",
            ],
            format: .domains,
            minEntries: 300,
            attribution: "malware-filter / abuse.ch URLhaus",
            licence: "MIT"
        ),
        FeedSpec(
            identifier: "scam",
            name: "Phishing Domains (phishing-filter)",
            category: "scam",
            mirrors: [
                "https://malware-filter.gitlab.io/phishing-filter/phishing-filter-domains.txt",
                "https://malware-filter.pages.dev/phishing-filter-domains.txt",
                "https://curbengh.github.io/phishing-filter/phishing-filter-domains.txt",
            ],
            format: .domains,
            minEntries: 5000,
            attribution: "malware-filter (OpenPhish, IPThreat, PhishTank)",
            licence: "MIT"
        ),
        FeedSpec(
            identifier: "cryptojacking",
            name: "NoCoin Cryptominer List",
            category: "cryptojacking",
            mirrors: [
                "https://raw.githubusercontent.com/hoshsadiq/adblock-nocoin-list/master/hosts.txt",
            ],
            format: .hosts,
            minEntries: 100,
            attribution: "hoshsadiq/adblock-nocoin-list",
            licence: "MIT",
            maxAgeDays: nil,
            snapshot: true
        ),
        FeedSpec(
            identifier: "pup",
            name: "PUP Domains (static snapshot)",
            category: "pup",
            mirrors: [
                "https://malware-filter.gitlab.io/pup-filter/pup-filter-domains.txt",
                "https://malware-filter.pages.dev/pup-filter-domains.txt",
            ],
            format: .domains,
            minEntries: 100,
            attribution: "malware-filter / malware-discoverer",
            licence: "MIT",
            maxAgeDays: nil,
            snapshot: true
        ),
    ]
}

// MARK: - Payloads

/// One published host, as the app reads it.
public struct FeedEntry: Codable, Sendable, Equatable {
    public let host: String
    public let category: String

    public init(host: String, category: String) {
        self.host = host
        self.category = category
    }
}

/// A feed file as written to `dist/` and to the bundled baseline.
public struct FeedPayload: Codable, Sendable, Equatable {
    public let identifier: String
    public let name: String
    public let version: Int
    public let updatedAt: String
    public let entries: [FeedEntry]

    public init(identifier: String, name: String, version: Int, updatedAt: String, entries: [FeedEntry]) {
        self.identifier = identifier
        self.name = name
        self.version = version
        self.updatedAt = updatedAt
        self.entries = entries
    }
}

/// One line of `feeds.json`, the index the app fetches first.
public struct FeedIndexEntry: Codable, Sendable, Equatable {
    public let identifier: String
    public let version: Int
    public let url: String
    public let name: String
    public let attribution: String
    public let license: String
    public let snapshot: Bool

    public init(identifier: String, version: Int, url: String, name: String,
                attribution: String, license: String, snapshot: Bool) {
        self.identifier = identifier
        self.version = version
        self.url = url
        self.name = name
        self.attribution = attribution
        self.license = license
        self.snapshot = snapshot
    }
}

public struct FeedIndex: Codable, Sendable, Equatable {
    public let feeds: [FeedIndexEntry]

    public init(feeds: [FeedIndexEntry]) { self.feeds = feeds }
}

/// A build that must not be published. The message says which feed and why.
public struct FeedRejected: Error, CustomStringConvertible, Equatable {
    public let message: String

    public init(_ message: String) { self.message = message }

    public var description: String { message }
}
