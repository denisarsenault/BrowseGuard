import Foundation

// Parsing, validation and payload construction for the feed builder.
// Mirrors `scripts/build_feeds.py`. Everything here is pure: no network, no
// file access, so the tests can exercise each gate directly.

// MARK: - Parsing and normalization

public enum FeedParser {

    /// Hosts that appear in hosts files but are never a threat to block.
    static let nonHosts: Set<String> = [
        "localhost", "localhost.localdomain", "local",
        "broadcasthost", "ip6-localhost", "ip6-loopback", "0.0.0.0",
    ]

    /// A bare, dotted host name in the form the feeds use. Returns `nil` for
    /// anything else: a URL, a path, a port, a wildcard, or a non-host.
    ///
    /// Each candidate must already be in canonical form. That is checked by
    /// running it through `URLNormalizer` and requiring nothing to change, so a
    /// line that the engine would reduce to a different host is rejected here
    /// rather than published under a name nothing will ever match.
    public static func canonicalHost(_ raw: String) -> String? {
        var bare = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while bare.hasSuffix(".") { bare.removeLast() }
        if bare.hasPrefix("www.") { bare.removeFirst(4) }

        guard let normalized = URLNormalizer.canonicalHost(of: bare),
              normalized == bare,
              normalized.contains("."),
              !nonHosts.contains(normalized),
              normalized.unicodeScalars.allSatisfy(isHostScalar)
        else { return nil }
        return normalized
    }

    private static func isHostScalar(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar {
        case "a"..."z", "0"..."9", ".", "-", "_": true
        default: false
        }
    }

    /// Every host in a feed body, canonicalized. Comments are stripped, and in
    /// hosts format the address column is dropped.
    public static func parse(_ body: String, format: FeedFormat) -> Set<String> {
        var hosts = Set<String>()
        for rawLine in body.components(separatedBy: .newlines) {
            let beforeComment = rawLine.components(separatedBy: "#")[0]
            let line = beforeComment.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }

            let candidates: [Substring]
            switch format {
            case .hosts:
                // "0.0.0.0 example.com": the first column is the address.
                candidates = Array(line.split(whereSeparator: \.isWhitespace).dropFirst())
            case .domains:
                candidates = [Substring(line)]
            }
            for candidate in candidates {
                if let host = canonicalHost(String(candidate)) {
                    hosts.insert(host)
                }
            }
        }
        return hosts
    }

    /// The date the feed's own header states it was last updated. Publishers
    /// format it differently, so each known form is tried in turn.
    public static func updatedAt(in body: String) -> Date? {
        let forms: [(pattern: String, format: String)] = [
            (#"^#\s*Updated:\s*(\S+)"#, "yyyy-MM-dd'T'HH:mm:ss'Z'"),
            (#"^#\s*Last modified:\s*(.+)$"#, "dd MMMM yyyy"),
        ]
        for form in forms {
            guard let captured = firstCapture(form.pattern, in: body) else { continue }
            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(identifier: "UTC")
            formatter.dateFormat = form.format
            if let date = formatter.date(from: captured.trimmingCharacters(in: .whitespaces)) {
                return date
            }
        }
        return nil
    }

    private static func firstCapture(_ pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern, options: [.anchorsMatchLines]),
              let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              match.numberOfRanges > 1,
              let range = Range(match.range(at: 1), in: text)
        else { return nil }
        return String(text[range])
    }
}

// MARK: - Validation

public enum FeedValidator {

    /// Never block these, whatever an upstream feed says. A guard hit is evidence
    /// the feed is bad, so a few hits are dropped and many reject the whole build.
    public static let guardedDomains: Set<String> = [
        "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
        "google.com", "gstatic.com", "googleapis.com",
        "microsoft.com", "windowsupdate.com", "live.com",
        "cloudflare.com", "mozilla.org", "mozilla.com",
        "github.com", "githubusercontent.com",
        "digicert.com", "letsencrypt.org", "ocsp.apple.com",
    ]

    /// Guard hits up to these thresholds are dropped as ordinary false positives.
    /// Beyond them the feed is treated as poisoned.
    public static let guardHitLimit = 5
    public static let guardHitFraction = 0.001

    /// Hosts that are a guarded domain or a subdomain of one, sorted.
    public static func guardHits(_ hosts: Set<String>) -> [String] {
        hosts.filter { host in
            var candidate = Substring(host)
            while true {
                if guardedDomains.contains(String(candidate)) { return true }
                guard let dot = candidate.firstIndex(of: ".") else { return false }
                candidate = candidate[candidate.index(after: dot)...]
            }
        }.sorted()
    }

    /// Applies every gate. Throws on anything disqualifying, and returns the
    /// non-fatal warnings. Removes guarded hosts from `hosts` in place.
    public static func validate(
        _ spec: FeedSpec,
        hosts: inout Set<String>,
        previous: FeedPayload?,
        body: String,
        now: Date = .now
    ) throws -> [String] {
        var warnings: [String] = []

        if hosts.count < spec.minEntries {
            throw FeedRejected(
                "\(spec.identifier): \(hosts.count) entries is below the floor of \(spec.minEntries)"
            )
        }

        let hits = guardHits(hosts)
        if !hits.isEmpty {
            let limit = max(Double(guardHitLimit), Double(hosts.count) * guardHitFraction)
            if Double(hits.count) > limit {
                throw FeedRejected(
                    "\(spec.identifier): \(hits.count) protected domains listed "
                    + "(e.g. \(hits.prefix(5).joined(separator: ", "))) — feed looks poisoned, refusing to publish"
                )
            }
            hosts.subtract(hits)
            warnings.append(
                "\(spec.identifier): dropped \(hits.count) protected domain(s) upstream listed: "
                + hits.prefix(5).joined(separator: ", ")
                + (hits.count > 5 ? "…" : "")
            )
        }

        if let previous {
            let before = previous.entries.count
            if before > 0, Double(hosts.count) < Double(before) * (1 - spec.maxShrink) {
                throw FeedRejected(
                    "\(spec.identifier): shrank from \(before) to \(hosts.count) entries "
                    + "(>\(Int(spec.maxShrink * 100))% loss); refusing to publish"
                )
            }
        }

        let updated = FeedParser.updatedAt(in: body)
        if updated == nil {
            warnings.append("\(spec.identifier): upstream states no update date")
        } else if let maxAge = spec.maxAgeDays, let updated {
            let age = ageInDays(from: updated, to: now)
            if age > maxAge {
                throw FeedRejected(
                    "\(spec.identifier): upstream is \(age) days old "
                    + "(limit \(maxAge)); refusing to publish stale data"
                )
            }
        }

        if spec.snapshot {
            var message = "\(spec.identifier): SNAPSHOT — upstream is no longer updated"
            if let updated {
                message += " (last change \(ageInDays(from: updated, to: now)) days ago)"
            }
            warnings.append(message)
        }

        return warnings
    }

    static func ageInDays(from date: Date, to now: Date) -> Int {
        Int(now.timeIntervalSince(date) / 86_400)
    }
}

// MARK: - Payload construction

public enum FeedBuilder {

    /// Builds the published payload. The version only moves when the set of
    /// hosts changes, so a device does not re-download identical content.
    public static func payload(
        for spec: FeedSpec,
        hosts: Set<String>,
        previous: FeedPayload?,
        now: Date = .now
    ) -> FeedPayload {
        var version = 1
        if let previous {
            version = previous.version
            if Set(previous.entries.map(\.host)) != hosts {
                version += 1
            }
        }
        return FeedPayload(
            identifier: spec.identifier,
            name: spec.name,
            version: version,
            updatedAt: isoString(now),
            entries: hosts.sorted().map { FeedEntry(host: $0, category: spec.category) }
        )
    }

    public static func isoString(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
        return formatter.string(from: date)
    }
}
