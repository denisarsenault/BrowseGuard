import Foundation
import Testing

// The feed builder's gates, ported from scripts/test_build_feeds.py. No network:
// each test feeds a body or a host set straight into the rule under test.
//
// The point of these is that a bad upstream cannot reach users. Each gate has a
// test that fails if the gate is removed or loosened.

private func makeSpec(
    minEntries: Int = 3,
    maxAgeDays: Int? = nil,
    snapshot: Bool = false
) -> FeedSpec {
    FeedSpec(
        identifier: "test",
        name: "Test",
        category: "malware",
        mirrors: ["https://example.invalid/list.txt"],
        format: .domains,
        minEntries: minEntries,
        attribution: "test",
        licence: "MIT",
        maxAgeDays: maxAgeDays,
        snapshot: snapshot
    )
}

private func utcDate(_ year: Int, _ month: Int, _ day: Int) -> Date {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: "UTC")!
    return calendar.date(from: DateComponents(year: year, month: month, day: day))!
}

// MARK: - Canonical hosts

@Suite("Feed host canonicalization")
struct FeedCanonicalHostTests {

    // Must agree with URLNormalizer.canonicalHost, or rules never match.
    @Test("Normalizes case, trailing dot, www, and whitespace")
    func normalizes() {
        #expect(FeedParser.canonicalHost("WWW.Example.COM") == "example.com")
        #expect(FeedParser.canonicalHost("example.com.") == "example.com")
        #expect(FeedParser.canonicalHost("  sub.example.com  ") == "sub.example.com")
    }

    @Test("Rejects non-hosts")
    func rejectsNonHosts() {
        for bad in ["", "localhost", "broadcasthost", "0.0.0.0", "com", "no-dot"] {
            #expect(FeedParser.canonicalHost(bad) == nil, "\(bad)")
        }
    }

    @Test("Rejects junk characters and URL forms")
    func rejectsJunk() {
        for bad in ["exa mple.com", "http://example.com", "exa|mple.com", "*.example.com", "host:8080"] {
            #expect(FeedParser.canonicalHost(bad) == nil, "\(bad)")
        }
    }

    @Test("Keeps IP literals, which urlhaus lists for command-and-control hosts")
    func keepsIPLiterals() {
        #expect(FeedParser.canonicalHost("192.0.2.14") == "192.0.2.14")
    }
}

// MARK: - Parsing

@Suite("Feed parsing")
struct FeedParsingTests {

    @Test("Domains format skips comments and blank lines")
    func domainsFormat() {
        let body = "# Title: x\n# Updated: 2026-01-01T00:00:00Z\n\nevil.example\nbad.example\n"
        #expect(FeedParser.parse(body, format: .domains) == ["evil.example", "bad.example"])
    }

    @Test("Hosts format drops the address column and the localhost entries")
    func hostsFormat() {
        let body = "# comment\n0.0.0.0 evil.example\n127.0.0.1 bad.example\n0.0.0.0 localhost\n"
        #expect(FeedParser.parse(body, format: .hosts) == ["evil.example", "bad.example"])
    }

    @Test("A trailing comment is stripped")
    func trailingComment() {
        #expect(FeedParser.parse("evil.example # why\n", format: .domains) == ["evil.example"])
    }

    @Test("Upstream 'Updated' header in ISO form, read as UTC")
    func isoHeader() throws {
        let parsed = try #require(FeedParser.updatedAt(in: "# Updated: 2026-09-21T12:07:05Z\n"))
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: parsed)
        #expect([parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second]
                == [2026, 9, 21, 12, 7, 5])
    }

    @Test("Upstream 'Last modified' header in long-date form")
    func longDateHeader() throws {
        let parsed = try #require(FeedParser.updatedAt(in: "# Last modified: 05 March 2025\n"))
        #expect(utcDate(2025, 3, 5) == parsed)
    }

    @Test("No date header gives no date")
    func absentHeader() {
        #expect(FeedParser.updatedAt(in: "# no date here\n") == nil)
    }
}

// MARK: - Guards

@Suite("Protected domains")
struct FeedGuardTests {

    @Test("Matches a guarded domain and its subdomains")
    func matchesExactAndSubdomains() {
        let hits = FeedValidator.guardHits(["apple.com", "ocsp.apple.com", "evil.example"])
        #expect(hits == ["apple.com", "ocsp.apple.com"])
    }

    // `notapple.com` and a domain that merely contains apple.com as a label are
    // real threats, and must not be caught by the guard.
    @Test("Does not match lookalikes")
    func doesNotMatchLookalikes() {
        #expect(FeedValidator.guardHits(["notapple.com", "apple.com.phish.tk", "myapple.com"]).isEmpty)
    }
}

// MARK: - Validation gates

@Suite("Feed validation gates")
struct FeedValidationTests {

    @Test("Below the entry floor is rejected")
    func belowFloor() {
        var hosts: Set<String> = ["a.example", "b.example"]
        #expect(throws: FeedRejected.self) {
            try FeedValidator.validate(makeSpec(minEntries: 100), hosts: &hosts, previous: nil, body: "")
        }
    }

    @Test("A few guard hits are dropped, not fatal")
    func fewGuardHitsDropped() throws {
        var hosts = Set((0..<50).map { "evil\($0).example" }).union(["apple.com"])
        let warnings = try FeedValidator.validate(makeSpec(), hosts: &hosts, previous: nil, body: "")
        #expect(!hosts.contains("apple.com"))
        #expect(hosts.count == 50)
        #expect(warnings.contains { $0.contains("dropped 1 protected") })
    }

    @Test("Many guard hits reject the whole feed")
    func manyGuardHitsReject() {
        var hosts: Set<String> = [
            "apple.com", "google.com", "microsoft.com", "github.com",
            "cloudflare.com", "mozilla.org", "live.com", "evil.example",
        ]
        do {
            _ = try FeedValidator.validate(makeSpec(), hosts: &hosts, previous: nil, body: "")
            Issue.record("a feed full of protected domains was accepted")
        } catch let error as FeedRejected {
            #expect(error.message.contains("poisoned"))
        } catch {
            Issue.record("unexpected error: \(error)")
        }
    }

    @Test("A sudden shrink is rejected")
    func suddenShrink() {
        let previous = FeedPayload(
            identifier: "test", name: "Test", version: 1, updatedAt: "",
            entries: (0..<1000).map { FeedEntry(host: "h\($0).example", category: "malware") }
        )
        var hosts: Set<String> = ["a.example", "b.example", "c.example"]
        do {
            _ = try FeedValidator.validate(makeSpec(), hosts: &hosts, previous: previous, body: "")
            Issue.record("a shrink of more than half was accepted")
        } catch let error as FeedRejected {
            #expect(error.message.contains("shrank"))
        } catch {
            Issue.record("unexpected error: \(error)")
        }
    }

    @Test("Growth is accepted")
    func growthIsFine() throws {
        let previous = FeedPayload(
            identifier: "test", name: "Test", version: 1, updatedAt: "",
            entries: [FeedEntry(host: "a.example", category: "malware")]
        )
        var hosts = Set((0..<500).map { "h\($0).example" })
        _ = try FeedValidator.validate(makeSpec(), hosts: &hosts, previous: previous, body: "")
    }

    @Test("A stale upstream is rejected when freshness is enforced")
    func staleUpstream() {
        var hosts: Set<String> = ["a.e", "b.e", "c.e"]
        let body = "# Updated: 2020-01-01T00:00:00Z\n"
        do {
            _ = try FeedValidator.validate(
                makeSpec(maxAgeDays: 7), hosts: &hosts, previous: nil, body: body,
                now: utcDate(2026, 6, 1)
            )
            Issue.record("a stale upstream was accepted")
        } catch let error as FeedRejected {
            #expect(error.message.contains("stale"))
        } catch {
            Issue.record("unexpected error: \(error)")
        }
    }

    @Test("A snapshot feed warns instead of failing")
    func snapshotWarns() throws {
        var hosts: Set<String> = ["a.e", "b.e", "c.e"]
        let body = "# Updated: 2020-01-01T00:00:00Z\n"
        let warnings = try FeedValidator.validate(
            makeSpec(maxAgeDays: nil, snapshot: true), hosts: &hosts, previous: nil, body: body,
            now: utcDate(2026, 6, 1)
        )
        #expect(warnings.contains { $0.contains("SNAPSHOT") })
    }
}

// MARK: - Versioning and output

@Suite("Feed versioning and output")
struct FeedVersioningTests {

    @Test("Identical content keeps the version")
    func identicalKeepsVersion() {
        let previous = FeedPayload(
            identifier: "test", name: "Test", version: 7, updatedAt: "",
            entries: [FeedEntry(host: "a.example", category: "malware")]
        )
        let payload = FeedBuilder.payload(for: makeSpec(), hosts: ["a.example"], previous: previous)
        #expect(payload.version == 7)
    }

    @Test("Changed content bumps the version")
    func changedBumpsVersion() {
        let previous = FeedPayload(
            identifier: "test", name: "Test", version: 7, updatedAt: "",
            entries: [FeedEntry(host: "a.example", category: "malware")]
        )
        let payload = FeedBuilder.payload(
            for: makeSpec(), hosts: ["a.example", "b.example"], previous: previous
        )
        #expect(payload.version == 8)
    }

    @Test("Entries are sorted, for stable diffs")
    func sortedEntries() {
        let payload = FeedBuilder.payload(for: makeSpec(), hosts: ["c.example", "a.example", "b.example"], previous: nil)
        #expect(payload.entries.map(\.host) == ["a.example", "b.example", "c.example"])
    }

    @Test("The feed catalog matches the Python builder's feed list")
    func catalogMatchesPython() {
        #expect(FeedCatalog.all.map(\.identifier) == ["malware", "scam", "cryptojacking", "pup"])
        #expect(FeedCatalog.all.filter(\.snapshot).map(\.identifier) == ["cryptojacking", "pup"])
    }
}
