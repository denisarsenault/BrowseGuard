import Foundation
import Testing
import WebKit

// Proves, for every address in the bundled blocklists, that BrowseGuard blocks
// it. Runs against the real bundled feeds, loaded the way the app loads them.
//
// Two enforcement paths, each checked against its own rule:
//
// - Navigation and the engine (every category): the engine must return a block
//   for each address, and for each subdomain of it.
// - WebKit content blocker (advertising, tracking, clickbait, cryptojacking,
//   PUP, malware, the user's own list): every address must have a compiled rule,
//   and WebKit must accept the whole rule list. Phishing is excluded from the
//   content blocker by design; see ContentRuleCompiler.contentBlockerCategories.
//
// These tests do not contact any host. Nothing here opens a connection.

private final class BundleAnchor {}

private func bundledCatalog() -> BlocklistCatalog {
    let updater = BlocklistUpdater(bundle: Bundle(for: BundleAnchor.self))
    return BlocklistCatalog(lists: updater.loadBundledLists())
}

@Suite("Bundled blocklists: every address is blocked")
struct BlocklistCoverageTests {

    @Test("All bundled feeds load")
    func allFeedsLoad() {
        let lists = BlocklistUpdater(bundle: Bundle(for: BundleAnchor.self)).loadBundledLists()
        #expect(lists.count == BlocklistUpdater.bundledFeedNames.count)
        #expect(bundledCatalog().allEntries.count > 18_000)
    }

    @Test("Every bundled address is canonical, so the engine can match it")
    func bundledAddressesAreCanonical() {
        var noncanonical: [String] = []
        for entry in bundledCatalog().allEntries {
            if URLNormalizer.canonicalHost(of: entry.host) != entry.host {
                noncanonical.append(entry.host)
            }
        }
        #expect(noncanonical.isEmpty, "\(noncanonical.prefix(10))")
    }

    @Test("Every bundled address is blocked by the engine, in its own category")
    func everyAddressBlockedByEngine() {
        let catalog = bundledCatalog()
        let engine = ProtectionEngine(settings: .default, catalog: catalog, allowlist: .empty)

        var failures: [String] = []
        for entry in catalog.allEntries {
            let verdict = engine.evaluate(host: entry.host)
            if verdict.decision != .block || verdict.category == nil {
                failures.append("\(entry.host) → \(verdict.decision.rawValue)")
            }
        }
        #expect(failures.isEmpty, "\(failures.count) addresses not blocked, e.g. \(failures.prefix(10))")
    }

    @Test("Every bundled address is blocked for every subdomain as well")
    func everySubdomainBlocked() {
        let catalog = bundledCatalog()
        let engine = ProtectionEngine(settings: .default, catalog: catalog, allowlist: .empty)

        var failures: [String] = []
        for entry in catalog.allEntries {
            let subdomain = "www.\(entry.host)"
            if engine.evaluate(host: subdomain).decision != .block {
                failures.append(subdomain)
            }
        }
        #expect(failures.isEmpty, "\(failures.count) subdomains not blocked, e.g. \(failures.prefix(10))")
    }

    @Test("Every address in a WebKit-enforced category has a compiled rule")
    func everyWebKitAddressHasRule() {
        let catalog = bundledCatalog()
        let rules = ContentRuleCompiler.compile(catalog: catalog, settings: .default, allowlist: .empty)
        let compiledFilters = Set(rules.filter { $0.action.type == "block" }.map(\.trigger.urlFilter))

        var missing: [String] = []
        var expected = 0
        for entry in catalog.allEntries where ContentRuleCompiler.contentBlockerCategories.contains(entry.category) {
            expected += 1
            let escaped = NSRegularExpression.escapedPattern(for: entry.host)
            let filter = "^https?://([^/]+\\.)?\(escaped)[:/]"
            if !compiledFilters.contains(filter) {
                missing.append(entry.host)
            }
        }

        #expect(missing.isEmpty, "\(missing.count) addresses have no rule, e.g. \(missing.prefix(10))")
        #expect(rules.filter { $0.action.type == "block" }.count == expected)
    }

    @Test("Phishing addresses are blocked by the engine, not left to the content blocker")
    func phishingIsEngineOnly() {
        let catalog = bundledCatalog()
        let phishing = catalog.allEntries.filter { $0.category == .scam }
        #expect(!phishing.isEmpty)
        #expect(!ContentRuleCompiler.contentBlockerCategories.contains(.scam))

        let rules = ContentRuleCompiler.compile(catalog: catalog, settings: .default, allowlist: .empty)
        let hosts = Set(rules.compactMap { rule -> String? in
            guard rule.action.type == "block" else { return nil }
            return rule.trigger.urlFilter
        })
        for entry in phishing.prefix(500) {
            let escaped = NSRegularExpression.escapedPattern(for: entry.host)
            #expect(!hosts.contains("^https?://([^/]+\\.)?\(escaped)[:/]"))
        }
    }

    @MainActor
    @Test("WebKit accepts the whole compiled rule list")
    func webKitCompilesTheList() async throws {
        let rules = ContentRuleCompiler.compile(catalog: bundledCatalog(), settings: .default, allowlist: .empty)
        let json = String(decoding: try JSONEncoder().encode(rules), as: UTF8.self)

        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("coverage-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let store = try #require(WKContentRuleListStore(url: directory))
        let list = try await store.compileContentRuleList(forIdentifier: "coverage", encodedContentRuleList: json)
        #expect(list != nil)
    }
}
