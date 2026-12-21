import Foundation
import Testing

// Every block the engine makes must reach the activity log, once, under the
// host it was made for. These tests run the same recorder the Safari handler
// calls, so a regression in the extension shows up here.
//
// Not covered here, on purpose: requests that Safari's content-blocker rules
// stop. WebKit applies those itself and reports nothing back per request, so no
// code of ours can log them. See the note on ActivityRecorder.

private let catalogEntries: [(host: String, category: ThreatCategory)] = [
    ("evil.example", .malware),
    ("phish.example", .scam),
    ("ads.example", .advertising),
    ("track.example", .tracking),
    ("clickbait.example", .clickbait),
    ("miner.example", .cryptojacking),
    ("bundle.example", .pup),
]

private func makeEngine(
    settings: ProtectionSettings = .default,
    entries: [(host: String, category: ThreatCategory)] = catalogEntries,
    allowed: [String] = [],
    blocked: [String] = []
) -> ProtectionEngine {
    ProtectionEngine(
        settings: settings,
        catalog: BlocklistCatalog(lists: [
            Blocklist(
                identifier: "test", name: "Test", version: 1, updatedAt: .now,
                entries: entries.map { BlocklistEntry(host: $0.host, category: $0.category) }
            )
        ]),
        allowlist: Allowlist(items: allowed.map { AllowlistItem(host: $0) }),
        userBlocklist: UserBlocklist(items: blocked.map { BlockedSite(host: $0) })
    )
}

/// Runs the engine on one input and records the result the way the handler does.
private func blockAndRecord(
    _ input: String,
    engine: ProtectionEngine,
    into logged: inout [BlockEvent]
) {
    let verdict = engine.evaluate(host: input)
    ActivityRecorder.record(verdict, settings: engine.settings) { logged.append($0) }
}

// MARK: - Every category is logged

@Suite("Activity log: every block is recorded")
struct ActivityLogBlockTests {

    @Test("Each blocked category is logged once, under its canonical host", arguments: [
        ("evil.example", "evil.example", ThreatCategory.malware),
        ("WWW.Phish.Example.", "phish.example", .scam),
        ("https://ads.example/banner.js?v=3", "ads.example", .advertising),
        ("track.example", "track.example", .tracking),
        ("clickbait.example:443", "clickbait.example", .clickbait),
        ("MINER.EXAMPLE", "miner.example", .cryptojacking),
        ("bundle.example/download", "bundle.example", .pup),
    ])
    func eachCategoryLogged(input: String, expectedHost: String, category: ThreatCategory) {
        var logged: [BlockEvent] = []
        blockAndRecord(input, engine: makeEngine(), into: &logged)

        #expect(logged.count == 1, "\(input) produced \(logged.count) events")
        #expect(logged.first?.host == expectedHost)
        #expect(logged.first?.category == category)
        #expect(logged.first?.decision == .block)
    }

    @Test("A site on the user's own block list is logged as blocked by the user")
    func userBlockLogged() {
        var logged: [BlockEvent] = []
        blockAndRecord("mysite.example", engine: makeEngine(blocked: ["mysite.example"]), into: &logged)

        #expect(logged.map(\.host) == ["mysite.example"])
        #expect(logged.first?.category == .userBlocked)
    }

    // The heuristic path has no list behind it, so it is the case most likely to
    // be dropped by a refactor that only handles list matches.
    @Test("A heuristic block is logged with its host")
    func heuristicBlockLogged() {
        var strict = ProtectionSettings.default
        strict.heuristicSensitivity = .strict
        var logged: [BlockEvent] = []
        blockAndRecord("verify-account.tk", engine: makeEngine(settings: strict, entries: []), into: &logged)

        #expect(logged.map(\.host) == ["verify-account.tk"])
        #expect(logged.first?.decision == .block)
        #expect(logged.first?.category != nil)
    }

    @Test("A large batch logs every block, one event each, with nothing lost")
    func largeBatchLogsEveryBlock() {
        let hosts = (0..<500).map { "ad\($0).batch.example" }
        let engine = makeEngine(entries: hosts.map { (host: $0, category: .advertising) })

        var logged: [BlockEvent] = []
        for host in hosts {
            blockAndRecord(host, engine: engine, into: &logged)
        }

        #expect(logged.count == hosts.count)
        #expect(Set(logged.map(\.host)) == Set(hosts))
    }

    @Test("Repeat visits are each recorded, not collapsed into one entry")
    func repeatsRecorded() {
        let engine = makeEngine()
        var logged: [BlockEvent] = []
        blockAndRecord("evil.example", engine: engine, into: &logged)
        blockAndRecord("evil.example", engine: engine, into: &logged)

        #expect(logged.count == 2)
    }
}

// MARK: - Nothing that is not a block is logged

@Suite("Activity log: nothing else is recorded")
struct ActivityLogSilenceTests {

    @Test("A clean site is not logged")
    func cleanNotLogged() {
        var logged: [BlockEvent] = []
        blockAndRecord("news.example", engine: makeEngine(), into: &logged)
        #expect(logged.isEmpty)
    }

    @Test("An allowlisted site is not logged, even when a list would block it")
    func allowlistedNotLogged() {
        var logged: [BlockEvent] = []
        blockAndRecord("evil.example", engine: makeEngine(allowed: ["evil.example"]), into: &logged)
        #expect(logged.isEmpty)
    }

    @Test("A site in a category the user has switched off is not logged")
    func disabledCategoryNotLogged() {
        var settings = ProtectionSettings.default
        settings.enabledCategories.remove(.malware)
        var logged: [BlockEvent] = []
        blockAndRecord("evil.example", engine: makeEngine(settings: settings), into: &logged)
        #expect(logged.isEmpty)
    }

    @Test("Nothing is logged while protection is off")
    func protectionOffNotLogged() {
        var settings = ProtectionSettings.default
        settings.isProtectionEnabled = false
        var logged: [BlockEvent] = []
        blockAndRecord("evil.example", engine: makeEngine(settings: settings), into: &logged)
        #expect(logged.isEmpty)
    }

    @Test("Nothing is logged when activity logging is off, but the block still happens")
    func loggingOffStillBlocks() {
        var settings = ProtectionSettings.default
        settings.logsActivity = false
        let engine = makeEngine(settings: settings)

        #expect(engine.evaluate(host: "evil.example").decision == .block)

        var logged: [BlockEvent] = []
        blockAndRecord("evil.example", engine: engine, into: &logged)
        #expect(logged.isEmpty)
    }
}

// MARK: - Privacy: domain only

@Suite("Activity log: domain only")
struct ActivityLogPrivacyTests {

    @Test("A block on a full URL is logged by domain, with no path or query")
    func domainOnly() throws {
        let url = URL(string: "https://evil.example/login/path?token=secret123#frag")!
        let verdict = makeEngine().evaluate(url: url)
        let event = try #require(ActivityRecorder.record(verdict, settings: .default, sink: { _ in }))

        #expect(event.host == "evil.example")

        let json = String(decoding: try JSONEncoder().encode(event), as: UTF8.self)
        #expect(!json.contains("secret123"))
        #expect(!json.contains("login"))
        #expect(!json.contains("/path"))
        #expect(!json.contains("frag"))
    }
}

// MARK: - Reports from the page's content script

@Suite("Activity log: content-script reports")
struct ActivityLogReportTests {

    @Test("A report is logged with a canonical host and the category it names")
    func reportLogged() throws {
        var logged: [BlockEvent] = []
        let event = try #require(ActivityRecorder.recordReport(
            host: "WWW.Ads.Example.", categoryRaw: "advertising", source: "Blocklist",
            settings: .default, sink: { logged.append($0) }
        ))

        #expect(logged == [event])
        #expect(event.host == "ads.example")
        #expect(event.category == .advertising)
        #expect(event.decision == .block)
        #expect(event.source == "Blocklist")
    }

    @Test("A report with an unknown category is not logged")
    func unknownCategoryNotLogged() {
        var logged: [BlockEvent] = []
        ActivityRecorder.recordReport(
            host: "ads.example", categoryRaw: "not-a-category", source: nil,
            settings: .default, sink: { logged.append($0) }
        )
        #expect(logged.isEmpty)
    }

    // A single-label name such as `localhost` is logged if the engine blocked it:
    // the recorder records the engine's decision, and the feed rules are what keep
    // such names out of the published lists.
    @Test("A report with no usable host is not logged", arguments: ["", "   "])
    func badHostNotLogged(host: String) {
        var logged: [BlockEvent] = []
        ActivityRecorder.recordReport(
            host: host, categoryRaw: "malware", source: nil,
            settings: .default, sink: { logged.append($0) }
        )
        #expect(logged.isEmpty)
    }

    @Test("A report is not logged while activity logging is off")
    func reportRespectsLoggingOff() {
        var settings = ProtectionSettings.default
        settings.logsActivity = false
        var logged: [BlockEvent] = []
        ActivityRecorder.recordReport(
            host: "ads.example", categoryRaw: "advertising", source: nil,
            settings: settings, sink: { logged.append($0) }
        )
        #expect(logged.isEmpty)
    }
}
