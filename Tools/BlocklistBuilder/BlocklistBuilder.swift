import Foundation

// BlocklistBuilder: builds the blocklist feeds from their upstream sources.
//
//     BlocklistBuilder --check-only                      validate, write nothing
//     BlocklistBuilder --base-url https://example/feeds  write dist/ and the index
//     BlocklistBuilder --update-bundled ...              also refresh the bundled baseline
//
// Options:
//     --base-url <url>   public URL that the output directory is served from
//     --out <dir>        output directory (default: dist)
//     --bundled <dir>    bundled baseline directory (default: Shared/Resources/Blocklists)
//     --check-only       fetch and validate only; write nothing
//     --update-bundled   also rewrite the bundled baseline (a release-time action)
//
// Every feed must clear its gates before anything is written. If any feed fails,
// nothing is published, because a partial index would make the app treat the
// missing categories as gone.

private let userAgent = "BrowseGuard-BlocklistBuilder/1"
private let requestTimeout: TimeInterval = 60

struct Options {
    var baseURL = ""
    var outDirectory = "dist"
    var bundledDirectory = "Shared/Resources/Blocklists"
    var checkOnly = false
    var updateBundled = false

    init(arguments: [String]) throws {
        var iterator = arguments.makeIterator()
        while let argument = iterator.next() {
            switch argument {
            case "--base-url": baseURL = try value(for: argument, from: &iterator)
            case "--out": outDirectory = try value(for: argument, from: &iterator)
            case "--bundled": bundledDirectory = try value(for: argument, from: &iterator)
            case "--check-only": checkOnly = true
            case "--update-bundled": updateBundled = true
            case "-h", "--help":
                print(usage)
                exit(0)
            default:
                throw UsageError("unknown option: \(argument)")
            }
        }
    }

    private func value(for flag: String, from iterator: inout IndexingIterator<[String]>) throws -> String {
        guard let next = iterator.next() else { throw UsageError("\(flag) needs a value") }
        return next
    }
}

struct UsageError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

let usage = """
    usage: BlocklistBuilder [--check-only] [--update-bundled] [--base-url <url>] \
    [--out <dir>] [--bundled <dir>]
    """

enum FetchError: Error, CustomStringConvertible {
    case allMirrorsFailed(identifier: String, errors: [String])

    var description: String {
        switch self {
        case let .allMirrorsFailed(identifier, errors):
            "all mirrors failed for \(identifier):\n" + errors.joined(separator: "\n")
        }
    }
}

/// Tries each mirror in turn. Returns the body and the mirror that served it.
func fetch(_ spec: FeedSpec) async throws -> (body: String, mirror: String) {
    var errors: [String] = []
    for mirror in spec.mirrors {
        do {
            guard let url = URL(string: mirror) else { throw UsageError("bad URL: \(mirror)") }
            var request = URLRequest(url: url, timeoutInterval: requestTimeout)
            request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
            let (data, response) = try await URLSession.shared.data(for: request)
            if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                throw UsageError("HTTP \(http.statusCode)")
            }
            let body = String(decoding: data, as: UTF8.self)
            // A mirror that serves an error page still returns 200 now and then.
            guard body.utf8.count >= 200 else {
                throw UsageError("suspiciously short body (\(body.utf8.count) bytes)")
            }
            return (body, mirror)
        } catch {
            errors.append("  \(mirror): \(error)")
        }
    }
    throw FetchError.allMirrorsFailed(identifier: spec.identifier, errors: errors)
}

func loadBundled(_ identifier: String, from directory: String) -> FeedPayload? {
    let url = URL(fileURLWithPath: directory).appendingPathComponent("\(identifier).json")
    guard let data = try? Data(contentsOf: url) else { return nil }
    return try? JSONDecoder().decode(FeedPayload.self, from: data)
}

func writeJSON<T: Encodable>(_ value: T, to url: URL) throws {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
    try FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(), withIntermediateDirectories: true
    )
    try encoder.encode(value).write(to: url, options: .atomic)
}

func run() async throws -> Int32 {
    let options = try Options(arguments: Array(CommandLine.arguments.dropFirst()))
    let now = Date.now
    let outURL = URL(fileURLWithPath: options.outDirectory)
    let bundledURL = URL(fileURLWithPath: options.bundledDirectory)

    var index: [FeedIndexEntry] = []
    var warnings: [String] = []
    var failures: [String] = []
    var totalHosts = 0

    for spec in FeedCatalog.all {
        let fetched: (body: String, mirror: String)
        do {
            fetched = try await fetch(spec)
        } catch {
            failures.append("\(error)")
            continue
        }

        var hosts = FeedParser.parse(fetched.body, format: spec.format)
        let previous = loadBundled(spec.identifier, from: options.bundledDirectory)

        do {
            warnings += try FeedValidator.validate(
                spec, hosts: &hosts, previous: previous, body: fetched.body, now: now
            )
        } catch {
            failures.append("\(error)")
            continue
        }

        let payload = FeedBuilder.payload(for: spec, hosts: hosts, previous: previous, now: now)
        totalHosts += hosts.count
        let status = spec.snapshot ? "snapshot" : "live"
        let mirrorHost = URL(string: fetched.mirror)?.host ?? fetched.mirror
        print("  \(spec.identifier)  \(formatted(hosts.count)) entries  v\(payload.version)  [\(status)]  \(spec.licence)  <- \(mirrorHost)")

        if options.checkOnly { continue }

        try writeJSON(payload, to: outURL.appendingPathComponent("\(spec.identifier)-v\(payload.version).json"))
        if options.updateBundled {
            try writeJSON(payload, to: bundledURL.appendingPathComponent("\(spec.identifier).json"))
        }

        let base = options.baseURL.hasSuffix("/") ? String(options.baseURL.dropLast()) : options.baseURL
        index.append(FeedIndexEntry(
            identifier: spec.identifier,
            version: payload.version,
            url: "\(base)/\(spec.identifier)-v\(payload.version).json",
            name: spec.name,
            attribution: spec.attribution,
            license: spec.licence,
            snapshot: spec.snapshot
        ))
    }

    if !warnings.isEmpty {
        print("\nWarnings:")
        warnings.forEach { print("  ! \($0)") }
    }

    if !failures.isEmpty {
        FileHandle.standardError.write(Data("\nFailures:\n".utf8))
        for failure in failures {
            FileHandle.standardError.write(Data("  x \(failure)\n".utf8))
        }
        // A partial publish is worse than none: the app would take a truncated
        // index as authoritative and could lose categories it already had.
        return 1
    }

    if !options.checkOnly {
        try writeJSON(FeedIndex(feeds: index), to: outURL.appendingPathComponent("feeds.json"))
        print("\nWrote \(index.count) feeds (\(formatted(totalHosts)) hosts) to \(outURL.path)")
        if options.updateBundled {
            print("Refreshed the bundled baseline in \(bundledURL.path)")
        }
    }
    return 0
}

func formatted(_ count: Int) -> String {
    count.formatted()
}

@main
struct BlocklistBuilder {
    static func main() async {
        do {
            exit(try await run())
        } catch {
            FileHandle.standardError.write(Data("BlocklistBuilder: \(error)\n".utf8))
            exit(2)
        }
    }
}
