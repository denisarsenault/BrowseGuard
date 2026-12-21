import Foundation

/// The one place a block becomes an activity-log entry.
///
/// The web extension handler calls this for every navigation verdict and every
/// report from a page's content script. Keeping the rule in one function means
/// the tests exercise the code that runs in the extension, not a copy of it.
///
/// What is and is not logged, and why:
///
/// - Only the host is recorded, never the URL, path, query, or page title.
/// - Hosts are canonicalized first, so `WWW.Ads.Example.` and `ads.example` are
///   one entry, not two.
/// - Nothing is logged while `logsActivity` is off, and nothing is logged for a
///   verdict that does not block or warn.
/// - Safari's content-blocker rules are applied by WebKit, which does not report
///   individual requests back to any extension. Requests stopped that way are not
///   visible here, so the log covers navigations and content-script reports.
public enum ActivityRecorder {

    /// Logs a verdict that blocks or warns. Returns the event written, or `nil`
    /// when nothing was logged.
    @discardableResult
    public static func record(
        _ verdict: Verdict,
        settings: ProtectionSettings,
        at timestamp: Date = .now,
        sink: (BlockEvent) -> Void = { _ = EventLogStore.append($0) }
    ) -> BlockEvent? {
        guard settings.logsActivity,
              let event = BlockEvent(verdict: verdict, at: timestamp),
              let host = URLNormalizer.canonicalHost(of: event.host)
        else { return nil }

        let canonical = BlockEvent(
            id: event.id,
            host: host,
            category: event.category,
            decision: event.decision,
            severity: event.severity,
            timestamp: event.timestamp,
            source: event.source,
            wasBypassed: event.wasBypassed
        )
        sink(canonical)
        return canonical
    }

    /// Logs a block a page's content script reported. Returns the event written,
    /// or `nil` when logging is off or the report is not one we can record.
    @discardableResult
    public static func recordReport(
        host rawHost: String,
        categoryRaw: String,
        source: String?,
        settings: ProtectionSettings,
        at timestamp: Date = .now,
        sink: (BlockEvent) -> Void = { _ = EventLogStore.append($0) }
    ) -> BlockEvent? {
        guard settings.logsActivity,
              let host = URLNormalizer.canonicalHost(of: rawHost),
              let category = ThreatCategory(rawValue: categoryRaw)
        else { return nil }

        let event = BlockEvent(
            host: host,
            category: category,
            decision: .block,
            severity: category.severity,
            timestamp: timestamp,
            source: source
        )
        sink(event)
        return event
    }
}
