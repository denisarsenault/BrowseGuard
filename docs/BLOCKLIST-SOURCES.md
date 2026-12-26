# Blocklist sources and licences

This records where each BrowseGuard blocklist comes from, the terms that apply
to it, and what that means for a paid App Store release. It was checked against
the upstream sites on the dates noted. Re-check before each release, because
upstream terms change.

**Not legal advice.** The commercial questions below need a decision and,
where marked, a written licence from the rights holder.

## Summary

| Feed | Upstream data | Upstream terms | Commercial use in a paid app |
| --- | --- | --- | --- |
| `malware` | abuse.ch URLhaus, via malware-filter | ToS §4.1 requires a paid Spamhaus subscription for commercial use. §7.3 forbids derivative works without consent. | **Not cleared.** Needs a paid subscription and consent, or removal. |
| `scam` | malware-filter phishing-filter: OpenPhish, IPThreat, PhishTank | OpenPhish prohibits commercial use and redistribution. PhishTank allows commercial API use, data under CC BY-SA 2.5. IPThreat not checked. | **Not cleared.** OpenPhish needs a written licence. PhishTank needs attribution and a ShareAlike decision. |
| `cryptojacking` | hoshsadiq/adblock-nocoin-list | MIT | **Cleared with attribution.** MIT requires the copyright notice to ship with the list. |
| `pup` | malware-filter pup-filter, from malware-discoverer | malware-filter repo is MIT/CC0. Upstream malware-discoverer licence not verified. Frozen since May 2023. | **Unverified.** Check the upstream licence before shipping. |
| `advertising`, `tracking`, `clickbait` | Hand-written baseline in this repo | Ours (hand-written, confirmed by owner) | **Cleared.** |

The README previously said every source was "permissively licensed and safe to
redistribute in a paid App Store app." That is **not true** for `malware`,
`scam`, or `pup`, and the README has been corrected.

## Per-source detail

### malware: abuse.ch URLhaus (via malware-filter urlhaus-filter)

- Repo: https://gitlab.com/malware-filter/urlhaus-filter (MIT and CC0 for the
  filter tooling).
- Data: URLhaus, operated by abuse.ch and Spamhaus.
- Terms: https://abuse.ch/terms-of-use/
  - §4.1: commercial use of URLhaus "may require a paid subscription," managed
    by Spamhaus.
  - §4.2: commercial users may qualify for free use only after six months of
    contribution and a review.
  - §7.3: no copying, adapting, or making derivative works of the platform
    without express consent.
  - §3.4: only Feodo Tracker, SSL Blacklist and YARAify are CC0. **URLhaus is
    not CC0.**
- Commercial route: a Spamhaus commercial subscription. A 30-day trial exists.
  No public price was found; a quote must come from Spamhaus sales.
- Note: the MIT licence on urlhaus-filter covers the tooling, not the URLhaus
  data it contains.

### scam: phishing-filter (OpenPhish, IPThreat, PhishTank)

- Repo: https://gitlab.com/malware-filter/phishing-filter (MIT and CC0 for the
  tooling).
- **OpenPhish.** Terms: https://openphish.com/terms.html
  - "You agree not to use any part of the Services for any commercial purposes,
    including ... product development, automation, customer protection, or
    other business functions."
  - Data may not be "distribute[d], display[ed], disclose[d], create[d]
    derivative works" or made available to third parties without written
    consent.
  - The Community Feed is listed as "Commercial Use: Limited." Commercial use
    needs a Premium or Platinum feed, by contacting OpenPhish.
  - **BrowseGuard is a paid product that ships this data to users. This is
    prohibited without a written licence.**
- **PhishTank.** https://phishtank.org/faq.php: "Is it OK to use the API for
  both commercial and non-commercial uses? Yes, it is OK." The data is free to
  everyone.
  - The data licence is Creative Commons Attribution-ShareAlike 2.5
    (https://data.phishtank.com/privacy.php). Attribution is required. ShareAlike
    may require derived data to carry the same licence. Decide with counsel
    whether a compiled list counts as a derivative.
- **IPThreat.** Terms not checked.
- **Problem for the build.** The malware-filter phishing-filter feed merges
  these sources and does not separate them. We cannot drop only the OpenPhish
  hosts without rebuilding from PhishTank directly.

### cryptojacking: adblock-nocoin-list

- Repo: https://github.com/hoshsadiq/adblock-nocoin-list
- Licence: MIT (shown on the repo page).
- Requirement: the MIT copyright notice must be included in copies or
  substantial portions. The app does not show one yet.
- Cleared for commercial use once that notice ships.

### pup: malware-filter pup-filter (malware-discoverer)

- Repo: https://gitlab.com/malware-filter/pup-filter (MIT and CC0 for the
  tooling).
- Data upstream: https://github.com/zhouhanc/malware-discoverer, migrating to
  malwarediscoverer.com. The upstream licence was not verified.
- Status: daily updates paused since 2023-05-10. Frozen snapshot, labelled as
  such in the app.
- Action: verify the malware-discoverer licence before shipping `pup`.

### advertising, tracking, clickbait: hand-curated baseline

- Created in the initial commit (`84ee751`). About 110 hosts.
- Hand-written, confirmed by the owner. Cleared for commercial use.

## Options for `scam`

**Option A: licence OpenPhish.** Keep the current list. Get a written commercial
licence from OpenPhish (Premium or Platinum feed, or a custom agreement). Cost
unknown; OpenPhish's feed pages say "Contact Us." Until the licence is signed,
the feed stays unlicensed.

**Option B: PhishTank only.** Rebuild `scam` from PhishTank's downloads, under
CC BY-SA 2.5 attribution. Measured on one snapshot (2026-12-25, 39,984 verified
rows):

| | Hosts |
| --- | --- |
| PhishTank unique hosts | 13,868 |
| Current `scam` feed | 16,698 |
| Present in both | 10,247 |
| PhishTank only | 3,621 |
| Current-only (dropped under B) | ~6,451 |

So option B gives up about 6,450 hosts (roughly 39% of the current list) that
came only from OpenPhish or IPThreat. It keeps everything that is legally
usable. Automated fetching needs a PhishTank application key, which means an
account registration. Without a key, downloads are limited to a few a day.
PhishTank's FAQ says commercial API use is OK, but its data is CC BY-SA 2.5.
Decide with counsel whether a compiled list is a derivative.

## Decisions needed before a paid release

1. **URLhaus (`malware`).** Buy a Spamhaus commercial subscription, obtain
   written consent, or remove the feed. Removing it leaves malware domains
   unblocked by the app.
2. **`scam`.** Choose option A or B above.
3. **PhishTank ShareAlike.** Decide whether a compiled list is a derivative.
4. **MIT notices.** Add a notice screen or file that carries the NoCoin
   copyright and the other MIT attributions.
5. **Public feed.** The hosted feed at
   https://denisarsenault.github.io/BrowseGuard/feeds.json already publishes
   the URLhaus and phishing data publicly. Until the decisions above are made,
   that is redistribution of unlicensed data.

## Open questions for the owner

- Is a paid Spamhaus subscription acceptable on budget, or should `malware` be
  removed?
- For `scam`, is losing about 6,450 OpenPhish-only hosts (option B) acceptable
  while option A is pending?

## Attribution text (for the app, once decided)

- Phishing data: PhishTank (https://www.phishtank.com), CC BY-SA 2.5.
- Cryptominer data: adblock-nocoin-list, MIT, copyright its authors.
- Malware data: URLhaus (https://urlhaus.abuse.ch), subject to abuse.ch terms.
