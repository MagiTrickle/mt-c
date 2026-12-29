# Text rule-set import using existing mt-c rule types

## Design

Importing rules from Meta / Surge / Loon / Shadowrocket / Stash text lists
does **not** create new configurable rule types. mt-c retains the existing
`domain`, `namespace`, `wildcard`, `regex`, `subnet`, and `subnet6`.

| External rule | Existing mt-c type | Meaning |
| --- | --- | --- |
| `DOMAIN,example.com` | `domain` | Exact domain |
| `DOMAIN-SUFFIX,example.com` | `namespace` | Domain and subdomains |
| `DOMAIN-KEYWORD,openai` | `wildcard` | Like `*openai*` |
| `DOMAIN-WILDCARD,*.example.com` | `wildcard` | Source wildcard |
| `DOMAIN-REGEX,expression` | `regex` | PCRE2 |
| `IP-CIDR,192.0.2.0/24` | `subnet` | Existing IP routing |
| `IP-CIDR6,2001:db8::/32` | `subnet6` | Existing IPv6 routing |

`HOST`, `HOST-SUFFIX`, `HOST-KEYWORD` and `IP6-CIDR` are accepted aliases.

Keyword and source wildcard records map to the existing `wildcard` rule
type. For example, `DOMAIN-KEYWORD,openai` becomes a runtime pattern
equivalent to `*openai*`. Both manually entered and imported wildcards
treat the dot literally. Manual patterns are case-sensitive and treat
backslashes literally. Imported patterns use a runtime-only `@mtc:`
marker for ASCII case folding and backslash escaping. The importer
escapes any keyword `*`, `?` or backslash to keep it literal. An escaped
operator stays literal even if the DNS presentation name itself contains
a backslash. The marker is never persisted as a separate rule type.

Only `DOMAIN-REGEX` among typed records invokes PCRE2. Bare rules retain
their existing type inference.

## Source identity and user overrides

The subscription cache retains a canonical `TYPE,value` record as each
downloaded rule's stable **source identity**. This distinguishes identical
values from different external types and preserves IDs and user overrides
across refreshes and restart. At runtime, a recognized source prefix is
removed or converted according to the current *existing* rule type.
If an imported keyword's type is manually overridden to `namespace`, its
runtime value is `openai`, not `*openai*`. The WebUI displays the imported
keyword as `*openai*` when its effective type is `wildcard`.

Typed import preserves the subscription schema. Local compiled lists are
only available to user groups. Older versions might not understand typed
canonical source lines in an exported subscription cache.

## Supported text source and validation

Use the complete text rule-set, such as `meta/ai.list` in the
QuixoticHeart/rule-set `ruleset` branch. The split `meta/domain/ai.list`
omits keyword rules.

All text sources are parsed one physical line at a time. A leading UTF-8 BOM
and LF, CRLF or CR endings work, including a final line without a newline.
Empty lines and whole-line `#`, `;`, `//` comments are skipped after trimming
whitespace, before splitting on commas or applying rule-length limits.
`#DOMAIN,flathub.org` and `##DOMAIN,flathub.org` therefore import **nothing**;
their comma-separated tails are part of the comment. A `#` inside a rule,
such as `DOMAIN-REGEX,^foo#bar$`, remains part of its payload.
`DOMAIN-REGEX` expressions retain all text after the first comma,
including quantifier commas. Optional upstream policy labels are ignored:
the interface/profile/priority from the mt-c subscription take precedence.
`no-resolve` is accepted only as a final IP modifier; `src` is unsupported.

**Import is best-effort and silent.** Unsupported types, unknown names in a
recognized typed source, malformed records (including empty wildcard/keyword
patterns), unsupported flags and non-record lines are skipped **as whole
lines**. Their payloads and nested conditions never fall back to legacy
comma tokenization. Compatible records before and after skipped lines are
imported; there are no per-record warnings, UI notices, counters or error
responses.

### Mixed lists

Bare domains, wildcards, IP addresses/subnets and regex patterns can coexist
with typed records. Each typed record occupies its own physical line; its
presence does not discard ordinary rules on other lines. For example:

```text
cluster.wtf
xda-developers.com,xdaimages.com
#DOMAIN,disabled.example
DOMAIN, flathub.org
*.example.net
192.0.2.0/24,2001:db8::/32
^regex\.example$
DOMAIN-REGEX,^a[0-9]{1,3}\.example$
```

Bare entries keep their original spelling, type inference and source identity.
In particular, `example.com` and `DOMAIN,example.com` remain distinct rules.
First-occurrence ordering, deduplication, IDs and explicit user exceptions for
surviving identities are preserved across refreshes.

Two ambiguities have explicit rules when a source contains a known rule name
before the first comma of a non-comment line, including unsupported or
malformed records. A bare name without a comma does not activate this guard:

- An ordinary comma list must begin with a valid dotted domain, wildcard or
  IP address/subnet, ignoring empty fields. Thus `a.example,b.example` works,
  while `UNKNOWN-TYPE,payload` is skipped whole. A single-label list such as
  `printer,router` is indistinguishable from an unknown record in this context;
  put those names on separate lines or use explicit `DOMAIN-SUFFIX` records.
- A bare regex must contain explicit regex syntax (one of
  `^ $ \ [ ] ( ) { } | + * ?`) and pass normal type detection. This accepts
  `^example\.com$` and `foo[.]com` without treating metadata such as `rules:`
  or prose without regex syntax as regex. Use `DOMAIN-REGEX` for other
  expressions and for **any regex containing commas**; it preserves the
  complete payload.

Sources without recognized typed records retain legacy comma tokenization
and inference, including single-label lists. Commented typed records never
activate the mixed-source ambiguity rules. Recognition uses exact known
names, not a general uppercase or hyphen heuristic.

A source containing only skipped records successfully produces an empty list.
Refresh publishes the successfully parsed subset, including an empty subset;
it does not keep stale downloaded rules merely because some records were
skipped. IDs and overrides for surviving compatible rules remain stable.

Allocation failures, cancellation, download errors and resource-limit failures
are still genuine operation failures. No incomplete candidate is published
on these failures. Existing limits remain (8 MiB fetch, 100k accepted rules,
4096 bytes per typed/ambiguous record or individual plain entry, not per
entire plain comma list). Skipping a malformed record is not a reason to hide
network or resource failures.

This imports a common **text rule-set subset**, not full client configs,
YAML/JSON, MRS/SRS or nested rule providers. `GEOIP`, `GEOSITE`, process rules,
ASN rules and logical rules are skipped, not approximated or executed.
See [mihomo-rule-coverage.md](mihomo-rule-coverage.md).

## Preparing a CIDR subscription

If a provider lists many adjacent subnets with the same routing policy,
combine them on a computer before serving a **new** subscription.
Use Python 3.8+ with `sqlite3` and a filesystem that supports hard links.
The temporary sort index uses disk space in the output directory. No
Python or SQLite installation is needed on the router.

```sh
python3 tools/compile_cidr.py networks.txt feed.txt
```

Use `-` for standard input. Supply either one address or CIDR per line, or
typed lines such as `IP-CIDR,192.0.2.0/25` and `IP-CIDR6,2001:db8::/64`.
Empty lines and whole-line comments starting with `#`, `;` or `//` are
ignored. Mixed formats, host bits in a network address, modifiers, extra
fields and unknown types cause an error. The command never overwrites a file.

For example, `192.0.2.0/25` and `192.0.2.128/25` become
`IP-CIDR,192.0.2.0/24`. Gaps are preserved. The tool retains every distinct
`/32` and `/128`, even inside a network, since timed DNS updates can touch
those keys. A default route takes two `/1` entries in the kernel.

Serve the resulting text at your own subscription URL and regenerate it
when the source changes. Keep policies in separate files. Use only active
entries with no individual overrides. Aggregation changes the source keys
and order, so existing rule IDs and exceptions cannot be transferred.
Keep the original list for edits. Check the resulting policy before use.

The output must fit 100,000 subscription rows and 65,536 entries per
address family. Other rules and dynamic DNS entries in the same set also
need capacity. Leave room for these when sizing the feed. Scattered
addresses may give no reduction at all.

## Tests

C regression tests cover the typed parser, literal-dot keywords, case folding,
literal keyword metacharacters, imported glob semantics, legacy behavior,
cache restore, override persistence and runtime projection. Coverage includes
all known Mihomo names, malformed records between valid ones, successful empty
refreshes, mixed-format combinations, whole-line comments with commas,
stable refresh identities, and atomic cancellation/size-limit failures.
`test_subparse_combinations` checks 5,760 deterministic source combinations:
ordered fragment pairs, LF/CRLF/CR, BOM, final-newline presence and typed-record
placement, plus commented/malformed records that must or must not activate
the ambiguity guard. Expected rules are independent fixture data.
Large-list tests cover exact 4096/4097-byte and 100000/100001-rule boundaries,
canonical alias expansion, unchanged old rules on failed refresh, and
deterministic cancellation inside a CSV line.
A dedicated executable intercepts PCRE2 and asserts zero compile/match calls
for typed keyword and source wildcard rules. Frontend tests assert the absence
of new configurable rule types. Router throughput improvement is not claimed
without benchmarks.
