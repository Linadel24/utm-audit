# UTM Audit

**[Open the live tool](https://linadel24.github.io/utm-audit/)** · No sign-in or installation required.

**Catch campaign tagging mistakes before launch.** A privacy-first, offline bulk URL validator for web analysts, marketing teams and QA.

Unlike a UTM builder that constructs one link at a time, UTM Audit checks an existing spreadsheet or pasted list of campaign URLs, including inconsistencies between rows. It does not open the URLs or send campaign data anywhere.

## Start

1. Download or clone this repository.
2. Open `index.html` in a modern browser. No installation, account, or server needed.
3. Paste links (one per line) or select a CSV, TSV or TXT file. For a table, name the URL column `url`, `link` or `ссылка`.
4. Optionally adjust required tags and source/medium allowlists under **Audit rules**.
5. Review the proposed URL and remaining findings. Export the complete CSV or a plain-text list containing only links with no remaining findings.

The interface supports English and Russian. A synthetic sample is built in. Maximum 5,000 rows and 2 million characters per audit.

## Checks

| Type | Examples |
|---|---|
| Errors | Invalid HTTP(S) URLs, missing configured tags, empty fields, duplicate UTM keys, malformed escapes, possible credentials or sensitive query parameters |
| Warnings | Duplicate URLs, unknown UTM parameters, noncanonical key casing, case/whitespace variants across rows, values outside your allowlist, UTM after a fragment |
| Notes | Dynamic advertising macros, uppercase values or embedded spaces, Metrica-specific term/content hint |
| Summary | Rows by severity, most frequent findings, observed source/medium combinations |

The default required-tag policy is source, medium and campaign. This is an editable team convention, **not** a universal requirement of every analytics platform. Original URL values are never silently normalized or rewritten. Proposed edits are shown alongside the original. Legitimate macros are reported as notes. A warning is a review signal, not proof of attribution failure. An exact repeated URL may be intentional.

Reference: [Google Analytics campaign URL guidance](https://support.google.com/analytics/answer/10917952), [Yandex Metrica tag processing](https://yandex.ru/support/metrica/ru/general/source-tags).

## Suggested repairs

For each row, UTM Audit proposes conservative, auditable edits: canonical parameter names, known unambiguous typos, identical duplicate tags, and edge whitespace. Values of source/medium/campaign can be lowercased only if explicitly enabled. You can optionally supply your own defaults for missing source, medium or campaign. The tool does not invent campaign names or choose between conflicting values. Signed/sensitive URLs, ambiguous duplicates and unsafe inputs are left for manual review. Unrelated query bytes, URL fragments and dynamic ad macros are preserved. Every proposed URL is checked again using the same policy and batch consistency checks. The CSV contains original/suggested links, actions, remaining issues and readiness flags; TXT exports only rows with no remaining findings or blockers. Even a clean link is not proof of actual attribution or destination behavior.

## CLI and CI

Node.js 20+ (no npm dependencies).

```sh
node cli.js examples/campaigns.csv > audit.csv
node cli.js examples/campaigns.csv --json > audit.json
node --test test/audit.test.js
```

The example intentionally has issues, so the first two commands return exit code 2 while still writing the report. Exit codes: 0 = no errors (warnings/notes may exist); 2 = validation errors; 1 = input error.

## Privacy and limitations

The browser audit runs locally with no analytics, API calls, URL visits, persistence, or external dependencies. The source links in the footer are ordinary documentation links; opening them is optional. CSV reports contain input URLs and may include sensitive values: share only with authorized recipients. Fields that might trigger spreadsheet formulas are escaped. Privacy checks are heuristics, not a comprehensive secret/PII scanner. This tool cannot validate redirects, final URLs, actual ad macro expansion, analytics goal firing, or conversions. Verify these separately in an approved test environment.

## Русская версия

Локальный инструмент для массовой проверки UTM-меток перед запуском РК. Откройте `index.html`, вставьте список URL или загрузите CSV/TSV. Режимы проверки, список разрешённых источников и каналов, результаты и экспорт работают без отправки данных. Переключатель языка — в верхней части страницы.

## Roadmap / contributions

Ideas: named policy presets, XLSX import without transmitting data, comparison of two media plans, incremental validation rules for custom taxonomies. Please open an issue for a reproducible problem using synthetic or redacted URLs, never client data. Contributions welcome: add a minimal test with fixes.

MIT license. This is an independent project, not affiliated with Google, Yandex, OpenAI or any advertising platform.
