// Package report replaces the report writers (table, template, SARIF, SPDX,
// GitHub). The scan service uses the schema version; the wrapper writes
// CycloneDX through package report/cyclonedx.
package report

const SchemaVersion = 2
