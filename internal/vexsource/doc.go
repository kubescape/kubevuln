// Package vexsource provides ingestion of external VEX sources.
//
// Source.Fetch retrieves and validates an external VEX document. OpenVEX is
// the default format for backward compatibility; CSAF can be selected
// explicitly. BatchDocument stages a validated document for Grype consumption.
// Subscriptions periodically refreshes VEXSource status and stages current
// documents for matching image repositories.
package vexsource
