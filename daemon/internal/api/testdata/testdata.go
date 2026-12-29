// SPDX-License-Identifier: MPL-2.0

// Package testdata embeds the examples that the tests of another package
// read: CI also runs the test binaries outside their source directory.
package testdata

import _ "embed"

// SettingsRecords is also read by the tests of the interface.
//
//go:embed settings_records.json
var SettingsRecords []byte
