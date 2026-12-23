// Package version holds the build identity of squall.
package version

// Version is the semantic version of the binary. It may be overridden at
// build time with -ldflags "-X github.com/giuskywalkerxyz/squall/internal/version.Version=x.y.z".
var Version = "0.1.0"

// Name is the tool name used in banners and reports.
const Name = "squall"
