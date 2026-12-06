//go:build !linux && !darwin && !freebsd

package native

import "os"

func isNetworkFilesystem(*os.File) bool { return false }
