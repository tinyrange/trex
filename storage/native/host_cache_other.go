//go:build !unix

package native

import "os"

func hostFileInode(os.FileInfo) uint64 { return 0 }
