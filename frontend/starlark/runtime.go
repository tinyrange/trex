package starlarkfrontend

import (
	hexenc "encoding/hex"
	"fmt"
	"io"
	"maps"
	"math/big"
	"strings"
	"time"

	"github.com/tinyrange/trex/archive/adcr"
	"github.com/tinyrange/trex/archive/aea"
	"github.com/tinyrange/trex/archive/apk"
	"github.com/tinyrange/trex/archive/apk/alpine"
	"github.com/tinyrange/trex/archive/applearchive"
	"github.com/tinyrange/trex/archive/appx"
	ararchive "github.com/tinyrange/trex/archive/ar"
	"github.com/tinyrange/trex/archive/arsenic"
	"github.com/tinyrange/trex/archive/aws"
	"github.com/tinyrange/trex/archive/bff"
	"github.com/tinyrange/trex/archive/bom"
	"github.com/tinyrange/trex/archive/bru"
	"github.com/tinyrange/trex/archive/bsddump"
	"github.com/tinyrange/trex/archive/bzip2"
	"github.com/tinyrange/trex/archive/c2r"
	cabarchive "github.com/tinyrange/trex/archive/cab"
	"github.com/tinyrange/trex/archive/cfb"
	"github.com/tinyrange/trex/archive/compactpro"
	"github.com/tinyrange/trex/archive/compressed"
	"github.com/tinyrange/trex/archive/cpio"
	"github.com/tinyrange/trex/archive/crx"
	"github.com/tinyrange/trex/archive/dcs"
	"github.com/tinyrange/trex/archive/deb"
	"github.com/tinyrange/trex/archive/gzip"
	"github.com/tinyrange/trex/archive/hunk"
	"github.com/tinyrange/trex/archive/ibm9020"
	"github.com/tinyrange/trex/archive/ibmisave"
	"github.com/tinyrange/trex/archive/im4p"
	"github.com/tinyrange/trex/archive/irix"
	"github.com/tinyrange/trex/archive/kwaj"
	"github.com/tinyrange/trex/archive/lha"
	"github.com/tinyrange/trex/archive/lzfse"
	"github.com/tinyrange/trex/archive/macresource"
	openpgparchive "github.com/tinyrange/trex/archive/openpgp"
	"github.com/tinyrange/trex/archive/pacman"
	"github.com/tinyrange/trex/archive/pbze"
	"github.com/tinyrange/trex/archive/pbzx"
	"github.com/tinyrange/trex/archive/qnxdemo"
	"github.com/tinyrange/trex/archive/rar"
	"github.com/tinyrange/trex/archive/rms"
	"github.com/tinyrange/trex/archive/sevenzip"
	"github.com/tinyrange/trex/archive/sfp"
	"github.com/tinyrange/trex/archive/simh"
	"github.com/tinyrange/trex/archive/stuffit"
	"github.com/tinyrange/trex/archive/sunbar"
	"github.com/tinyrange/trex/archive/svr4pkg"
	"github.com/tinyrange/trex/archive/szdd"
	tararchive "github.com/tinyrange/trex/archive/tar"
	"github.com/tinyrange/trex/archive/tome"
	"github.com/tinyrange/trex/archive/udif"
	"github.com/tinyrange/trex/archive/vmsbackup"
	"github.com/tinyrange/trex/archive/wim"
	"github.com/tinyrange/trex/archive/xar"
	"github.com/tinyrange/trex/archive/xz"
	ziparchive "github.com/tinyrange/trex/archive/zip"
	"github.com/tinyrange/trex/archive/zstd"
	autostar "github.com/tinyrange/trex/auto/star"
	binaryapi "github.com/tinyrange/trex/binary"
	protobufstar "github.com/tinyrange/trex/binary/protobuf/star"
	binarystar "github.com/tinyrange/trex/binary/star"
	channelnative "github.com/tinyrange/trex/channel/native"
	channelstar "github.com/tinyrange/trex/channel/star"
	databaseese "github.com/tinyrange/trex/database/ese"
	"github.com/tinyrange/trex/database/nixstore"
	"github.com/tinyrange/trex/database/sharedmime"
	databasesqlite "github.com/tinyrange/trex/database/sqlite"
	debugapi "github.com/tinyrange/trex/debug"
	emulatorapi "github.com/tinyrange/trex/emulator"
	"github.com/tinyrange/trex/emulator/s390/tn3270"
	filesystemapi "github.com/tinyrange/trex/filesystem"
	"github.com/tinyrange/trex/filesystem/androidlp"
	filesystemapfs "github.com/tinyrange/trex/filesystem/apfs"
	filesystemapm "github.com/tinyrange/trex/filesystem/apm"
	"github.com/tinyrange/trex/filesystem/befs"
	filesystemchd "github.com/tinyrange/trex/filesystem/chd"
	filesystemckd "github.com/tinyrange/trex/filesystem/ckd"
	filesystemefs "github.com/tinyrange/trex/filesystem/efs"
	filesystemext4 "github.com/tinyrange/trex/filesystem/ext4"
	filesystemfat "github.com/tinyrange/trex/filesystem/fat"
	filesystemfloppy "github.com/tinyrange/trex/filesystem/floppy"
	"github.com/tinyrange/trex/filesystem/fossil"
	filesystemgpt "github.com/tinyrange/trex/filesystem/gpt"
	filesystemhfs "github.com/tinyrange/trex/filesystem/hfs"
	filesystemiso9660 "github.com/tinyrange/trex/filesystem/iso9660"
	filesystemmbr "github.com/tinyrange/trex/filesystem/mbr"
	filesystemmds "github.com/tinyrange/trex/filesystem/mds"
	filesystemmtree "github.com/tinyrange/trex/filesystem/mtree"
	filesystemnative "github.com/tinyrange/trex/filesystem/native"
	filesystemntfs "github.com/tinyrange/trex/filesystem/ntfs"
	filesystemods2 "github.com/tinyrange/trex/filesystem/ods2"
	filesystemopenbsd "github.com/tinyrange/trex/filesystem/openbsd"
	filesystemrawcd "github.com/tinyrange/trex/filesystem/rawcd"
	filesystemsgi "github.com/tinyrange/trex/filesystem/sgi"
	"github.com/tinyrange/trex/filesystem/sunlabel"
	filesystemudf "github.com/tinyrange/trex/filesystem/udf"
	filesystemufs "github.com/tinyrange/trex/filesystem/ufs"
	filesystemultrix "github.com/tinyrange/trex/filesystem/ultrix"
	filesystemvhdx "github.com/tinyrange/trex/filesystem/vhdx"
	filesystemvmdk "github.com/tinyrange/trex/filesystem/vmdk"
	filesystemxfs "github.com/tinyrange/trex/filesystem/xfs"
	"github.com/tinyrange/trex/filesystem/yaffs2"
	acpistar "github.com/tinyrange/trex/firmware/acpi/star"
	"github.com/tinyrange/trex/installer/burn"
	"github.com/tinyrange/trex/installer/installshield"
	"github.com/tinyrange/trex/installer/installshield/installscript"
	"github.com/tinyrange/trex/installer/msi"
	"github.com/tinyrange/trex/installer/nsis"
	"github.com/tinyrange/trex/installer/omaha"
	imagestar "github.com/tinyrange/trex/media/image/star"
	os2api "github.com/tinyrange/trex/os2"
	"github.com/tinyrange/trex/renvostar"
	starcrypto "github.com/tinyrange/trex/script/crypto"
	starjson "github.com/tinyrange/trex/script/json"
	scsnative "github.com/tinyrange/trex/scs/native"
	scsstar "github.com/tinyrange/trex/scs/star"
	storagenative "github.com/tinyrange/trex/storage/native"
	ccapi "github.com/tinyrange/trex/vmm/cc"
	qemuapi "github.com/tinyrange/trex/vmm/qemu"
	rfeapi "github.com/tinyrange/trex/vmm/rfe"
	vmmstar "github.com/tinyrange/trex/vmm/star"
	webstar "github.com/tinyrange/trex/web/star"
	windowsapi "github.com/tinyrange/trex/windows"
	"github.com/tinyrange/trex/windows/kd"
	"go.starlark.net/starlark"
)

// dataBuiltins constructs the in-memory data libraries shared by Trex evaluators.
func dataBuiltins() starlark.StringDict {
	return starlark.StringDict{
		"archive": namespace{
			name: "archive",
			attrs: starlark.StringDict{
				"appx":                starlark.NewBuiltin("appx", appx.Builtin),
				"crx":                 starlark.NewBuiltin("crx", crx.Builtin),
				"ar":                  starlark.NewBuiltin("ar", ararchive.Builtin),
				"cab":                 starlark.NewBuiltin("cab", cabarchive.Builtin),
				"cfb":                 starlark.NewBuiltin("cfb", cfb.Builtin),
				"cab_set":             starlark.NewBuiltin("cab_set", cabarchive.SetBuiltin),
				"installer":           starlark.NewBuiltin("installer", installshield.InstallerBuiltin),
				"burn_containers":     starlark.NewBuiltin("burn_containers", burn.Builtin),
				"omaha_payload":       starlark.NewBuiltin("omaha_payload", omaha.Builtin),
				"installer_probe":     starlark.NewBuiltin("installer_probe", installshield.ProbeBuiltin),
				"nsis_list":           starlark.NewBuiltin("nsis_list", nsis.ListBuiltin),
				"nsis":                starlark.NewBuiltin("nsis", nsis.Builtin),
				"installer_media":     starlark.NewBuiltin("installer_media", installshield.MediaBuiltin),
				"installscript":       starlark.NewBuiltin("installscript", installscript.Builtin),
				"installshield":       starlark.NewBuiltin("installshield", installshield.Builtin),
				"kwaj":                starlark.NewBuiltin("kwaj", kwaj.Builtin),
				"kwaj_info":           starlark.NewBuiltin("kwaj_info", kwaj.InfoBuiltin),
				"szdd_info":           starlark.NewBuiltin("szdd_info", szdd.InfoBuiltin),
				"sevenzip":            starlark.NewBuiltin("sevenzip", sevenzip.Builtin),
				"sevenzip_unpack":     starlark.NewBuiltin("sevenzip_unpack", sevenzip.MaterializeBuiltin),
				"sfp":                 starlark.NewBuiltin("sfp", sfp.Builtin),
				"szdd":                starlark.NewBuiltin("szdd", szdd.Builtin),
				"tar":                 starlark.NewBuiltin("tar", filesystemapi.TarBuiltin),
				"has_tar_header":      starlark.NewBuiltin("has_tar_header", tararchive.HasHeaderBuiltin),
				"tar_stream":          starlark.NewBuiltin("tar_stream", autostar.TarStreamBuiltin),
				"wim":                 starlark.NewBuiltin("wim", wim.Builtin),
				"xz":                  starlark.NewBuiltin("xz", xz.Builtin),
				"lzma":                starlark.NewBuiltin("lzma", compressed.LZMABuiltin),
				"lz4":                 starlark.NewBuiltin("lz4", compressed.Builtin),
				"rar":                 starlark.NewBuiltin("rar", rar.Builtin),
				"zstd":                starlark.NewBuiltin("zstd", zstd.Builtin),
				"zip":                 starlark.NewBuiltin("zip", ziparchive.Builtin),
				"aws":                 starlark.NewBuiltin("aws", aws.Builtin),
				"simh":                starlark.NewBuiltin("simh", simh.Builtin),
				"vmsbackup_blocks":    starlark.NewBuiltin("vmsbackup_blocks", vmsbackup.BlocksBuiltin),
				"vmsbackup":           starlark.NewBuiltin("vmsbackup", vmsbackup.FilesBuiltin),
				"bff":                 starlark.NewBuiltin("bff", bff.Builtin),
				"qnx_demo_boot":       starlark.NewBuiltin("qnx_demo_boot", qnxdemo.Builtin),
				"ibm9020_rld":         starlark.NewBuiltin("ibm9020_rld", ibm9020.RelocationsBuiltin),
				"ibmi_save":           starlark.NewBuiltin("ibmi_save", ibmisave.Builtin),
				"rms_variable":        starlark.NewBuiltin("rms_variable", rms.VariableBuiltin),
				"gzip":                starlark.NewBuiltin("gzip", gzip.Builtin),
				"openpgp":             starlark.NewBuiltin("openpgp", openpgparchive.Builtin),
				"gzip_members":        starlark.NewBuiltin("gzip_members", gzip.MembersBuiltin),
				"pbzx":                starlark.NewBuiltin("pbzx", pbzx.Builtin),
				"im4p":                starlark.NewBuiltin("im4p", im4p.Builtin),
				"apple_archive":       starlark.NewBuiltin("apple_archive", applearchive.Builtin),
				"pbze":                starlark.NewBuiltin("pbze", pbze.Builtin),
				"img4":                starlark.NewBuiltin("img4", im4p.WrapBuiltin),
				"aea_metadata":        starlark.NewBuiltin("aea_metadata", aea.MetadataBuiltin),
				"aea":                 starlark.NewBuiltin("aea", aea.Builtin),
				"bom":                 starlark.NewBuiltin("bom", bom.Builtin),
				"lzfse":               starlark.NewBuiltin("lzfse", lzfse.Builtin),
				"dcs":                 starlark.NewBuiltin("dcs", dcs.Builtin),
				"xar":                 starlark.NewBuiltin("xar", xar.Builtin),
				"c2r":                 starlark.NewBuiltin("c2r", c2r.Builtin),
				"c2r_database":        starlark.NewBuiltin("c2r_database", c2r.DatabaseBuiltin),
				"udif":                starlark.NewBuiltin("udif", udif.Builtin),
				"sun_bar":             starlark.NewBuiltin("sun_bar", sunbar.Builtin),
				"svr4_pkgmap":         starlark.NewBuiltin("svr4_pkgmap", svr4pkg.Builtin),
				"cpio":                starlark.NewBuiltin("cpio", cpio.Builtin),
				"cpio_trailing":       starlark.NewBuiltin("cpio_trailing", cpio.TrailingBuiltin),
				"cpio_build":          starlark.NewBuiltin("cpio_build", cpio.BuildBuiltin),
				"bzip2":               starlark.NewBuiltin("bzip2", bzip2.Builtin),
				"compress":            starlark.NewBuiltin("compress", compressed.Builtin),
				"pack":                starlark.NewBuiltin("pack", compressed.Builtin),
				"irix_plan":           starlark.NewBuiltin("irix_plan", irix.PlanBuiltin),
				"irix_product":        starlark.NewBuiltin("irix_product", irix.ProductBuiltin),
				"irix_image":          starlark.NewBuiltin("irix_image", irix.ImageBuiltin),
				"irix_idb":            starlark.NewBuiltin("irix_idb", irix.IDBBuiltin),
				"alpine_packages":     starlark.NewBuiltin("alpine_packages", alpine.PackagesBuiltin),
				"apk_resolve":         starlark.NewBuiltin("apk_resolve", apk.ResolveBuiltin),
				"apk_installed":       starlark.NewBuiltin("apk_installed", apk.InstalledBuiltin),
				"apk_script_database": starlark.NewBuiltin("apk_script_database", apk.ScriptDatabaseBuiltin),
				"pacman_metadata":     starlark.NewBuiltin("pacman_metadata", pacman.MetadataBuiltin),
				"pacman_compare":      starlark.NewBuiltin("pacman_compare", pacman.CompareBuiltin),
				"pacman_installed":    starlark.NewBuiltin("pacman_installed", pacman.InstalledBuiltin),
				"debian_control":      starlark.NewBuiltin("debian_control", deb.ControlBuiltin),
				"irix_tape":           starlark.NewBuiltin("irix_tape", irix.TapeBuiltin),
				"mac_resource":        starlark.NewBuiltin("mac_resource", macresource.Builtin),
				"mac_resource_build":  starlark.NewBuiltin("mac_resource_build", macresource.BuildBuiltin),
				"stuffit":             starlark.NewBuiltin("stuffit", stuffit.Builtin),
				"tome":                starlark.NewBuiltin("tome", tome.Builtin),
				"adcr":                starlark.NewBuiltin("adcr", adcr.Builtin),
				"arsenic":             starlark.NewBuiltin("arsenic", arsenic.Builtin),
				"compactpro":          starlark.NewBuiltin("compactpro", compactpro.Builtin),
				"bru":                 starlark.NewBuiltin("bru", bru.Builtin),
				"lha":                 starlark.NewBuiltin("lha", lha.Builtin),
				"hunk_objects":        starlark.NewBuiltin("hunk_objects", hunk.Builtin),
				"hunk_load":           starlark.NewBuiltin("hunk_load", hunk.BuiltinLoad),
				"bsd_dump":            starlark.NewBuiltin("bsd_dump", bsddump.Builtin),
			},
		},
		"protobuf": namespace{name: "protobuf", attrs: protobufstar.Builtins()},

		"binary": namespace{name: "binary", attrs: binarystar.Builtins()},
		"crypto": namespace{name: "crypto", attrs: starcrypto.Builtins()},
		"json":   namespace{name: "json", attrs: starjson.Builtins()},
		"html": namespace{
			name: "html",
			attrs: starlark.StringDict{
				"escape":   starlark.NewBuiltin("escape", htmlEscapeBuiltin),
				"unescape": starlark.NewBuiltin("unescape", htmlUnescapeBuiltin),
			},
		},
		"regexp": namespace{
			name: "regexp",
			attrs: starlark.StringDict{
				"compile": starlark.NewBuiltin("compile", regexpCompileBuiltin),
			},
		},
		"url": namespace{
			name: "url",
			attrs: starlark.StringDict{
				"path_escape":   starlark.NewBuiltin("path_escape", urlPathEscapeBuiltin),
				"path_unescape": starlark.NewBuiltin("path_unescape", urlPathUnescapeBuiltin),
			},
		},
		"path": namespace{
			name: "path",
			attrs: starlark.StringDict{
				"base":         starlark.NewBuiltin("base", filesystemapi.PathBaseBuiltin),
				"clean":        starlark.NewBuiltin("clean", filesystemapi.PathCleanBuiltin),
				"dir":          starlark.NewBuiltin("dir", filesystemapi.PathDirBuiltin),
				"ext":          starlark.NewBuiltin("ext", filesystemapi.PathExtBuiltin),
				"from_windows": starlark.NewBuiltin("from_windows", filesystemapi.PathFromWindowsBuiltin),
				"join":         starlark.NewBuiltin("join", filesystemapi.PathJoinBuiltin),
			},
		},
		"error":        starlark.NewBuiltin("error", errorBuiltin),
		"directory":    starlark.NewBuiltin("directory", filesystemapi.DirectoryBuiltin),
		"bytes_concat": starlark.NewBuiltin("bytes_concat", bytesConcatBuiltin),
		"digest":       starlark.NewBuiltin("digest", digestBuiltin),
		"digest_many":  starlark.NewBuiltin("digest_many", digestManyBuiltin),
		"hex":          starlark.NewBuiltin("hex", hexBuiltin),
	}
}

func predeclared() starlark.StringDict {
	nativeIO := storagenative.Builtins()
	vmmstar.RegisterBackend("rfe.v1", (&rfeapi.Backend{}).Capabilities())
	channelBuiltins := channelstar.Builtins()
	channelBuiltins["stdout_pipe"] = starlark.NewBuiltin("stdout_pipe", channelnative.StdoutPipeBuiltin)
	channelBuiltins["expose_tcp"] = starlark.NewBuiltin("expose_tcp", channelnative.ExposeTCPBuiltin)
	channelBuiltins["serve_tn5250"] = starlark.NewBuiltin("serve_tn5250", channelnative.ServeTN5250Builtin)
	channelBuiltins["serve_tn5250_telnet"] = starlark.NewBuiltin("serve_tn5250_telnet", channelnative.ServeTN5250TelnetBuiltin)
	if ccapi.Available() {
		vmmstar.RegisterBackend("cc.v1", ccapi.Capabilities())
	}
	if qemuapi.Available() {
		vmmstar.RegisterBackend("qemu.v1", qemuapi.Capabilities())
	}
	windowsBuiltins := windowsapi.Builtins()
	windowsBuiltins["kd"] = starlark.NewBuiltin("kd", kd.Builtin)
	windowsBuiltins["kd_early"] = starlark.NewBuiltin("kd_early", kd.EarlyBuiltin)
	environment := dataBuiltins()
	maps.Copy(environment, starlark.StringDict{
		"scs":       namespace{name: "scs", attrs: scsstar.Builtins(scsnative.CreateOptimized, scsnative.Open, scsnative.GitTransport)},
		"auto":      starlark.NewBuiltin("auto", autostar.Builtin),
		"auto_plan": starlark.NewBuiltin("auto_plan", autostar.PlanBuiltin),
		"database": namespace{name: "database", attrs: starlark.StringDict{
			"ese":               starlark.NewBuiltin("ese", databaseese.Builtin),
			"msi":               starlark.NewBuiltin("msi", msi.Builtin),
			"ese_build":         starlark.NewBuiltin("ese_build", databaseese.BuildBuiltin),
			"sqlite":            starlark.NewBuiltin("sqlite", databasesqlite.Builtin),
			"sqlite_build":      starlark.NewBuiltin("sqlite_build", databasesqlite.BuildBuiltin),
			"nix_store":         starlark.NewBuiltin("nix_store", nixstore.Builtin),
			"nix_store_closure": starlark.NewBuiltin("nix_store_closure", nixstore.ClosureBuiltin),
			"shared_mime_info":  starlark.NewBuiltin("shared_mime_info", sharedmime.CompileBuiltin),
		}},
		"block": blockNamespace(),
		"clock": namespace{
			name: "clock",
			attrs: starlark.StringDict{
				"monotonic":     starlark.NewBuiltin("monotonic", clockMonotonicBuiltin),
				"profiler":      starlark.NewBuiltin("profiler", clockProfilerBuiltin),
				"read_profiler": starlark.NewBuiltin("read_profiler", clockReadProfilerBuiltin),
				"unix":          starlark.NewBuiltin("unix", clockUnixBuiltin),
				"utc":           starlark.NewBuiltin("utc", clockUTCBuiltin),
			},
		},
		"filesystem": namespace{
			name: "filesystem",
			attrs: starlark.StringDict{
				"fat":                  starlark.NewBuiltin("fat", filesystemfat.FATBuiltin),
				"bfs_rebuild":          starlark.NewBuiltin("bfs_rebuild", befs.RebuildBuiltin),
				"efs":                  starlark.NewBuiltin("efs", filesystemefs.Builtin),
				"efs_build":            starlark.NewBuiltin("efs_build", filesystemefs.BuildBuiltin),
				"yaffs2_factory":       starlark.NewBuiltin("yaffs2_factory", yaffs2.Builtin),
				"ext4":                 starlark.NewBuiltin("ext4", filesystemext4.Builtin),
				"ext4_build":           starlark.NewBuiltin("ext4_build", filesystemext4.BuildBuiltin),
				"ffs_build":            starlark.NewBuiltin("ffs_build", filesystemufs.BuildBuiltin),
				"fossil_build":         starlark.NewBuiltin("fossil_build", fossil.BuildBuiltin),
				"hfs":                  starlark.NewBuiltin("hfs", filesystemhfs.Builtin),
				"apfs":                 starlark.NewBuiltin("apfs", filesystemapfs.Builtin),
				"apfs_sealed_tree":     starlark.NewBuiltin("apfs_sealed_tree", filesystemapfs.SealedTreeBuiltin),
				"mtree":                starlark.NewBuiltin("mtree", filesystemmtree.Builtin),
				"hfs_build":            starlark.NewBuiltin("hfs_build", filesystemhfs.BuildBuiltin),
				"hfs_classic_build":    starlark.NewBuiltin("hfs_classic_build", filesystemhfs.ClassicBuildBuiltin),
				"ufs":                  starlark.NewBuiltin("ufs", filesystemufs.Builtin),
				"next_pc_disk":         starlark.NewBuiltin("next_pc_disk", filesystemufs.NeXTPCDiskBuiltin),
				"ods2":                 starlark.NewBuiltin("ods2", filesystemods2.Builtin),
				"ods2_restore_image":   starlark.NewBuiltin("ods2_restore_image", filesystemods2.RestoreBuiltin),
				"ultrix_label":         starlark.NewBuiltin("ultrix_label", filesystemultrix.Builtin),
				"ultrix_disk":          starlark.NewBuiltin("ultrix_disk", filesystemultrix.BuildBuiltin),
				"ckd_scan":             starlark.NewBuiltin("ckd_scan", filesystemckd.ScanBuiltin),
				"ckd_volume":           starlark.NewBuiltin("ckd_volume", filesystemckd.VolumeBuiltin),
				"ckd_image":            starlark.NewBuiltin("ckd_image", filesystemckd.ImageBuiltin),
				"cms":                  starlark.NewBuiltin("cms", filesystemckd.CMSBuiltin),
				"cms_library":          starlark.NewBuiltin("cms_library", filesystemckd.CMSLibraryBuiltin),
				"cms_unpack":           starlark.NewBuiltin("cms_unpack", filesystemckd.CMSUnpackBuiltin),
				"cms_module":           starlark.NewBuiltin("cms_module", filesystemckd.CMSModuleBuiltin),
				"cms_loadlib":          starlark.NewBuiltin("cms_loadlib", filesystemckd.CMSLoadLibraryBuiltin),
				"cms_csllib":           starlark.NewBuiltin("cms_csllib", filesystemckd.CMSCallableLibraryBuiltin),
				"object_deck":          starlark.NewBuiltin("object_deck", filesystemckd.ObjectDeckBuiltin),
				"program_object":       starlark.NewBuiltin("program_object", filesystemckd.ProgramObjectBuiltin),
				"cp_directory":         starlark.NewBuiltin("cp_directory", filesystemckd.CPDirectoryBuiltin),
				"ckd_vvr":              starlark.NewBuiltin("ckd_vvr", filesystemckd.VVRBuiltin),
				"ckd_catalog_record":   starlark.NewBuiltin("ckd_catalog_record", filesystemckd.CatalogRecordBuiltin),
				"ckd_vsam_records":     starlark.NewBuiltin("ckd_vsam_records", filesystemckd.VSAMRecordsBuiltin),
				"ckd_control_interval": starlark.NewBuiltin("ckd_control_interval", filesystemckd.ControlIntervalBuiltin),
				"ckd_igw_attributes":   starlark.NewBuiltin("ckd_igw_attributes", filesystemckd.IGWAttributesBuiltin),
				"ckd_attribute_page":   starlark.NewBuiltin("ckd_attribute_page", filesystemckd.AttributePageBuiltin),
				"openbsd_label":        starlark.NewBuiltin("openbsd_label", filesystemopenbsd.Builtin),
				"openbsd_disklabel":    starlark.NewBuiltin("openbsd_disklabel", filesystemopenbsd.BuildBuiltin),
				"xfs":                  starlark.NewBuiltin("xfs", filesystemxfs.Builtin),
				"xfs_lookup":           starlark.NewBuiltin("xfs_lookup", filesystemxfs.LookupBuiltin),
				"xfs_build":            starlark.NewBuiltin("xfs_build", filesystemxfs.BuildBuiltin),
				"sgi":                  starlark.NewBuiltin("sgi", filesystemsgi.Builtin),
				"sun_label":            starlark.NewBuiltin("sun_label", sunlabel.Builtin),
				"solaris_vtoc16":       starlark.NewBuiltin("solaris_vtoc16", sunlabel.VTOC16Builtin),
				"sun_bootblock":        starlark.NewBuiltin("sun_bootblock", sunlabel.BootBuiltin),
				"sgi_build":            starlark.NewBuiltin("sgi_build", filesystemsgi.BuildBuiltin),
				"apm":                  starlark.NewBuiltin("apm", filesystemapm.Builtin),
				"apm_classic_scsi":     starlark.NewBuiltin("apm_classic_scsi", filesystemapm.BuildClassicSCSIBuiltin),
				"apm_hfs_disk":         starlark.NewBuiltin("apm_hfs_disk", filesystemapm.BuildHFSDiskBuiltin),
				"apm_hfs_optical":      starlark.NewBuiltin("apm_hfs_optical", filesystemapm.BuildHFSOpticalBuiltin),
				"fat12":                starlark.NewBuiltin("fat12", filesystemfat.FAT12Builtin),
				"fat16":                starlark.NewBuiltin("fat16", filesystemfat.FAT16Builtin),
				"fat32":                starlark.NewBuiltin("fat32", filesystemfat.FAT32Builtin),
				"gpt":                  starlark.NewBuiltin("gpt", filesystemgpt.GPTBuiltin),
				"host":                 starlark.NewBuiltin("host", filesystemnative.HostBuiltin),
				"raw_cd":               starlark.NewBuiltin("raw_cd", filesystemrawcd.Builtin),
				"mds":                  starlark.NewBuiltin("mds", filesystemmds.Builtin),
				"diskdupe":             starlark.NewBuiltin("diskdupe", filesystemfloppy.Builtin),
				"hdcopy":               starlark.NewBuiltin("hdcopy", filesystemfloppy.Builtin),
				"savedskf":             starlark.NewBuiltin("savedskf", filesystemfloppy.Builtin),
				"duplicator":           starlark.NewBuiltin("duplicator", filesystemfloppy.Builtin),
				"iso9660":              starlark.NewBuiltin("iso9660", filesystemiso9660.ISO9660Builtin),
				"mbr":                  starlark.NewBuiltin("mbr", filesystemmbr.MBRBuiltin),
				"ntfs":                 starlark.NewBuiltin("ntfs", filesystemntfs.NTFSBuiltin),
				"ntfs_record":          starlark.NewBuiltin("ntfs_record", filesystemntfs.RecordBuiltin),
				"udf":                  starlark.NewBuiltin("udf", filesystemudf.UDFBuiltin),
				"chd":                  starlark.NewBuiltin("chd", filesystemchd.Builtin),
				"vhdx":                 starlark.NewBuiltin("vhdx", filesystemvhdx.VHDXBuiltin),
				"vmdk_stream":          starlark.NewBuiltin("vmdk_stream", filesystemvmdk.Builtin),
				"android_super":        starlark.NewBuiltin("android_super", androidlp.Builtin),
			},
		},
		"firmware": namespace{name: "firmware", attrs: acpistar.Builtins()},
		"image":    namespace{name: "image", attrs: imagestar.Builtins()},
		"cc":       namespace{name: "cc", attrs: ccapi.Builtins()},
		"rfe":      namespace{name: "rfe", attrs: rfeapi.Builtins()},
		"qemu":     namespace{name: "qemu", attrs: qemuapi.Builtins()},
		"runtime":  runtimeNamespace(),
		"vmm":      namespace{name: "vmm", attrs: vmmstar.Builtins()},
		"openpgp":  namespace{name: "openpgp", attrs: openpgparchive.MessageBuiltins()},
		"tn3270":   namespace{name: "tn3270", attrs: tn3270.Builtins()},
		"debug":    namespace{name: "debug", attrs: debugapi.Builtins()},
		"channel":  namespace{name: "channel", attrs: channelBuiltins},
		"emulator": namespace{name: "emulator", attrs: emulatorapi.Builtins()},
		"web": namespace{
			name:  "web",
			attrs: webstar.Builtins(),
		},
		"renvo": namespace{
			name:  "renvo",
			attrs: renvostar.Builtins(),
		},
		"testing": testingNamespace(),
		"os2":     namespace{name: "os2", attrs: starlark.StringDict{"profile": starlark.NewBuiltin("profile", os2api.ProfileBuiltin), "extended_attributes": starlark.NewBuiltin("extended_attributes", os2api.ExtendedAttributesBuiltin), "linear_executable": starlark.NewBuiltin("linear_executable", os2api.LinearExecutableBuiltin), "stream_profile": starlark.NewBuiltin("stream_profile", os2api.StreamProfileBuiltin)}},
		"windows": namespace{
			name:  "windows",
			attrs: windowsBuiltins,
		},
		"help":           starlark.NewBuiltin("help", helpBuiltin),
		"http_file":      nativeIO["http_file"],
		"http_post_json": nativeIO["http_post_json"],
		"http_get":       nativeIO["http_get"],
		"mirror_file":    nativeIO["mirror_file"],
		"exists":         nativeIO["exists"],
		"open":           nativeIO["open"],
		"create_output":  nativeIO["create_output"],
		"repl":           starlark.NewBuiltin("repl", replBuiltin),
		"load_fresh":     starlark.NewBuiltin("load_fresh", loadFreshBuiltin),
		"launcher":       starlark.NewBuiltin("launcher", launcherBuiltin),
		"stdout":         nativeIO["stdout"],
		"write":          nativeIO["write"],
	})
	return environment
}

func digestBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	algorithm := "sha256"
	if err := starlark.UnpackArgs("digest", args, kwargs, "value", &value, "algorithm?", &algorithm); err != nil {
		return nil, err
	}
	h, err := digestHash(algorithm)
	if err != nil {
		return nil, err
	}
	if digest, ok := verifiedDigest(value, algorithm); ok {
		return digest, nil
	}
	if file, ok := value.(File); ok {
		if _, err := io.Copy(h, io.NewSectionReader(file, 0, file.Size())); err != nil {
			return nil, fmt.Errorf("digest: %w", err)
		}
	} else {
		data, err := binaryapi.BytesForValue(value)
		if err != nil {
			return nil, fmt.Errorf("digest: got %s, want file, string, or bytes", value.Type())
		}
		_, _ = h.Write(data)
	}
	return starlark.Bytes(h.Sum(nil)), nil
}

func clockUnixBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs("unix", args, kwargs); err != nil {
		return nil, err
	}
	return starlark.MakeInt64(time.Now().Unix()), nil
}

// clockUTCBuiltin provides calendar facts without embedding a format-specific
// timestamp layout in Go.
func clockUTCBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var timestamp int64
	if err := starlark.UnpackArgs("utc", args, kwargs, "timestamp", &timestamp); err != nil {
		return nil, err
	}
	value := time.Unix(timestamp, 0).UTC()
	fields := []struct {
		name  string
		value int
	}{
		{"year", value.Year()}, {"month", int(value.Month())}, {"weekday", int(value.Weekday())},
		{"day", value.Day()}, {"hour", value.Hour()}, {"minute", value.Minute()},
		{"second", value.Second()}, {"millisecond", value.Nanosecond() / int(time.Millisecond)},
	}
	out := starlark.NewDict(len(fields))
	for _, field := range fields {
		if err := out.SetKey(starlark.String(field.name), starlark.MakeInt(field.value)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func bytesConcatBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var parts *starlark.List
	if err := starlark.UnpackArgs("bytes_concat", args, kwargs, "parts", &parts); err != nil {
		return nil, err
	}
	out := make([]byte, 0)
	for i := 0; i < parts.Len(); i++ {
		part, err := binaryapi.BytesForValue(parts.Index(i))
		if err != nil {
			return nil, fmt.Errorf("bytes_concat: parts[%d]: %w", i, err)
		}
		out = append(out, part...)
	}
	return starlark.Bytes(out), nil
}

func errorBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var msg string
	if err := starlark.UnpackArgs("error", args, kwargs, "message", &msg); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%s", msg)
}

func hexBuiltin(_ *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var value starlark.Value
	width := 0
	if err := starlark.UnpackArgs("hex", args, kwargs, "value", &value, "width?", &width); err != nil {
		return nil, err
	}
	if width < 0 {
		return nil, fmt.Errorf("hex: width must be non-negative")
	}
	if i, ok := value.(starlark.Int); ok {
		n := i.BigInt()
		sign := ""
		if n.Sign() < 0 {
			sign = "-"
			n = new(big.Int).Abs(n)
		}
		digits := n.Text(16)
		if width > len(digits) {
			digits = strings.Repeat("0", width-len(digits)) + digits
		}
		return starlark.String(sign + "0x" + digits), nil
	}
	data, err := binaryapi.BytesForValue(value)
	if err != nil {
		return nil, fmt.Errorf("hex: got %s, want int, file, string, or bytes", value.Type())
	}
	return starlark.String(hexenc.EncodeToString(data)), nil
}

type namespace struct {
	name  string
	attrs starlark.StringDict
}

func (n namespace) String() string       { return fmt.Sprintf("<module %s>", n.name) }
func (n namespace) Type() string         { return "module" }
func (n namespace) Freeze()              {}
func (n namespace) Truth() starlark.Bool { return starlark.True }
func (n namespace) Hash() (uint32, error) {
	return 0, fmt.Errorf("unhashable: %s", n.Type())
}
func (n namespace) Attr(name string) (starlark.Value, error) {
	return n.attrs[name], nil
}
func (n namespace) AttrNames() []string {
	names := make([]string, 0, len(n.attrs))
	for name := range n.attrs {
		names = append(names, name)
	}
	return names
}
