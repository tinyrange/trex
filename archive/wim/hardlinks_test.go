package wim

import "testing"

func TestProjectConflictingInstallWIMHardLinks(t *testing.T) {
	const sourceID = 281474976735771
	schema := [20]byte{1}
	icon := [20]byte{2}
	archive := Archive{images: []image{{
		root: entry{path: "/image1", isDir: true, subdirOff: 8},
		dirs: map[string][]entry{"/image1": {
			{hardLink: sourceID, hash: schema}, {hardLink: sourceID, hash: icon},
			{hardLink: sourceID, hash: icon}, {hardLink: 1, hash: icon},
		}},
	}}}
	img := &archive.images[0]
	links, err := archive.projectedLinks(img)
	if err != nil {
		t.Fatal(err)
	}
	got := links[wimLink{sourceID, icon}]
	if len(links) != 1 || got == 0 || got == sourceID || got == 1 {
		t.Fatalf("distinct content must get a free identity: %+v", links)
	}
	second, err := archive.projectedLinks(img)
	if err != nil || second[wimLink{sourceID, icon}] != got {
		t.Fatal(second, err)
	}
}
