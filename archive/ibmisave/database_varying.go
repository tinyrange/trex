package ibmisave

// RS540 physical fields with no resident allocation have a two-byte slot
// in the record and a cumulative end offset in the overflow buffer.
type varyingColumn struct {
	slot, width, external uint32
	nullable              bool
	fixed                 bool
	resident              bool
	kind                  uint16
	precision, largeLimit uint32
	characterFlags        byte
}
