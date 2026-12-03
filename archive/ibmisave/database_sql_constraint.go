package ibmisave

type sqlCreatedConstraints struct {
	columns              [][]byte
	space, check, fields []byte
	stride               uint16
}

type sqlConstraintPlacement struct {
	file, address, index, owner, storage, checks             uint64
	created, updated, keyCreated, checkCreated, checkUpdated uint64
}
