package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"time"
)

// timeFromTOD converts the system clock's 1/4096-microsecond ticks to UTC.
func timeFromTOD(tod uint64) time.Time {
	const unixEpoch = 0x4a2fec4c82000000
	return time.UnixMicro(int64(tod>>12) - int64(unixEpoch>>12)).UTC()
}

// DocumentIdentity encodes an IBM TOD in the system object name and calendar
// formats used when filing a DLO in the RS540 system ASP.
func DocumentIdentity(tod uint64) (string, uint64, error) {
	t := timeFromTOD(tod)
	const consonants = "BCDFGHJKLMNPQRSTVWXYZ0123456789"
	year := t.Year() - 1987
	if year < 0 {
		return "", 0, fmt.Errorf("ibmi document: unsupported filing year %d", t.Year())
	}
	tens := byte('0' + t.Minute()/10)
	if year >= 25 {
		// Every 25 years the year letter restarts at A. Six minute
		// tens symbols distinguish each additional group of years.
		tens = consonants[(year/25-1)*6+t.Minute()/10]
	}
	name := fmt.Sprintf("%c%c%c%c%c%d%02d%02d", 'A'+year%25, consonants[t.Month()-1], consonants[t.Day()-1],
		consonants[t.Hour()], tens, t.Minute()%10, t.Second(), t.Nanosecond()/10000000)
	var stamp [8]byte
	binary.BigEndian.PutUint16(stamp[:], uint16(t.Year()))
	stamp[2], stamp[3], stamp[4], stamp[5], stamp[6], stamp[7] = byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second()), byte(t.Nanosecond()/10000000)
	return name, binary.BigEndian.Uint64(stamp[:]), nil
}
