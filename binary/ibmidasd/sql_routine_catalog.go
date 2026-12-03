package ibmidasd

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	externalClause    = regexp.MustCompile(`(?i)\bEXTERNAL\s+NAME\s+(?:'((?:[^']|'')+)'|([\w#$@]+\s*[/\.]\s*[\w#$@]+))`)
	languageClause    = regexp.MustCompile(`\bLANGUAGE (C\s*\+\s*\+|C|COBOL|PLI|SQL)(?: |$)`)
	resultClause      = regexp.MustCompile(`\bRESULT SETS? ([0-9]+)\b`)
	scratchClause     = regexp.MustCompile(`\bSCRATCHPAD ([0-9]+)\b`)
	cardinalityClause = regexp.MustCompile(`\bCARDINALITY ([0-9]+)\b`)
)

// SQLRoutineCatalog builds the machine-independent column values for the RS540
// SYSROUTINES table, in registration order. Values use their stored encoding.
// Absent optional columns are null. The supplied clock sets ROUTINE_CREATED.
func SQLRoutineCatalog(declarations []SQLRegistration, definer, path string, created uint64) ([]map[string][]byte, error) {
	if !ValidSQLSystemName(definer) || path == "" {
		return nil, fmt.Errorf("ibmi SQL routine: missing definer or SQL path")
	}
	routines, err := parseSQLRoutines(declarations)
	if err != nil {
		return nil, err
	}
	arguments, err := encodeRoutineArguments(routines)
	if err != nil {
		return nil, err
	}
	usedPrograms := map[[2]string]bool{}
	stamp := sqlTimestamp(created)
	rows := make([]map[string][]byte, len(routines))
	for i, r := range routines {
		c, err := r.catalogColumns(arguments[i], definer, path, usedPrograms)
		if err != nil {
			return nil, fmt.Errorf("ibmi SQL routine %s: %w", r.key[1], err)
		}
		c["RTNCREATE"] = append([]byte(nil), stamp[:]...)
		rows[i] = c
	}
	return rows, nil
}

func (r registeredRoutine) catalogColumns(args SQLRoutineArguments, definer, path string, usedPrograms map[[2]string]bool) (map[string][]byte, error) {
	schema, specific := r.key[0], r.key[1]
	c := map[string][]byte{
		"SPECSCHEMA": cp037(schema), "SPECNAME": cp037(specific),
		"RTNSCHEMA": cp037(schema), "RTNNAME": cp037(r.name), "RTNTYPE": cp037(r.kind),
		"DEFINER": cp037(definer), "BODY": cp037("EXTERNAL"),
		"SIGNATURE": args.Signature, "PARM_ARRAY": args.ParameterArray,
		"IASPNUMBER": {0, 0}, "DEBUG_MODE": cp037("0"),
	}
	words := " " + r.clauses + " "
	has := func(clause string) bool { return strings.Contains(words, " "+clause+" ") }
	set := func(name, value string) { c[name] = cp037(value) }
	boolCol := func(name string, value bool) {
		if value {
			set(name, "YES")
		} else {
			set(name, "NO")
		}
	}
	boolCol("DBINFO", has("DBINFO") && !has("NO DBINFO"))
	boolCol("DETERMINE", r.rowIDCast || has("DETERMINISTIC") && !has("NOT DETERMINISTIC"))
	function := r.kind == "FUNCTION"
	access := "MODIFIES"
	switch {
	case has("NO SQL"):
		access = "NONE"
	case has("CONTAINS SQL"):
		access = "CONTAINS"
	case has("READS SQL DATA") || function && !has("MODIFIES SQL DATA"):
		access = "READS"
	}
	set("DATAACCESS", access)
	counts := map[string]int{"NUMRESULTS": 0, "IN_PARMS": 0, "OUT_PARMS": 0, "INOUT_PARM": 0}
	modeColumn := map[string]string{"IN": "IN_PARMS", "OUT": "OUT_PARMS", "INOUT": "INOUT_PARM"}
	tableResult := false
	for _, p := range r.parameters {
		if p.rowType != "P" {
			counts["NUMRESULTS"]++
			tableResult = tableResult || p.rowType == "R"
			continue
		}
		field := modeColumn[p.mode]
		counts[field]++
	}
	for k, v := range counts {
		if v > 32767 {
			return nil, fmt.Errorf("too many parameters")
		}
		c[k] = binary.BigEndian.AppendUint16(nil, uint16(v))
	}
	number := func(pattern *regexp.Regexp, bits int) (uint64, error) {
		m := pattern.FindStringSubmatch(words)
		if m == nil {
			return 0, nil
		}
		return strconv.ParseUint(m[1], 10, bits)
	}
	results, err := number(resultClause, 15)
	if err != nil {
		return nil, err
	}
	c["RESULTS"] = binary.BigEndian.AppendUint16(nil, uint16(results))
	boolCol("NEWSAVEPTL", function || has("NEW SAVEPOINT LEVEL"))
	if function {
		set("ORIGIN", "E")
		set("TYPE", "S")
		set("EXT_ACTION", "E")
		if has("NO EXTERNAL ACTION") {
			set("EXT_ACTION", "N")
		}
		if tableResult {
			set("TYPE", "T")
		}
		boolCol("NULL_CALL", !has("RETURNS NULL ON NULL INPUT"))
		boolCol("PARALLEL", has("ALLOW PARALLEL"))
		boolCol("FINAL_CALL", has("FINAL CALL") && !has("NO FINAL CALL"))
		boolCol("FENCED", !has("NOT FENCED"))
		boolCol("CAST_FUNC", r.rowIDCast)
		scratch, err := number(scratchClause, 31)
		if err != nil {
			return nil, err
		}
		c["SCRATCHPAD"] = binary.BigEndian.AppendUint32(nil, uint32(scratch))
		if cardinalityClause.MatchString(words) {
			n, err := number(cardinalityClause, 63)
			if err != nil {
				return nil, err
			}
			c["CARD"] = binary.BigEndian.AppendUint64(nil, n)
		}
	} else {
		set("TYPE", " ")
		set("ORIGIN", " ")
		boolCol("CMTONRET", has("COMMIT ON RETURN YES"))
	}
	if r.rowIDCast {
		set("ORIGIN", "S")
		set("SRCSCHEMA", schema)
		set("SRCNAME", "MAP")
		c["PARSE_TREE"] = r.rowIDCastTree()
		return c, nil
	}
	if r.sqlDeclaration != "" {
		set("BODY", "SQL")
		set("SQL_PATH", path)
		c["ROUTINEDEF"] = args.Definition
		program := specific
		if !ValidSQLSystemName(program) || usedPrograms[[2]string{schema, program}] {
			for i := 1; ; i++ {
				if i > 99999 {
					return nil, fmt.Errorf("SQL program name space exhausted")
				}
				program = fmt.Sprintf("%s%05d", specific[:min(5, len(specific))], i)
				if !usedPrograms[[2]string{schema, program}] {
					break
				}
			}
		}
		usedPrograms[[2]string{schema, program}] = true
		ext := schema + "/" + program
		set("EXTNAME", ext)
		if args.beginOffset == 0 {
			return nil, fmt.Errorf("expected SQL compound statement")
		}
		tree, err := r.parseTree(ext, "SQL", "", uint16(results), c, args.beginOffset)
		if err != nil {
			return nil, err
		}
		c["PARSE_TREE"] = tree
		return c, nil
	}
	m := externalClause.FindStringSubmatch(r.declaration)
	if m == nil {
		return nil, fmt.Errorf("missing external name")
	}
	ext := strings.ReplaceAll(m[1], "''", "'")
	if ext == "" {
		ext = strings.ToUpper(strings.Join(strings.Fields(m[2]), ""))
	}
	if !strings.Contains(ext, "/") {
		ext = strings.Replace(ext, ".", "/", 1)
	}
	set("EXTNAME", ext)
	lang := languageClause.FindStringSubmatch(words)
	if lang == nil {
		return nil, fmt.Errorf("missing external language")
	}
	language := strings.ReplaceAll(lang[1], " ", "")
	set("LANGUAGE", language)
	var style string
	switch {
	case has("GENERAL WITH NULLS"):
		style = "NULLS"
	case has("GENERAL"):
		style = "GENERAL"
	case has("DB2SQL"):
		style = "DB2SQL"
	case has("PARAMETER STYLE SQL"):
		style = "SQL"
	default:
		return nil, fmt.Errorf("unsupported parameter style")
	}
	set("PARM_STYLE", style)
	tree, err := r.parseTree(ext, language, style, uint16(results), c, 0)
	if err != nil {
		return nil, err
	}
	c["PARSE_TREE"] = tree
	return c, nil
}

// The 10-byte SQL timestamp stores the Julian day number and twelve decimal
// digits of local time (HHMMSS followed by microseconds). RS540 installation
// uses UTC, the same clock used for the file and member descriptors.
func sqlTimestamp(tod uint64) [10]byte {
	return sqlTimestampForTime(timeFromTOD(tod))
}

func sqlTimestampForTime(t time.Time) [10]byte {
	midnight := t.Truncate(24 * time.Hour)
	var stamp [10]byte
	binary.BigEndian.PutUint32(stamp[:], uint32(midnight.Unix()/86400+2440588))
	packed := func(n int) byte { return byte((n/10)<<4 | n%10) }
	us := t.Nanosecond() / 1000
	stamp[4], stamp[5], stamp[6] = packed(t.Hour()), packed(t.Minute()), packed(t.Second())
	stamp[7], stamp[8], stamp[9] = packed(us/10000), packed(us/100%100), packed(us%100)
	return stamp
}
