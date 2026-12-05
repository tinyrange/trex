package lab

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/tinyrange/trex/emulator/s390"
)

// s390Surfaces presents the consoles of a live ESA/390 machine as lab
// terminals. A 3270 display station is redrawn as a full ANSI screen; a
// line-mode console or printer streams its transcript.
func s390Surfaces(terminals *s390.WebTerminals) []Surface {
	var surfaces []Surface
	for _, t := range terminals.Terminals {
		switch {
		case t.Display != nil:
			term := &console3270{live: terminals.Live, console: t.Display}
			surfaces = append(surfaces, Surface{ID: "3270-" + strings.ToLower(t.Name), Name: "3270 " + t.Name, Kind: "terminal",
				Terminal: term, Columns: t.Display.Cols, Rows: t.Display.Rows + 1})
		case t.Line != nil:
			name := "Console " + t.Name
			if t.Name == "SYSTEM" {
				name = "System console"
			} else if t.ReadOnly {
				name = "Printer " + t.Name
			}
			surfaces = append(surfaces, Surface{ID: "line-" + strings.ToLower(t.Name), Name: name, Kind: "terminal",
				Terminal: &lineConsole{live: terminals.Live, console: t.Line, readOnly: t.ReadOnly}})
		}
	}
	return surfaces
}

type console3270 struct {
	live    *s390.Live
	console *s390.Console3270
	mu      sync.Mutex
	pending string // an unfinished escape sequence split across inputs
}

func (c *console3270) Text() string {
	var text string
	c.live.Do(func(*s390.Machine) { text = c.console.Text() })
	return text
}

// Output returns a complete redraw whenever the screen version moves past
// after. The cursor is the version, so a reconnecting viewer redraws once.
func (c *console3270) Output(ctx context.Context, after uint64) ([]byte, uint64, error) {
	for {
		changed := c.live.Changed()
		var version uint64
		var text, status string
		var row, col int
		var locked bool
		c.live.Do(func(*s390.Machine) {
			version = c.console.Version() + 1
			text = c.console.Text()
			row, col = c.console.Cursor()
			locked = c.console.Locked()
		})
		status = c.live.Status()
		if version != after {
			var b strings.Builder
			b.WriteString("\x1b[H\x1b[2J")
			for i, line := range strings.Split(text, "\n") {
				if i > 0 {
					b.WriteString("\r\n")
				}
				b.WriteString(line)
			}
			indicator := "    "
			if locked {
				indicator = "X () "
			}
			fmt.Fprintf(&b, "\r\n\x1b[7m%s %s\x1b[0m", indicator, status)
			fmt.Fprintf(&b, "\x1b[%d;%dH", row+1, col+1)
			return []byte(b.String()), version, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return nil, after, ctx.Err()
		}
	}
}

// keys3270 maps terminal escape sequences to 3270 keys. Function keys
// F1–F12 are PF1–PF12; with Shift (xterm modifier 2) they are PF13–PF24.
var keys3270 = map[string]string{
	"\x1bOP": "PF1", "\x1bOQ": "PF2", "\x1bOR": "PF3", "\x1bOS": "PF4",
	"\x1b[15~": "PF5", "\x1b[17~": "PF6", "\x1b[18~": "PF7", "\x1b[19~": "PF8",
	"\x1b[20~": "PF9", "\x1b[21~": "PF10", "\x1b[23~": "PF11", "\x1b[24~": "PF12",
	"\x1b[1;2P": "PF13", "\x1b[1;2Q": "PF14", "\x1b[1;2R": "PF15", "\x1b[1;2S": "PF16",
	"\x1b[15;2~": "PF17", "\x1b[17;2~": "PF18", "\x1b[18;2~": "PF19", "\x1b[19;2~": "PF20",
	"\x1b[20;2~": "PF21", "\x1b[21;2~": "PF22", "\x1b[23;2~": "PF23", "\x1b[24;2~": "PF24",
	"\x1b[A": "UP", "\x1b[B": "DOWN", "\x1b[C": "RIGHT", "\x1b[D": "LEFT",
	"\x1b[H": "HOME", "\x1b[3~": "DELETE", "\x1b[2~": "INSERT", "\x1b[Z": "BACKTAB",
	"\x1b[F": "ERASEEOF", "\x1b[5~": "PA1", "\x1b[6~": "PA2",
}

// Input applies keystrokes from the browser terminal: printable text is
// typed at the cursor, Enter is ENTER, Tab and Backspace edit, Escape is
// CLEAR and Ctrl+R is RESET.
func (c *console3270) Input(ctx context.Context, text string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	text = c.pending + text
	c.pending = ""
	var err error
	c.live.Do(func(*s390.Machine) {
		for len(text) > 0 {
			if text[0] == 0x1b && len(text) > 1 {
				matched := ""
				for seq := range keys3270 {
					if strings.HasPrefix(text, seq) && len(seq) > len(matched) {
						matched = seq
					}
				}
				if matched == "" {
					if end := strings.IndexAny(text[1:], "~ABCDFHPQRSZ"); end >= 0 && end < 8 {
						text = text[end+2:] // an unmapped sequence
						continue
					}
					if len(text) < 8 {
						c.pending = text
						return
					}
					text = text[1:]
					continue
				}
				err = c.console.Key(keys3270[matched])
				text = text[len(matched):]
				continue
			}
			switch ch := text[0]; ch {
			case '\r', '\n':
				err = c.console.Key("ENTER")
			case '\t':
				err = c.console.Key("TAB")
			case 0x7f, 0x08:
				err = c.console.Key("BACKSPACE")
			case 0x1b:
				err = c.console.Key("CLEAR")
			case 0x12:
				err = c.console.Key("RESET")
			default:
				if ch >= 0x20 {
					end := 1
					for end < len(text) && text[end] >= 0x20 && text[end] < 0x7f {
						end++
					}
					err = c.console.Type(text[:end])
					text = text[end:]
					continue
				}
			}
			text = text[1:]
		}
	})
	// Input inhibited by a protected field or a full field is the operator's
	// concern, as on a real display station; it does not end the session.
	_ = err
	return nil
}

type lineConsole struct {
	live     *s390.Live
	console  s390.LineConsole
	readOnly bool
	mu       sync.Mutex
	line     []byte
	typed    chan struct{} // closed when the local input line changes
}

func (l *lineConsole) Text() string {
	var lines []string
	var partial string
	l.live.Do(func(*s390.Machine) { _, lines, partial = l.console.Transcript(0) })
	return strings.Join(append(lines, partial), "\n")
}

func (l *lineConsole) input() (string, <-chan struct{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.typed == nil {
		l.typed = make(chan struct{})
	}
	return string(l.line), l.typed
}

func (l *lineConsole) touch() {
	if l.typed != nil {
		close(l.typed)
	}
	l.typed = make(chan struct{})
}

// Output streams completed transcript lines. The cursor holds the absolute
// index of the next line in its upper bits and a digest of the current row
// (the guest's unterminated line and the operator's unsent input) below, so
// the row is redrawn only when it changes.
func (l *lineConsole) Output(ctx context.Context, after uint64) ([]byte, uint64, error) {
	for {
		changed := l.live.Changed()
		typed, typedChanged := l.input()
		var first int
		var lines []string
		var partial string
		l.live.Do(func(*s390.Machine) { first, lines, partial = l.console.Transcript(int(after >> 24)) })
		row := partial + typed
		digest := uint64(1)
		for i := 0; i < len(row); i++ {
			digest = (digest*16777619 ^ uint64(row[i])) & 0xffffff
		}
		next := uint64(first+len(lines))<<24 | digest
		if next != after {
			var b strings.Builder
			b.WriteString("\r\x1b[K")
			for _, line := range lines {
				b.WriteString(line)
				b.WriteString("\r\n")
			}
			b.WriteString(row)
			return []byte(b.String()), next, nil
		}
		select {
		case <-changed:
		case <-typedChanged:
		case <-ctx.Done():
			return nil, after, ctx.Err()
		}
	}
}

// Input edits a local line and enters it on Enter, as a console keyboard
// does; the unsent line is shown on the current row.
func (l *lineConsole) Input(ctx context.Context, text string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.readOnly {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := 0; i < len(text); i++ {
		switch ch := text[i]; ch {
		case '\r', '\n':
			line := string(l.line)
			l.line = l.line[:0]
			l.live.Do(func(*s390.Machine) { l.console.Enter(line) })
		case 0x7f, 0x08:
			if len(l.line) > 0 {
				l.line = l.line[:len(l.line)-1]
			}
		case 0x1b:
			// Skip an escape sequence; the line has no cursor movement.
			if i+1 < len(text) && (text[i+1] == '[' || text[i+1] == 'O') {
				i++
			}
			for i+1 < len(text) && !(text[i+1] >= '@' && text[i+1] <= '~') {
				i++
			}
			i++
		default:
			if ch >= 0x20 {
				l.line = append(l.line, ch)
			}
		}
	}
	l.touch()
	return nil
}
