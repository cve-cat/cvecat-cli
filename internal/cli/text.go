// Helpers for printing: making text from outside safe for terminals and
// spreadsheets, wrapping it, and wording numbers, dates and ages.

package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// width is the line length text output is wrapped to. It is fixed, because
// asking the terminal for its real width needs a dependency or code per
// system, and 80 suits nearly all.
const width = 80

// clean returns s made safe to print on one line. Records quote text from
// anyone who can publish a CVE, and control characters could move the cursor,
// recolour or hide what a terminal shows.
func clean(s string) string {
	// Decides about each character: line breaks and tabs become spaces, to
	// keep the words around them apart, and invisible ones are dropped (-1).
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n', r == '\t', r == '\r':
			return ' '
		// Cf are format characters, such as those that reverse the direction
		// of text and can make it read as something else. The last two are
		// Unicode's own line breaks, which are not in Cf.
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == '\u2028', r == '\u2029':
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

// wrap prints text to w, cleaned, in lines of at most width characters where
// it can. first starts the first line, such as a bullet, and is printed as it
// is; the other lines are indented to match. A word longer than a line, such
// as a URL, is left whole so that it can still be copied.
func wrap(w io.Writer, first, text string) {
	indent := strings.Repeat(" ", utf8.RuneCountInString(first))
	// n is the length of line in characters. len() counts bytes, which would
	// break lines with accented letters too early.
	line, n := first, utf8.RuneCountInString(first)
	empty := true // line has no words yet, so the next needs no space and must not wrap
	// Fill the line word by word, and print it whenever the next word does not
	// fit.
	for _, word := range strings.Fields(clean(text)) {
		size := utf8.RuneCountInString(word)
		if !empty && n+1+size > width {
			fmt.Fprintln(w, line)
			line, n, empty = indent, len(indent), true
		}
		if !empty {
			line += " "
			n++
		}
		line += word
		n += size
		empty = false
	}
	fmt.Fprintln(w, strings.TrimRight(line, " "))
}

// paragraphs prints text of several lines to w, indented by two spaces. It
// keeps the line breaks, which descriptions use for lists, but not blank
// lines.
func paragraphs(w io.Writer, text string) {
	for line := range strings.Lines(text) {
		if strings.TrimSpace(line) != "" {
			wrap(w, "  ", line)
		}
	}
}

// field prints a name and a value to w, aligned with the fields around it. An
// empty name continues the field above.
func field(w io.Writer, name, value string) {
	wrap(w, fmt.Sprintf("%-16s", name), value)
}

// percent returns a probability from 0 to 1 as a percentage, such as "12.3%".
func percent(p float64) string { return strconv.FormatFloat(p*100, 'f', 1, 64) + "%" }

// day returns the date part of a timestamp from the data, such as
// "2026-12-31". Some fields hold only a date, which is returned as it is.
func day(s string) string {
	if len(s) > 10 {
		return s[:10]
	}
	return s
}

// plural returns a count and its noun, given the noun's singular: "1 day", "2
// days".
func plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + one + "s"
}

// ago returns how long before now t was, in words and rounded down.
func ago(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return plural(int(d.Minutes()), "minute") + " ago"
	// Up to two days, "30 hours ago" says more than "1 day ago".
	case d < 48*time.Hour:
		return plural(int(d.Hours()), "hour") + " ago"
	}
	return plural(int(d.Hours()/24), "day") + " ago"
}

// stamp returns a time for people to read. It is always in UTC and says so,
// since output gets pasted into tickets and read in other time zones.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

// cell returns a value made safe for a CSV file: a spreadsheet runs a cell
// that starts like a formula, so such text gets a leading apostrophe, as in
// cve.cat's own CSV files. See
// https://owasp.org/www-community/attacks/CSV_Injection.
func cell(s string) string {
	if s != "" && strings.ContainsRune("=+@-\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
