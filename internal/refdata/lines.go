package refdata

import (
	"bufio"
	"fmt"
	"io"
	"iter"
	"strings"
)

// maxLineBytes bounds a single input line; real lines are well under 1 KB.
const maxLineBytes = 64 << 10

// dataLines yields the trimmed, non-empty, non-comment lines of r. A read error,
// including a line longer than maxLineBytes, is yielded once and ends the sequence.
func dataLines(r io.Reader) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 4096), maxLineBytes)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !yield(line, nil) {
				return
			}
		}
		if err := sc.Err(); err != nil {
			yield("", fmt.Errorf("read: %w", err))
		}
	}
}

// quote returns line shortened for error messages, so a hostile input cannot
// produce huge log lines.
func quote(line string) string {
	const limit = 120
	if len(line) > limit {
		line = line[:limit] + "…"
	}
	return fmt.Sprintf("%q", line)
}
