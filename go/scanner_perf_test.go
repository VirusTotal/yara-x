package yara_x

import (
	"bytes"
	"fmt"
	"testing"
)

func BenchmarkScannerMatches(b *testing.B) {
	rules, err := Compile(`rule hits : example {
		meta:
			name = "fixture"
		strings:
			$a = "abcd"
			$b = "absent"
		condition:
			any of them
	}`)
	if err != nil {
		b.Fatal(err)
	}
	defer rules.Destroy()
	for _, n := range []int{0, 1, 64, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			scanner := NewScanner(rules)
			defer scanner.Destroy()
			data := bytes.Repeat([]byte("abcd "), n)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := scanner.Scan(data); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestMatchBatchBoundaries(t *testing.T) {
	rules, err := Compile(`rule hits {
		strings:
			$a = "abcd"
			$b = "missing"
			$c = "wxyz" xor(170)
		condition:
			any of them
	}`)
	if err != nil {
		t.Fatal(err)
	}
	defer rules.Destroy()
	scanner := NewScanner(rules)
	defer scanner.Destroy()
	for _, n := range []int{1, 127, 128, 129, 256, 257, 10000} {
		data := bytes.Repeat([]byte{'a', 'b', 'c', 'd', 'w' ^ 170, 'x' ^ 170, 'y' ^ 170, 'z' ^ 170}, n)
		res, err := scanner.Scan(data)
		if err != nil {
			t.Fatal(err)
		}
		pats := res.MatchingRules()[0].Patterns()
		if len(pats) != 3 || len(pats[1].Matches()) != 0 {
			t.Fatal("unexpected patterns")
		}
		for i, p := range []Pattern{pats[0], pats[2]} {
			if len(p.Matches()) != n {
				t.Fatalf("got %d, want %d", len(p.Matches()), n)
			}
			for j, m := range p.Matches() {
				key, ok := m.XorKey()
				if m.Offset() != uint64(8*j+4*i) || m.Length() != 4 || ok != (i == 1) || key != uint8(170*i) {
					t.Fatalf("match %d: %+v", j, m)
				}
			}
		}
	}
}
