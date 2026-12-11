package yara_x

import (
	"bytes"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScanner1(t *testing.T) {
	r, _ := Compile("rule t { condition: true }")
	s := NewScanner(r)
	scanResults, _ := s.Scan([]byte{})
	matchingRules := scanResults.MatchingRules()

	assert.Len(t, matchingRules, 1)
	assert.Equal(t, "t", matchingRules[0].Identifier())
	assert.Equal(t, "default", matchingRules[0].Namespace())
	assert.Empty(t, matchingRules[0].Patterns())

	scanResults, _ = s.Scan(nil)
	matchingRules = scanResults.MatchingRules()

	assert.Len(t, matchingRules, 1)
	assert.Equal(t, "t", matchingRules[0].Identifier())
	assert.Equal(t, "default", matchingRules[0].Namespace())
	assert.Empty(t, matchingRules[0].Patterns())
}

func TestScanner2(t *testing.T) {
	r, _ := Compile(`rule t { strings: $bar = "bar" condition: $bar }`)
	s := NewScanner(r)
	scanResults, _ := s.Scan([]byte("foobar"))
	matchingRules := scanResults.MatchingRules()

	assert.Len(t, matchingRules, 1)
	assert.Equal(t, "t", matchingRules[0].Identifier())
	assert.Equal(t, "default", matchingRules[0].Namespace())

	assert.Len(t, matchingRules[0].Patterns(), 1)
	assert.Equal(t, "$bar", matchingRules[0].Patterns()[0].Identifier())
	assert.Equal(t, uint64(3), matchingRules[0].Patterns()[0].Matches()[0].Offset())
	assert.Equal(t, uint64(3), matchingRules[0].Patterns()[0].Matches()[0].Length())
	xorKey, ok := matchingRules[0].Patterns()[0].Matches()[0].XorKey()
	assert.False(t, ok)
	assert.Equal(t, uint8(0), xorKey)

	s.Destroy()
	runtime.GC()
}

func TestScannerXorKey(t *testing.T) {
	r, _ := Compile(`rule t { strings: $foo = "foo" xor condition: $foo }`)
	s := NewScanner(r)
	scanResults, _ := s.Scan([]byte{0xCC, 0xC5, 0xC5})
	matchingRules := scanResults.MatchingRules()

	assert.Len(t, matchingRules, 1)
	assert.Len(t, matchingRules[0].Patterns(), 1)
	assert.Len(t, matchingRules[0].Patterns()[0].Matches(), 1)
	xorKey, ok := matchingRules[0].Patterns()[0].Matches()[0].XorKey()
	assert.True(t, ok)
	assert.Equal(t, uint8(0xAA), xorKey)
}

func TestScanner3(t *testing.T) {
	r, _ := Compile(
		`rule t { condition: var_bool }`,
		Globals(map[string]any{"var_bool": true}))

	s := NewScanner(r)
	scanResults, _ := s.Scan([]byte{})
	assert.Len(t, scanResults.MatchingRules(), 1)

	s.SetGlobal("var_bool", false)
	scanResults, _ = s.Scan([]byte{})
	assert.Empty(t, scanResults.MatchingRules())
}

func TestScanner4(t *testing.T) {
	r, _ := Compile(
		`rule t { condition: var_int == 1}`,
		Globals(map[string]any{"var_int": 0}))

	s := NewScanner(r)
	scanResults, _ := s.Scan([]byte{})
	assert.Empty(t, scanResults.MatchingRules())

	require.NoError(t, s.SetGlobal("var_int", 1))
	scanResults, _ = s.Scan([]byte{})
	assert.Len(t, scanResults.MatchingRules(), 1)

	require.NoError(t, s.SetGlobal("var_int", int32(1)))
	scanResults, _ = s.Scan([]byte{})
	assert.Len(t, scanResults.MatchingRules(), 1)

	require.NoError(t, s.SetGlobal("var_int", int64(1)))
	scanResults, _ = s.Scan([]byte{})
	assert.Len(t, scanResults.MatchingRules(), 1)
}

func TestScanFile(t *testing.T) {
	r, _ := Compile(`rule t { strings: $bar = "bar" condition: $bar }`)
	s := NewScanner(r)

	// Create a temporary file with some content
	f, err := os.CreateTemp(t.TempDir(), "example")
	require.NoError(t, err)
	defer os.Remove(f.Name())

	_, err = f.Write([]byte("foobar"))
	require.NoError(t, err)
	f.Close()

	scanResults, _ := s.ScanFile(f.Name())
	matchingRules := scanResults.MatchingRules()
	assert.Len(t, matchingRules, 1)
}

func TestScannerTimeout(t *testing.T) {
	r, _ := Compile("rule t { strings: $a = /a(.*)*a/ condition: $a }")
	s := NewScanner(r)
	s.SetTimeout(1 * time.Second)
	_, err := s.Scan(bytes.Repeat([]byte("a"), 10000))
	assert.ErrorIs(t, err, ErrTimeout)
}

func TestScannerMetadata(t *testing.T) {
	r, _ := Compile(`rule t {
			meta:
				some_int = 1
				some_float = 2.3034
				some_bool = true
				some_string = "hello"
				some_bytes = "\x00\x01\x02"
			condition:
				true
	}`)
	s := NewScanner(r)
	scanResults, _ := s.Scan([]byte{})
	matchingRules := scanResults.MatchingRules()

	assert.Len(t, matchingRules, 1)
	assert.Equal(t, "some_int", matchingRules[0].Metadata()[0].Identifier())
	assert.Equal(t, int64(1), matchingRules[0].Metadata()[0].Value())
	assert.Equal(t, "some_float", matchingRules[0].Metadata()[1].Identifier())
	assert.Equal(t, float64(2.3034), matchingRules[0].Metadata()[1].Value())
	assert.Equal(t, "some_bool", matchingRules[0].Metadata()[2].Identifier())
	assert.Equal(t, true, matchingRules[0].Metadata()[2].Value())
	assert.Equal(t, "some_string", matchingRules[0].Metadata()[3].Identifier())
	assert.Equal(t, "hello", matchingRules[0].Metadata()[3].Value())
	assert.Equal(t, "some_bytes", matchingRules[0].Metadata()[4].Identifier())
	assert.Equal(t, []byte{0, 1, 2}, matchingRules[0].Metadata()[4].Value())
}

func BenchmarkScan(b *testing.B) {
	rules, _ := Compile(`rule t {
		strings:
			$foo = "foo"
			$bar = "bar"
			$baz = "baz"
			$a = "a"
			$b = "b"
			$c = "c"
            $d = "d"
		condition: any of them
	}`)
	scanner := NewScanner(rules)
	for i := 0; i < b.N; i++ {
		results, _ := scanner.Scan([]byte("foo"))
		for _, rule := range results.MatchingRules() {
			_ = rule.Identifier()
		}
	}
}

func TestScannerFastScan(t *testing.T) {
	r, _ := Compile(`
    rule t {
        strings:
            $a = "foo"
        condition:
            $a
    }`)
	s := NewScanner(r)
	s.FastScan(true)
	scanResults, _ := s.Scan([]byte("foofoofoo"))
	matchingRules := scanResults.MatchingRules()

	assert.Len(t, matchingRules, 1)
	assert.Len(t, matchingRules[0].Patterns(), 1)
	assert.Len(t, matchingRules[0].Patterns()[0].Matches(), 1)
}

func TestScannerMaxMatchesPerPattern(t *testing.T) {
	r, _ := Compile(`
    rule t {
        strings:
            $a = "foo"
        condition:
            #a == 1
    }`)
	s := NewScanner(r)
	s.MaxMatchesPerPattern(1)
	scanResults, _ := s.Scan([]byte("foofoofoo"))
	matchingRules := scanResults.MatchingRules()

	assert.Len(t, matchingRules, 1)
}

func TestScannerMaxMatchesReached(t *testing.T) {
	r, _ := Compile(`
    rule t {
        strings:
            $a = "foo"
        condition:
            #a == 3
    }`)
	s := NewScanner(r)

	// With the default limit the rule matches and nothing is reported.
	scanResults, _ := s.Scan([]byte("foofoofoo"))
	assert.Len(t, scanResults.MatchingRules(), 1)
	assert.Empty(t, scanResults.MaxMatchesReached())

	// With a limit of 2, `$a` reaches it and the rule doesn't match.
	s.MaxMatchesPerPattern(2)
	scanResults, _ = s.Scan([]byte("foofoofoo"))
	assert.Empty(t, scanResults.MatchingRules())

	reached := scanResults.MaxMatchesReached()
	assert.Len(t, reached, 1)
	assert.Equal(t, "t", reached[0].Rule().Identifier())
	assert.Equal(t, "default", reached[0].Rule().Namespace())
	assert.Equal(t, "$a", reached[0].Pattern().Identifier())
	assert.Len(t, reached[0].Pattern().Matches(), 2)
}

func TestScannerGarbageCollected(t *testing.T) {
	r, _ := Compile(`rule t { condition: true }`)
	collected := make(chan struct{})

	func() {
		s := NewScanner(r)
		runtime.AddCleanup(s, func(ch chan struct{}) { close(ch) }, collected)
		s.Scan([]byte{})
	}()

	// The scanner has a finalizer, so it takes at least two GC cycles to
	// free it: one for running the finalizer, and another one for freeing
	// the memory.
	for i := 0; i < 10; i++ {
		runtime.GC()
		select {
		case <-collected:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}

	t.Fatal("scanner was not garbage collected")
}

func TestScannerConcurrentGoroutinesWithModule(t *testing.T) {
	const rule = `
import "pe"
rule uses_pe {
	condition: pe.number_of_sections > 100
}`

	r, err := Compile(rule)
	require.NoError(t, err)
	defer r.Destroy()

	data := []byte("not a PE file")
	const workers = 16
	const scans = 2000

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := NewScanner(r)
			defer s.Destroy()
			for j := 0; j < scans; j++ {
				_, err := s.Scan(data)
				if err != nil {
					t.Errorf("scan failed: %v", err)
					return
				}
				runtime.Gosched()
			}
		}()
	}
	wg.Wait()
}
