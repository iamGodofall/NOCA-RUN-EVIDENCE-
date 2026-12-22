// noca-evidence-verify is a dependency-free Go verifier for NOCA Evidence v0.1.
// It intentionally does not trust the Python package implementation.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const format = "noca-evidence/0.1"
const eventDomain = "NOCA-EVIDENCE-EVENT\x00v0.1\x00"
const genesisDomain = "NOCA-EVIDENCE-GENESIS\x00v0.1\x00"
const maxInput = 64 << 20
const maxPublicKeyInput = 64 << 10
const maxEvidenceEvents = 55_000

func readBoundedFile(path string, maximum int64) ([]byte, error) {
    if maximum < 0 || maximum == math.MaxInt64 {
        return nil, errors.New("invalid file size limit")
    }

    file, err := openRegularInput(path)
    if err != nil {
        return nil, fmt.Errorf("cannot open a regular input file: %w", err)
    }
    defer file.Close()

    before, err := file.Stat()
    if err != nil {
        return nil, fmt.Errorf("cannot inspect input file: %w", err)
    }
    if !before.Mode().IsRegular() {
        return nil, errors.New("input path must refer to a regular file")
    }
    if before.Size() > maximum {
        return nil, fmt.Errorf("file exceeds the %d-byte limit", maximum)
    }

    raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
    if err != nil {
        return nil, fmt.Errorf("cannot read input file: %w", err)
    }
    if int64(len(raw)) > maximum {
        return nil, fmt.Errorf("file exceeds the %d-byte limit", maximum)
    }

    after, err := file.Stat()
    if err != nil {
        return nil, fmt.Errorf("cannot recheck input file: %w", err)
    }
    pathInfo, err := os.Lstat(path)
    if err != nil {
        return nil, fmt.Errorf("input path changed or became unavailable: %w", err)
    }
    if pathInfo.Mode()&os.ModeSymlink != 0 || !pathInfo.Mode().IsRegular() ||
        !os.SameFile(before, pathInfo) {
        return nil, errors.New("input path was replaced or is no longer a regular file")
    }
    if !os.SameFile(before, after) || before.Size() != after.Size() ||
        !before.ModTime().Equal(after.ModTime()) || int64(len(raw)) != after.Size() {
        return nil, errors.New("input file changed while being read")
    }

    return raw, nil
}

func decodeValue(d *json.Decoder) (any, error) { return decodeValueDepth(d, 0) }

func decodeValueDepth(d *json.Decoder, depth int) (any, error) {
	t, err := d.Token()
	if err != nil { return nil, err }
	if delimiter, ok := t.(json.Delim); ok && (delimiter == '{' || delimiter == '[') && depth >= 1000 {
		return nil, errors.New("JSON nesting exceeds 1000 levels")
	}
	switch v := t.(type) {
	case json.Delim:
		switch v {
		case '{':
			m := map[string]any{}
			for d.More() {
				kt, e := d.Token(); if e != nil { return nil, e }
				k, ok := kt.(string); if !ok { return nil, errors.New("object key is not a string") }
				if _, exists := m[k]; exists { return nil, fmt.Errorf("duplicate JSON object key %q", k) }
				value, e := decodeValueDepth(d, depth+1); if e != nil { return nil, e }; m[k] = value
			}
			_, err = d.Token(); return m, err
		case '[':
			a := []any{}
			for d.More() { v, e := decodeValueDepth(d, depth+1); if e != nil { return nil, e }; a = append(a, v) }
			_, err = d.Token(); return a, err
		}
	case json.Number, string, bool, nil:
		return t, nil
	}
	return nil, fmt.Errorf("unexpected JSON token %v", t)
}

func validateSurrogateEscapes(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); i++ {
		if !inString { if raw[i] == '"' { inString = true }; continue }
		if raw[i] == '"' { inString = false; continue }
		if raw[i] != '\\' { continue }
		i++
		if i >= len(raw) { return errors.New("incomplete JSON escape") }
		if raw[i] != 'u' { continue }
		if i+4 >= len(raw) { return errors.New("incomplete Unicode escape") }
		code, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil { return errors.New("invalid Unicode escape") }
		i += 4
		if code >= 0xDC00 && code <= 0xDFFF { return errors.New("unpaired low surrogate in JSON string") }
		if code >= 0xD800 && code <= 0xDBFF {
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' { return errors.New("unpaired high surrogate in JSON string") }
			low, e := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if e != nil || low < 0xDC00 || low > 0xDFFF { return errors.New("unpaired high surrogate in JSON string") }
			i += 6
		}
	}
	return nil
}

func decodeStrict(raw []byte) (any, error) {
	if len(raw) > maxInput { return nil, fmt.Errorf("input exceeds %d bytes", maxInput) }
	if !utf8.Valid(raw) { return nil, errors.New("input is not valid UTF-8") }
	if err := validateSurrogateEscapes(raw); err != nil { return nil, err }
	d := json.NewDecoder(bytes.NewReader(raw)); d.UseNumber()
	v, err := decodeValue(d); if err != nil { return nil, err }
	if _, err = d.Token(); err != io.EOF { if err == nil { return nil, errors.New("trailing JSON data") }; return nil, err }
	return v, nil
}

func quoteString(s string) ([]byte, error) {
	if !utf8.ValidString(s) {
		return nil, errors.New("invalid UTF-8 string")
	}
	var b bytes.Buffer
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\b':
			b.WriteString("\\b")
		case '\f':
			b.WriteString("\\f")
		case '\n':
			b.WriteString("\\n")
		case '\r':
			b.WriteString("\\r")
		case '\t':
			b.WriteString("\\t")
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.Bytes(), nil
}

// Python's json.dumps emits shortest round-trip float text with fixed notation
// for decimal exponents [-4, 15], and pads scientific exponents to two digits.
func pythonFloat(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) { return "", errors.New("non-finite number") }
	if f == 0 { if math.Signbit(f) { return "-0.0", nil }; return "0.0", nil }
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	parts := strings.Split(sci, "e"); mant := parts[0]
	exp, err := strconv.Atoi(parts[1]); if err != nil { return "", err }
	if exp >= -4 && exp < 16 {
		sign := ""; if strings.HasPrefix(mant, "-") { sign = "-"; mant = mant[1:] }
		digits := strings.ReplaceAll(mant, ".", ""); point := 1 + exp
		var out string
		if point <= 0 { out = "0." + strings.Repeat("0", -point) + digits
		} else if point >= len(digits) { out = digits + strings.Repeat("0", point-len(digits)) + ".0"
		} else { out = digits[:point] + "." + digits[point:] }
		return sign + out, nil
	}
	expSign := "+"; if exp < 0 { expSign = "-"; exp = -exp }
	expDigits := strconv.Itoa(exp); if len(expDigits) < 2 { expDigits = "0" + expDigits }
	return mant + "e" + expSign + expDigits, nil
}

func canonical(v any) ([]byte, error) {
	switch x := v.(type) {
	case nil: return []byte("null"), nil
	case bool: if x { return []byte("true"), nil }; return []byte("false"), nil
	case string: return quoteString(x)
	case json.Number:
		s := string(x)
		if strings.ContainsAny(s, ".eE") { f, e := strconv.ParseFloat(s, 64); if e != nil { return nil, e }; out, e := pythonFloat(f); return []byte(out), e }
		z, ok := new(big.Int).SetString(s, 10); if !ok { return nil, fmt.Errorf("invalid integer %q", s) }; return []byte(z.String()), nil
	case []any:
		var b bytes.Buffer; b.WriteByte('[')
		for i, item := range x { if i > 0 { b.WriteByte(',') }; p, e := canonical(item); if e != nil { return nil, e }; b.Write(p) }
		b.WriteByte(']'); return b.Bytes(), nil
	case map[string]any:
		keys := make([]string, 0, len(x)); for k := range x { keys = append(keys, k) }; sort.Strings(keys)
		var b bytes.Buffer; b.WriteByte('{')
		for i, k := range keys {
			if i > 0 { b.WriteByte(',') }; q, e := quoteString(k); if e != nil { return nil, e }
			v, e := canonical(x[k]); if e != nil { return nil, e }; b.Write(q); b.WriteByte(':'); b.Write(v)
		}
		b.WriteByte('}'); return b.Bytes(), nil
	default: return nil, fmt.Errorf("unsupported JSON value type %T", v)
	}
}

func obj(v any) (map[string]any, bool) { x, ok := v.(map[string]any); return x, ok }
func str(v any) (string, bool) { x, ok := v.(string); return x, ok }
func integer(v any) (int64, bool) {
	n, ok := v.(json.Number); if !ok || strings.ContainsAny(string(n), ".eE") { return 0, false }
	x, e := strconv.ParseInt(string(n), 10, 64); return x, e == nil
}
func exactKeys(m map[string]any, keys ...string) bool {
	if len(m) != len(keys) { return false }; for _, k := range keys { if _, ok := m[k]; !ok { return false } }; return true
}
func sha(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func genesis(runID string) string { return sha([]byte(genesisDomain + runID)) }
func eventHash(runID string, seq int, prev string, event map[string]any) (string, error) {
	body := map[string]any{"format": format, "run_id": runID, "sequence": json.Number(strconv.Itoa(seq)), "previous_hash": prev, "event": event}
	c, e := canonical(body); if e != nil { return "", e }; return sha(append([]byte(eventDomain), c...)), nil
}

func verify(path, keyPath, expectedFP string) map[string]any {
	errorsOut := []string{}
	raw, err := readBoundedFile(path, maxInput); if err != nil { return map[string]any{"valid": false, "errors": []string{err.Error()}} }
	parsed, err := decodeStrict(raw); if err != nil { return map[string]any{"valid": false, "errors": []string{err.Error()}} }
	p, ok := obj(parsed); if !ok { return map[string]any{"valid": false, "errors": []string{"evidence package must be a JSON object"}} }
	if eventItems, ok := p["events"].([]any); ok && len(eventItems) > maxEvidenceEvents {
		return map[string]any{
			"valid": false,
			"errors": []string{fmt.Sprintf("evidence event count exceeds the %d-event limit", maxEvidenceEvents)},
		}
	}
	top := []string{"format", "run_id", "hash_algorithm", "signature_algorithm", "event_count", "genesis_hash", "final_hash", "events", "manifest", "public_key_fingerprint", "signature"}
	if !exactKeys(p, top...) { errorsOut = append(errorsOut, "top-level fields do not match v0.1 specification") }
	manifest, ok := obj(p["manifest"]); if !ok { return map[string]any{"valid": false, "errors": []string{"manifest must be an object"}} }
	mkeys := []string{"format", "run_id", "hash_algorithm", "signature_algorithm", "event_count", "genesis_hash", "final_hash"}
	if !exactKeys(manifest, mkeys...) { errorsOut = append(errorsOut, "manifest fields do not match v0.1 specification") }
	for _, k := range mkeys { if p[k] != manifest[k] { errorsOut = append(errorsOut, "top-level "+k+" does not match signed manifest") } }
	mf, _ := str(manifest["format"]); if mf != format { errorsOut = append(errorsOut, "unsupported format version") }
	ha, _ := str(manifest["hash_algorithm"]); sa, _ := str(manifest["signature_algorithm"])
	if ha != "sha256" || sa != "ed25519" { errorsOut = append(errorsOut, "unsupported cryptographic algorithm") }
	runID, ok := str(manifest["run_id"]); if !ok || strings.TrimSpace(runID) == "" { errorsOut = append(errorsOut, "invalid run_id"); runID = "" }
	count, countOK := integer(manifest["event_count"]); if !countOK || count < 0 { errorsOut = append(errorsOut, "invalid manifest event_count") }
	events, ok := p["events"].([]any); if !ok { errorsOut = append(errorsOut, "events must be an array"); events = []any{} }
	if len(events) > maxEvidenceEvents {
		return map[string]any{
			"valid": false,
			"errors": []string{fmt.Sprintf("evidence event count exceeds the %d-event limit", maxEvidenceEvents)},
		}
	}
	if countOK && count != int64(len(events)) { errorsOut = append(errorsOut, "event_count does not match events array") }
	prev := genesis(runID); if manifest["genesis_hash"] != prev { errorsOut = append(errorsOut, "genesis_hash mismatch") }
	for i, rawEvent := range events {
		rec, ok := obj(rawEvent); if !ok { errorsOut = append(errorsOut, fmt.Sprintf("event record %d must be an object", i)); continue }
		if !exactKeys(rec, "sequence", "previous_hash", "event", "event_hash") { errorsOut = append(errorsOut, fmt.Sprintf("event record %d fields do not match v0.1 specification", i)) }
		seq, ok := integer(rec["sequence"]); if !ok || seq != int64(i) { errorsOut = append(errorsOut, fmt.Sprintf("event sequence mismatch at index %d", i)) }
		if rec["previous_hash"] != prev { errorsOut = append(errorsOut, fmt.Sprintf("previous_hash mismatch at sequence %d", i)) }
		event, ok := obj(rec["event"]); if !ok { errorsOut = append(errorsOut, fmt.Sprintf("event payload at sequence %d must be an object", i)); continue }
		et, _ := str(event["event_type"]); if strings.TrimSpace(et) == "" { errorsOut = append(errorsOut, fmt.Sprintf("event %d has invalid event_type", i)) }
		calculated, e := eventHash(runID, i, prev, event); if e != nil { errorsOut = append(errorsOut, fmt.Sprintf("invalid event at sequence %d: %v", i, e)); continue }
		if rec["event_hash"] != calculated { errorsOut = append(errorsOut, fmt.Sprintf("event_hash mismatch at sequence %d", i)) }; prev = calculated
	}
	if manifest["final_hash"] != prev { errorsOut = append(errorsOut, "final_hash mismatch") }
	keyPEM, err := readBoundedFile(keyPath, maxPublicKeyInput)
	if err != nil { errorsOut = append(errorsOut, "could not read verification key")
	} else {
		block, _ := pem.Decode(keyPEM)
		if block == nil { errorsOut = append(errorsOut, "invalid public key PEM")
		} else {
			parsedKey, e := x509.ParsePKIXPublicKey(block.Bytes)
			if e != nil { errorsOut = append(errorsOut, "could not parse public key")
			} else if pub, ok := parsedKey.(ed25519.PublicKey); !ok { errorsOut = append(errorsOut, "public key must be Ed25519")
			} else {
				fp := sha(pub); supplied, _ := str(p["public_key_fingerprint"])
				if supplied != fp { errorsOut = append(errorsOut, "public key fingerprint mismatch") }
				if expectedFP != "" && expectedFP != fp { errorsOut = append(errorsOut, "trusted public key fingerprint mismatch") }
				sigText, _ := str(p["signature"]); sig, e := hex.DecodeString(sigText); canon, e2 := canonical(manifest)
				if e != nil || e2 != nil || len(sigText) != 128 || sigText != strings.ToLower(sigText) || len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, canon, sig) {
					errorsOut = append(errorsOut, "manifest signature invalid")
				}
			}
		}
	}
	captureStatus, captureErrors := verifyEmbeddedHostCapture(events)
	for _, captureErr := range captureErrors {
		errorsOut = append(errorsOut, "embedded host capture journal: "+captureErr)
	}
	return map[string]any{
		"valid": len(errorsOut) == 0,
		"errors": errorsOut,
		"run_id": runID,
		"event_count": len(events),
		"final_hash": manifest["final_hash"],
		"verifier": "noca-evidence-go/0.1",
		"source_authenticity": "not_established",
		"capture_journal_status": captureStatus,
	}
}

func main() {
	input := flag.String("input", "", "evidence package JSON")
	key := flag.String("public-key", "", "trusted Ed25519 public key PEM")
	expected := flag.String("expected-fingerprint", "", "optional pinned SHA-256 public-key fingerprint")
	flag.Parse()
	if *input == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "usage: noca-evidence-verify --input package.json --public-key public.pem [--expected-fingerprint HEX]")
		os.Exit(2)
	}
	result := verify(*input, *key, *expected)
	enc := json.NewEncoder(os.Stdout); enc.SetIndent("", "  "); _ = enc.Encode(result)
	if result["valid"] != true { os.Exit(1) }
}
