package main

import (
 "encoding/json"
 "fmt"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestPythonFloatCanonicalizationVectors(t *testing.T) {
 cases := map[string]string{
  "1.0":"1.0", "-0.0":"-0.0", "0.0001":"0.0001", "0.00001":"1e-05",
  "1000000000000000.0":"1000000000000000.0", "1e+16":"1e+16",
  "1.2345678901234567":"1.2345678901234567", "1e-07":"1e-07",
  "1.2e+20":"1.2e+20", "1000000.0":"1000000.0",
  "1e-324":"0.0", "-1e-324":"-0.0", "1e-4000":"0.0",
  "5e-324":"5e-324", "-5e-324":"-5e-324",
 }
 for input,want := range cases {
  got,err:=canonical(json.Number(input)); if err!=nil {t.Fatalf("%s: %v",input,err)}
  if string(got)!=want {t.Errorf("%s: got %s want %s",input,got,want)}
 }
}

func TestFloatCanonicalizationRejectsOverflowAndNonFinite(t *testing.T) {
 for _, input := range []string{"1e309", "-1e309", "NaN", "Infinity", "-Infinity"} {
  if _, err := canonical(json.Number(input)); err == nil {
   t.Errorf("expected non-finite or out-of-range number rejection: %s", input)
  }
 }
}

func TestLiteralSurrogateEscapeTextIsPreserved(t *testing.T) {
    cases := []struct {
        raw  string
        want string
    }{
        {`"\\ud800"`, `\ud800`},
        {`"prefix \\udc00 suffix"`, `prefix \udc00 suffix`},
    }
    for _, test := range cases {
        value, err := decodeStrict([]byte(test.raw))
        if err != nil {
            t.Fatalf("literal surrogate-looking text rejected: %s: %v", test.raw, err)
        }
        got, ok := value.(string)
        if !ok || got != test.want {
            t.Fatalf("literal escape text mismatch: got=%q want=%q", got, test.want)
        }
    }
}


func TestDuplicateKeysAndUnpairedSurrogatesRejected(t *testing.T) {
 for _,raw:=range []string{"{\"x\":1,\"x\":2}","\"\\ud800\"","\"\\udc00\""} {
  if _,err:=decodeStrict([]byte(raw));err==nil {t.Errorf("expected rejection: %s",raw)}
 }
 if _,err:=decodeStrict([]byte("\"\\ud83d\\ude00\""));err!=nil {t.Fatalf("valid pair rejected: %v",err)}
}
func TestPythonSignedGoldenPackageVerifies(t *testing.T) {
 result:=verify(filepath.Join("testdata","python-signed-float-package.json"),filepath.Join("testdata","python-public.pem"),"")
 if result["valid"]!=true {t.Fatalf("golden package failed: %#v",result)}
}
func TestTamperedGoldenPackageRejected(t *testing.T) {
 raw,err:=os.ReadFile(filepath.Join("testdata","python-signed-float-package.json"));if err!=nil{t.Fatal(err)}
 raw=[]byte(strings.Replace(string(raw),"cross-language-float-fixture","forged-run",1))
 p:=filepath.Join(t.TempDir(),"tampered.json");if err=os.WriteFile(p,raw,0600);err!=nil{t.Fatal(err)}
 result:=verify(p,filepath.Join("testdata","python-public.pem"),"")
 if result["valid"]!=false {t.Fatalf("tampered package valid: %#v",result)}
}

func TestJSONNestingLimitMatchesPythonBoundary(t *testing.T) {
    accepted := []byte(strings.Repeat("[", 1000) + "0" + strings.Repeat("]", 1000))
    if _, err := decodeStrict(accepted); err != nil {
        t.Fatalf("1000 container levels should be accepted: %v", err)
    }

    rejected := []byte(strings.Repeat("[", 1001) + "0" + strings.Repeat("]", 1001))
    if _, err := decodeStrict(rejected); err == nil {
        t.Fatal("1001 container levels should be rejected")
    }
}


func TestExcessiveJSONNestingRejected(t *testing.T) {
 raw := []byte(strings.Repeat("[", 1002) + "0" + strings.Repeat("]", 1002))
 if _, err := decodeStrict(raw); err == nil { t.Fatal("expected nesting limit rejection") }
}

func TestPinnedFingerprintMismatchRejected(t *testing.T) {
 result := verify(filepath.Join("testdata", "python-signed-float-package.json"), filepath.Join("testdata", "python-public.pem"), strings.Repeat("0", 64))
 if result["valid"] != false { t.Fatalf("wrong fingerprint pin accepted: %#v", result) }
}

func TestUppercaseSignatureHexRejected(t *testing.T) {
 raw, err := os.ReadFile(filepath.Join("testdata", "python-signed-float-package.json")); if err != nil { t.Fatal(err) }
 sig := "5a105c21e0160c9d2f6b88cc80ea237f10a64e171ece2202113640f4f522defc8e331b99c3752c31f4356a642db230cb1ad1b973fc2853bc8026c47a1e94000d"
 raw = []byte(strings.Replace(string(raw), sig, strings.ToUpper(sig), 1))
 p := filepath.Join(t.TempDir(), "uppercase-signature.json"); if err = os.WriteFile(p, raw, 0600); err != nil { t.Fatal(err) }
 result := verify(p, filepath.Join("testdata", "python-public.pem"), "")
 if result["valid"] != false { t.Fatalf("uppercase signature accepted: %#v", result) }
}


func loadHostCaptureFixture(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "host-capture-record.json"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := decodeStrict(raw)
	if err != nil {
		t.Fatal(err)
	}
	record, ok := obj(value)
	if !ok {
		t.Fatal("host capture fixture must be an object")
	}
	return record
}

func makeHostCapturePackageEvents(record map[string]any) []any {
	collectorID, _ := str(record["collector_id"])
	recordHash, _ := str(record["record_hash"])
	header := map[string]any{
		"event_type": "host_capture_journal_header",
		"payload": map[string]any{
			"journal_format": hostCaptureFormat,
			"collector_id": collectorID,
			"record_count": json.Number("1"),
			"journal_final_hash": recordHash,
			"journal_integrity": "verified",
			"collector_authenticity": "not_established",
			"payload_retention": "digest_only",
		},
	}
	observation := map[string]any{
		"event_type": "host_capture_observation",
		"payload": map[string]any{"collector_record": record},
	}
	return []any{
		map[string]any{"event": header},
		map[string]any{"event": observation},
	}
}

func TestPythonGeneratedHostCaptureJournalVerifiesInGo(t *testing.T) {
	record := loadHostCaptureFixture(t)
	status, errorsOut := verifyEmbeddedHostCapture(makeHostCapturePackageEvents(record))
	if status != "verified" {
		t.Fatalf("expected verified host capture chain, status=%s errors=%v", status, errorsOut)
	}
	if len(errorsOut) != 0 {
		t.Fatalf("unexpected host capture errors: %v", errorsOut)
	}
}

func TestHostCaptureTamperingRejectedByGo(t *testing.T) {
	record := loadHostCaptureFixture(t)
	event, ok := obj(record["event"])
	if !ok {
		t.Fatal("fixture event must be an object")
	}
	event["response_bytes"] = json.Number("999")
	status, errorsOut := verifyEmbeddedHostCapture(makeHostCapturePackageEvents(record))
	if status != "invalid" || len(errorsOut) == 0 {
		t.Fatalf("tampered host capture was accepted: status=%s errors=%v", status, errorsOut)
	}
}

func TestHostCaptureSemanticContradictionRejectedAfterRehash(t *testing.T) {
	record := loadHostCaptureFixture(t)
	event, ok := obj(record["event"])
	if !ok {
		t.Fatal("fixture event must be an object")
	}
	event["outcome"] = "transport_error"
	event["http_status"] = nil
	collectorID, _ := str(record["collector_id"])
	sequence := record["sequence"]
	previous, _ := str(record["previous_hash"])
	body := map[string]any{
		"format": hostCaptureFormat,
		"collector_id": collectorID,
		"sequence": sequence,
		"previous_hash": previous,
		"event": event,
	}
	canonicalBody, err := canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	record["record_hash"] = sha(append([]byte(hostCaptureEventDomain), canonicalBody...))
	status, errorsOut := verifyEmbeddedHostCapture(makeHostCapturePackageEvents(record))
	if status != "invalid" || !strings.Contains(strings.Join(errorsOut, " "), "transport_error") {
		t.Fatalf("semantically invalid but rehashed event was accepted: status=%s errors=%v", status, errorsOut)
	}
}

func TestOrphanedHostCaptureObservationRejected(t *testing.T) {
	record := loadHostCaptureFixture(t)
	events := makeHostCapturePackageEvents(record)
	status, errorsOut := verifyEmbeddedHostCapture(events[1:])
	if status != "invalid" || !strings.Contains(strings.Join(errorsOut, " "), "without a group header") {
		t.Fatalf("orphaned host capture observation was accepted: status=%s errors=%v", status, errorsOut)
	}
}

func TestEmbeddedCaptureAggregateLimitCountsMalformedObservations(t *testing.T) {
    events := []any{
        map[string]any{
            "event": map[string]any{
                "event_type": "host_capture_journal_header",
                "payload": map[string]any{
                    "journal_format": hostCaptureFormat,
                    "collector_id": "aggregate-malformed-observations",
                    "record_count": json.Number("25001"),
                    "journal_final_hash": strings.Repeat("0", 64),
                    "journal_integrity": "verified",
                    "collector_authenticity": "not_established",
                    "payload_retention": "digest_only",
                },
            },
        },
    }
    for index := 0; index < int(maxHostCaptureRecords)+1; index++ {
        events = append(events, map[string]any{
            "event": map[string]any{
                "event_type": "host_capture_observation",
                "payload": "malformed",
            },
        })
    }

    status, errorsOut := verifyEmbeddedHostCapture(events)
    joined := strings.Join(errorsOut, " ")
    if status != "invalid" || !strings.Contains(joined, "aggregate limit") {
        t.Fatalf("malformed observations bypassed aggregate record limit: status=%s errors=%v", status, errorsOut)
    }
}

func TestHostCaptureIntegerFieldsUseSigned64BitBounds(t *testing.T) {
    original := loadHostCaptureFixture(t)
    baseEvent, ok := obj(original["event"])
    if !ok {
        t.Fatal("fixture event must be an object")
    }
    fields := []string{"request_bytes", "response_bytes", "elapsed_ns"}
    for _, field := range fields {
        t.Run(field, func(t *testing.T) {
            valid := map[string]any{}
            for key, value := range baseEvent {
                valid[key] = value
            }
            valid[field] = json.Number("9223372036854775807")
            if err := validateHostCaptureEvent(valid); err != nil {
                t.Fatalf("maximum signed 64-bit value rejected: %v", err)
            }

            invalid := map[string]any{}
            for key, value := range baseEvent {
                invalid[key] = value
            }
            invalid[field] = json.Number("9223372036854775808")
            if err := validateHostCaptureEvent(invalid); err == nil {
                t.Fatal("integer above signed 64-bit range accepted")
            }
        })
    }
}

func TestMalformedHostCaptureObservationsCountTowardDeclaredRecords(t *testing.T) {
    cases := []struct {
        name string
        payload any
        expected string
    }{
        {"invalid_payload", "malformed", "has an invalid payload"},
        {"non_object_record", map[string]any{"collector_record": []any{}}, "record is not an object"},
    }
    for _, testCase := range cases {
        t.Run(testCase.name, func(t *testing.T) {
            record := loadHostCaptureFixture(t)
            events := makeHostCapturePackageEvents(record)
            observation, ok := obj(events[1])
            if !ok {
                t.Fatal("observation wrapper must be an object")
            }
            observationEvent, ok := obj(observation["event"])
            if !ok {
                t.Fatal("observation event must be an object")
            }
            observationEvent["payload"] = testCase.payload

            status, errorsOut := verifyEmbeddedHostCapture(events)
            joined := strings.Join(errorsOut, " ")
            if status != "invalid" || !strings.Contains(joined, testCase.expected) {
                t.Fatalf("malformed observation not rejected as expected: status=%s errors=%v", status, errorsOut)
            }
            if strings.Contains(joined, "record_count does not match observations") {
                t.Fatalf("malformed observation was omitted from observation count: %v", errorsOut)
            }
        })
    }
}

func TestMalformedHostCaptureHeaderDoesNotStartGroup(t *testing.T) {
	record := loadHostCaptureFixture(t)
	events := makeHostCapturePackageEvents(record)
	header, ok := obj(events[0])
	if !ok {
		t.Fatal("header wrapper must be an object")
	}
	headerEvent, ok := obj(header["event"])
	if !ok {
		t.Fatal("header event must be an object")
	}
	headerEvent["payload"] = "malformed"
	status, errorsOut := verifyEmbeddedHostCapture(events)
	joined := strings.Join(errorsOut, " ")
	if status != "invalid" || !strings.Contains(joined, "without a group header") {
		t.Fatalf("observation after malformed header was assigned to a group: status=%s errors=%v", status, errorsOut)
	}
}

func TestPackagesWithoutHostCaptureRemainSupported(t *testing.T) {
	status, errorsOut := verifyEmbeddedHostCapture([]any{})
	if status != "not_present" || len(errorsOut) != 0 {
		t.Fatalf("ordinary evidence package status=%s errors=%v", status, errorsOut)
	}
}


func makeSecondHostCaptureFixture(t *testing.T, original map[string]any, requestedCollectorID ...string) map[string]any {
	t.Helper()
	record := map[string]any{}
	for key, value := range original {
		record[key] = value
	}
	originalEvent, ok := obj(original["event"])
	if !ok {
		t.Fatal("original host capture event must be an object")
	}
	event := map[string]any{}
	for key, value := range originalEvent {
		event[key] = value
	}
	record["event"] = event
	collectorID := "collector-go-cross-test-2"
	if len(requestedCollectorID) > 0 {
		collectorID = requestedCollectorID[0]
	}
	record["collector_id"] = collectorID
	previousHash := sha([]byte(hostCaptureGenesisDomain + collectorID))
	record["previous_hash"] = previousHash
	body := map[string]any{
		"format": hostCaptureFormat,
		"collector_id": collectorID,
		"sequence": record["sequence"],
		"previous_hash": previousHash,
		"event": event,
	}
	canonicalBody, err := canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	record["record_hash"] = sha(append([]byte(hostCaptureEventDomain), canonicalBody...))
	return record
}

func TestMultipleIndependentHostCaptureGroupsVerifyInGo(t *testing.T) {
	first := loadHostCaptureFixture(t)
	second := makeSecondHostCaptureFixture(t, first)
	events := append(makeHostCapturePackageEvents(first), makeHostCapturePackageEvents(second)...)
	status, errorsOut := verifyEmbeddedHostCapture(events)
	if status != "verified" || len(errorsOut) != 0 {
		t.Fatalf("expected multiple collector groups to verify, status=%s errors=%v", status, errorsOut)
	}
}

func TestDuplicateCollectorIDsAcrossHostCaptureGroupsRejected(t *testing.T) {
	record := loadHostCaptureFixture(t)
	events := append(makeHostCapturePackageEvents(record), makeHostCapturePackageEvents(record)...)
	status, errorsOut := verifyEmbeddedHostCapture(events)
	if status != "invalid" || !strings.Contains(strings.Join(errorsOut, " "), "reuses collector_id") {
		t.Fatalf("duplicate collector groups accepted: status=%s errors=%v", status, errorsOut)
	}
}

func TestHostCaptureGroupCannotResumeAfterUnrelatedEvidenceEvent(t *testing.T) {
	record := loadHostCaptureFixture(t)
	events := makeHostCapturePackageEvents(record)
	events = append(events[:1], append([]any{
		map[string]any{"event": map[string]any{"event_type": "ordinary_noca_event"}},
	}, events[1:]...)...)
	status, errorsOut := verifyEmbeddedHostCapture(events)
	if status != "invalid" || !strings.Contains(strings.Join(errorsOut, " "), "without a group header") {
		t.Fatalf("non-contiguous host capture group accepted: status=%s errors=%v", status, errorsOut)
	}
}


func TestHostCaptureIncompleteResponseOutcomeVerifiesInGo(t *testing.T) {
	record := loadHostCaptureFixture(t)
	event, ok := obj(record["event"])
	if !ok {
		t.Fatal("fixture event must be an object")
	}
	event["outcome"] = "response_incomplete"
	collectorID, _ := str(record["collector_id"])
	sequence := record["sequence"]
	previous, _ := str(record["previous_hash"])
	body := map[string]any{
		"format": hostCaptureFormat,
		"collector_id": collectorID,
		"sequence": sequence,
		"previous_hash": previous,
		"event": event,
	}
	canonicalBody, err := canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	record["record_hash"] = sha(append([]byte(hostCaptureEventDomain), canonicalBody...))
	status, errorsOut := verifyEmbeddedHostCapture(makeHostCapturePackageEvents(record))
	if status != "verified" || len(errorsOut) != 0 {
		t.Fatalf("valid incomplete response capture rejected: status=%s errors=%v", status, errorsOut)
	}
}


func TestBoundedEvidenceFileReadRejectsOversizedSparseFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized-evidence.json")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxInput + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	if _, err := readBoundedFile(path, maxInput); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized file rejection, got %v", err)
	}
	result := verify(path, "unused-public-key.pem", "")
	if result["valid"] != false {
		t.Fatalf("oversized evidence file unexpectedly accepted: %#v", result)
	}
}

func TestBoundedPublicKeyReadRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oversized-key.pem")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Truncate(maxPublicKeyInput + 1); err != nil {
		file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readBoundedFile(path, maxPublicKeyInput); err == nil {
		t.Fatal("expected oversized public key file rejection")
	}
}


func TestVerifierRejectsEvidenceWithTooManyEvents(t *testing.T) {
	events := make([]any, maxEvidenceEvents+1)
	raw, err := json.Marshal(map[string]any{"events": events})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "too-many-events.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	result := verify(path, "unused-public-key.pem", "")
	if result["valid"] != false {
		t.Fatalf("oversized event array accepted: %#v", result)
	}
	errorsOut, ok := result["errors"].([]string)
	if !ok || len(errorsOut) == 0 || !strings.Contains(errorsOut[0], "event count exceeds") {
		t.Fatalf("unexpected verifier response: %#v", result)
	}
}


func TestEmbeddedHostCaptureEnforcesCollectorGroupLimit(t *testing.T) {
    events := make([]any, 0, maxHostCaptureJournals+1)
    for index := int64(0); index < maxHostCaptureJournals+1; index++ {
        collectorID := fmt.Sprintf("collector-limit-%d", index)
        events = append(events, map[string]any{
            "event": map[string]any{
                "event_type": "host_capture_journal_header",
                "payload": map[string]any{
                    "journal_format": hostCaptureFormat,
                    "collector_id": collectorID,
                    "record_count": json.Number("1"),
                    "journal_final_hash": strings.Repeat("0", 64),
                    "journal_integrity": "verified",
                    "collector_authenticity": "not_established",
                    "payload_retention": "digest_only",
                },
            },
        })
    }

    status, errorsOut := verifyEmbeddedHostCapture(events)
    joined := strings.Join(errorsOut, " ")
    if status != "invalid" || !strings.Contains(joined, "collector limit") {
        t.Fatalf("too many collector groups accepted: status=%s errors=%v", status, errorsOut)
    }
}


func TestEmbeddedCaptureGroupLimitDiagnosticIsBoundedForMalformedHeaders(t *testing.T) {
    events := make([]any, 0, maxHostCaptureJournals+8)
    for index := int64(0); index < maxHostCaptureJournals+8; index++ {
        events = append(events, map[string]any{
            "event": map[string]any{
                "event_type": "host_capture_journal_header",
                "payload": "malformed",
            },
        })
    }

    status, errorsOut := verifyEmbeddedHostCapture(events)
    limitErrors := 0
    for _, message := range errorsOut {
        if strings.Contains(message, "collector limit") {
            limitErrors++
        }
    }
    if status != "invalid" || limitErrors != 1 {
        t.Fatalf("collector limit diagnostic was not bounded: status=%s limit_errors=%d errors=%v", status, limitErrors, errorsOut)
    }
}


func TestEmbeddedVerifierRejectsMoreThanMaximumCollectorGroups(t *testing.T) {
	first := loadHostCaptureFixture(t)
	events := []any{}
	events = append(events, makeHostCapturePackageEvents(first)...)
	for index := int64(1); index < maxHostCaptureJournals+1; index++ {
		collectorID := fmt.Sprintf("collector-group-limit-%d", index)
		record := makeSecondHostCaptureFixture(t, first, collectorID)
		events = append(events, makeHostCapturePackageEvents(record)...)
	}

	status, errorsOut := verifyEmbeddedHostCapture(events)
	if status != "invalid" || !strings.Contains(strings.Join(errorsOut, " "), "collector limit") {
		t.Fatalf("too many host capture groups accepted: status=%s errors=%v", status, errorsOut)
	}
}


func TestHostCaptureTimestampValidationMatchesRFC3339Grammar(t *testing.T) {
	original := loadHostCaptureFixture(t)
	baseEvent, ok := obj(original["event"])
	if !ok {
		t.Fatal("fixture event must be an object")
	}
	cases := []struct {
		timestamp string
		valid     bool
	}{
		{"2026-12-21T12:34:56Z", true},
		{"2026-12-21T12:34:56.123456789+02:00", true},
		{"2026-12-21T12:34:56.12345678901234567890Z", true},
		{"2026-12-21T12:34:56-05:30", true},
		{"2026-12-21T12:34:56+23:59", true},
		{"0000-02-29T12:34:56Z", true},
		{"2026-12-21T12:34:56+24:00", false},
		{"2026-12-21T12:34:56+23:60", false},
		{"2026-12-21T12:34:56+0000", false},
		{"2026-12-21 12:34:56Z", false},
		{"2026-02-30T12:34:56Z", false},
		{"0000-02-30T12:34:56Z", false},
	}
	for _, testCase := range cases {
		t.Run(testCase.timestamp, func(t *testing.T) {
			event := map[string]any{}
			for key, value := range baseEvent {
				event[key] = value
			}
			event["observed_at"] = testCase.timestamp
			err := validateHostCaptureEvent(event)
			if testCase.valid && err != nil {
				t.Fatalf("valid RFC 3339 timestamp rejected: %v", err)
			}
			if !testCase.valid && err == nil {
				t.Fatal("invalid RFC 3339 timestamp accepted")
			}
		})
	}
}


func TestBoundedFileReadRejectsDirectories(t *testing.T) {
	path := t.TempDir()
	if _, err := readBoundedFile(path, maxInput); err == nil {
		t.Fatal("directory accepted as an evidence input file")
	}
}

func TestBoundedFileReadRejectsFinalSymbolicLinks(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.json")
	link := filepath.Join(dir, "input-link.json")
	if err := os.WriteFile(target, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symbolic link creation is unavailable: %v", err)
	}
	if _, err := readBoundedFile(link, maxInput); err == nil {
		t.Fatal("final-component symbolic link accepted")
	}
}

func TestBoundedFileReadAcceptsRegularInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "input.json")
	want := []byte("{\"evidence\":true}")
	if err := os.WriteFile(path, want, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readBoundedFile(path, maxInput)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("readBoundedFile returned %q, want %q", got, want)
	}
}
