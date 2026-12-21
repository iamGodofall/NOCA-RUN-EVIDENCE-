package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	hostCaptureFormat        = "noca-host-capture/0.1"
	hostCaptureGenesisDomain = "NOCA-HOST-CAPTURE-GENESIS\x00v0.1\x00"
	hostCaptureEventDomain   = "NOCA-HOST-CAPTURE-EVENT\x00v0.1\x00"
	maxHostCaptureJournalBytes int64 = 16 << 20
	maxHostCaptureTotalBytes int64 = 24 << 20
	maxHostCaptureRecords int64 = 25_000
	maxHostCaptureJournals int64 = 32
)

var lowerSHA256 = regexp.MustCompile("^[0-9a-f]{64}$")
var rfc3339Timestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])package main

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	hostCaptureFormat        = "noca-host-capture/0.1"
	hostCaptureGenesisDomain = "NOCA-HOST-CAPTURE-GENESIS\x00v0.1\x00"
	hostCaptureEventDomain   = "NOCA-HOST-CAPTURE-EVENT\x00v0.1\x00"
	maxHostCaptureJournalBytes int64 = 16 << 20
	maxHostCaptureTotalBytes int64 = 24 << 20
	maxHostCaptureRecords int64 = 25_000
	maxHostCaptureJournals int64 = 32
)

)

func safeCaptureString(value any, field string, maximum int) (string, error) {
	textValue, ok := str(value)
	if !ok || textValue == "" || len([]rune(textValue)) > maximum {
		return "", fmt.Errorf("%s must be a non-empty string of at most %d characters", field, maximum)
	}
	for _, r := range textValue {
		if r < 32 || r == 127 {
			return "", fmt.Errorf("%s contains a control character", field)
		}
	}
	return textValue, nil
}

func nullableDigestAndSize(event map[string]any, digestField, sizeField string) error {
	digest := event[digestField]
	size := event[sizeField]
	if (digest == nil) != (size == nil) {
		return fmt.Errorf("%s and %s must both be null or both be present", digestField, sizeField)
	}
	if digest != nil {
		textValue, ok := str(digest)
		if !ok || !lowerSHA256.MatchString(textValue) {
			return fmt.Errorf("%s must be lowercase SHA-256 hex or null", digestField)
		}
	}
	if size != nil {
		n, ok := integer(size)
		if !ok || n < 0 {
			return fmt.Errorf("%s must be a non-negative integer or null", sizeField)
		}
	}
	return nil
}

func validateHostCaptureEvent(event map[string]any) error {
	fields := []string{
		"schema", "capture_type", "provenance", "boundary", "method", "path",
		"request_sha256", "request_bytes", "response_sha256", "response_bytes",
		"http_status", "outcome", "correlation_id", "target_label", "observed_at",
		"elapsed_ns",
	}
	if !exactKeys(event, fields...) {
		return fmt.Errorf("capture event has an invalid field set")
	}
	if event["schema"] != hostCaptureFormat || event["provenance"] != "observed" {
		return fmt.Errorf("capture event schema or provenance is invalid")
	}
	captureType, ok := str(event["capture_type"])
	if !ok || (captureType != "controller_exchange" && captureType != "model_exchange") {
		return fmt.Errorf("capture event type is invalid")
	}
	if _, err := safeCaptureString(event["boundary"], "boundary", 128); err != nil {
		return err
	}
	method, err := safeCaptureString(event["method"], "method", 16)
	if err != nil {
		return err
	}
	if method != strings.ToUpper(method) {
		return fmt.Errorf("capture event method is invalid")
	}
	for _, b := range []byte(method) {
		if !((b >= 'A' && b <= 'Z')) {
			return fmt.Errorf("capture event method is invalid")
		}
	}
	path, err := safeCaptureString(event["path"], "path", 2048)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.ContainsAny(path, "?#") {
		return fmt.Errorf("capture event path is invalid")
	}
	if err := nullableDigestAndSize(event, "request_sha256", "request_bytes"); err != nil {
		return err
	}
	if err := nullableDigestAndSize(event, "response_sha256", "response_bytes"); err != nil {
		return err
	}

	outcome, ok := str(event["outcome"])
	if !ok {
		return fmt.Errorf("capture event outcome is invalid")
	}
	statusRaw := event["http_status"]
	var status int64
	if statusRaw != nil {
		var statusOK bool
		status, statusOK = integer(statusRaw)
		if !statusOK {
			return fmt.Errorf("capture event HTTP status is invalid")
		}
	}
	switch outcome {
	case "response_received", "response_incomplete":
		if status < 100 || status > 599 || event["http_status"] == nil {
			return fmt.Errorf("%s requires a valid HTTP status", outcome)
		}
		if event["response_sha256"] == nil {
			return fmt.Errorf("%s requires a response digest", outcome)
		}
	case "transport_error":
		if event["http_status"] != nil {
			return fmt.Errorf("status must be null without a received response")
		}
		if event["response_sha256"] != nil {
			return fmt.Errorf("transport_error cannot contain a received response digest")
		}
	case "not_attempted":
		if event["http_status"] != nil {
			return fmt.Errorf("status must be null without a received response")
		}
		if event["request_sha256"] != nil || event["response_sha256"] != nil {
			return fmt.Errorf("not_attempted cannot contain transmitted request or response digests")
		}
	default:
		return fmt.Errorf("capture event outcome is invalid")
	}

	for _, item := range []struct {
		field string
		max   int
	}{{"correlation_id", 256}, {"target_label", 128}} {
		value := event[item.field]
		if value != nil {
			if _, err := safeCaptureString(value, item.field, item.max); err != nil {
				return err
			}
		}
	}
	timestamp, err := safeCaptureString(event["observed_at"], "observed_at", 64)
	if err != nil {
		return err
	}
	if !rfc3339Timestamp.MatchString(timestamp) {
		return fmt.Errorf("observed_at must be an RFC 3339 timestamp with timezone")
	}
	if _, err := time.Parse(time.RFC3339Nano, timestamp); err != nil {
		return fmt.Errorf("observed_at must be an ISO-8601 timestamp with timezone")
	}
	if event["elapsed_ns"] != nil {
		elapsed, ok := integer(event["elapsed_ns"])
		if !ok || elapsed < 0 {
			return fmt.Errorf("elapsed_ns must be a non-negative integer or null")
		}
	}
	return nil
}

func validateHostCaptureRecord(record map[string]any, expectedCollector string, expectedSequence int64, previousHash string) (string, error) {
	if !exactKeys(record, "collector_id", "sequence", "previous_hash", "event", "record_hash") {
		return "", fmt.Errorf("record fields do not match host capture v0.1")
	}
	collectorID, err := safeCaptureString(record["collector_id"], "collector_id", 128)
	if err != nil {
		return "", err
	}
	if expectedCollector != "" && collectorID != expectedCollector {
		return "", fmt.Errorf("record changes collector_id")
	}
	sequence, ok := integer(record["sequence"])
	if !ok || sequence != expectedSequence {
		return "", fmt.Errorf("record sequence mismatch")
	}
	if record["previous_hash"] != previousHash {
		return "", fmt.Errorf("record previous_hash mismatch")
	}
	event, ok := obj(record["event"])
	if !ok {
		return "", fmt.Errorf("record event must be an object")
	}
	if err := validateHostCaptureEvent(event); err != nil {
		return "", err
	}
	body := map[string]any{
		"format": hostCaptureFormat,
		"collector_id": collectorID,
		"sequence": record["sequence"],
		"previous_hash": previousHash,
		"event": event,
	}
	canonicalBody, err := canonical(body)
	if err != nil {
		return "", err
	}
	calculated := sha(append([]byte(hostCaptureEventDomain), canonicalBody...))
	supplied, ok := str(record["record_hash"])
	if !ok || !lowerSHA256.MatchString(supplied) || supplied != calculated {
		return "", fmt.Errorf("record hash mismatch")
	}
	return calculated, nil
}

// verifyEmbeddedHostCapture checks the second, collector-local hash chain
// embedded inside an ordinary noca-evidence/0.1 package. The outer Ed25519
// signature does not substitute for this independent inner-chain validation.
func verifyEmbeddedHostCapture(events []any) (string, []string) {
	type captureGroup struct {
		collectorID string
		previousHash string
		finalHash string
		expectedCount int64
		observationCount int64
		journalBytes int64
	}

	errorsOut := []string{}
	seenCollectors := map[string]bool{}
	var current *captureGroup
	sawCapture := false
	var totalCaptureBytes int64
	var totalCaptureRecords int64
	var captureGroupCount int64
	groupLimitReported := false
	totalBytesLimitReported := false
	totalRecordsLimitReported := false

	finishGroup := func() {
		if current == nil {
			return
		}
		label := "host capture group " + current.collectorID
		if current.expectedCount != current.observationCount {
			errorsOut = append(errorsOut, label+" record_count does not match observations")
		}
		if current.observationCount < 1 {
			errorsOut = append(errorsOut, label+" contains no observations")
		}
		if current.finalHash != current.previousHash {
			errorsOut = append(errorsOut, label+" final hash does not match observations")
		}
		current = nil
	}

	for index, raw := range events {
		outer, ok := obj(raw)
		if !ok {
			finishGroup()
			continue
		}
		event, ok := obj(outer["event"])
		if !ok {
			finishGroup()
			continue
		}
		eventType, _ := str(event["event_type"])
		payload, _ := obj(event["payload"])

		switch eventType {
		case "host_capture_journal_header":
			sawCapture = true
			finishGroup()
			captureGroupCount++
			if captureGroupCount > maxHostCaptureJournals {
				errorsOut = append(errorsOut, fmt.Sprintf(
					"embedded capture journals exceed the %d-collector limit",
					maxHostCaptureJournals,
				))
			}

			group := &captureGroup{}
			current = group
			if payload == nil || !exactKeys(payload,
				"journal_format", "collector_id", "record_count", "journal_final_hash",
				"journal_integrity", "collector_authenticity", "payload_retention") {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture group %d header has an invalid field set", index))
				continue
			}
			formatValue, _ := str(payload["journal_format"])
			if formatValue != hostCaptureFormat {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture group %d has an unsupported journal format", index))
			}

			collectorID, _ := str(payload["collector_id"])
			group.collectorID = collectorID
			if _, err := safeCaptureString(collectorID, "collector_id", 128); err != nil {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture group %d has an invalid collector_id", index))
			}
			if collectorID != "" {
				if seenCollectors[collectorID] {
					errorsOut = append(errorsOut, "host capture package reuses collector_id across groups")
				}
				seenCollectors[collectorID] = true
			}

			count, countOK := integer(payload["record_count"])
			if !countOK || count < 1 {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture group %d has an invalid record_count", index))
			} else {
				group.expectedCount = count
				if count > maxHostCaptureRecords {
					errorsOut = append(errorsOut, fmt.Sprintf("host capture group %d exceeds the %d-record limit", index, maxHostCaptureRecords))
				}
			}
			finalHash, finalOK := str(payload["journal_final_hash"])
			if !finalOK || !lowerSHA256.MatchString(finalHash) {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture group %d has an invalid final hash", index))
			} else {
				group.finalHash = finalHash
			}
			if payload["journal_integrity"] != "verified" ||
				payload["collector_authenticity"] != "not_established" ||
				payload["payload_retention"] != "digest_only" {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture group %d assurance fields are invalid", index))
			}
			group.previousHash = sha([]byte(hostCaptureGenesisDomain + collectorID))

		case "host_capture_observation":
			sawCapture = true
			if current == nil {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture observation %d appears without a group header", index))
				continue
			}
			if payload == nil || !exactKeys(payload, "collector_record") {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture observation %d has an invalid payload", index))
				current.observationCount++
				totalCaptureRecords++
				continue
			}
			record, ok := obj(payload["collector_record"])
			if !ok {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture observation %d record is not an object", index))
				current.observationCount++
				totalCaptureRecords++
				continue
			}
			encodedRecord, encodeErr := canonical(record)
			if encodeErr != nil {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture observation %d cannot be canonicalised", index))
			} else {
				recordBytes := int64(len(encodedRecord) + 1)
				current.journalBytes += recordBytes
				totalCaptureBytes += recordBytes
				if current.journalBytes > maxHostCaptureJournalBytes && !groupLimitReported {
					errorsOut = append(errorsOut, fmt.Sprintf("host capture group exceeds the %d-byte journal limit", maxHostCaptureJournalBytes))
					groupLimitReported = true
				}
				if totalCaptureBytes > maxHostCaptureTotalBytes && !totalBytesLimitReported {
					errorsOut = append(errorsOut, fmt.Sprintf("embedded capture journals exceed the %d-byte aggregate limit", maxHostCaptureTotalBytes))
					totalBytesLimitReported = true
				}
			}
			totalCaptureRecords++
			if totalCaptureRecords > maxHostCaptureRecords && !totalRecordsLimitReported {
				errorsOut = append(errorsOut, fmt.Sprintf("embedded capture journals exceed the %d-record aggregate limit", maxHostCaptureRecords))
				totalRecordsLimitReported = true
			}
			calculated, err := validateHostCaptureRecord(
				record, current.collectorID, current.observationCount, current.previousHash,
			)
			if err != nil {
				errorsOut = append(errorsOut, fmt.Sprintf("host capture observation %d: %v", index, err))
			} else {
				current.previousHash = calculated
			}
			current.observationCount++

		default:
			// Capture groups are contiguous blocks. Non-capture events close
			// the current group so later observations cannot be ambiguously
			// assigned to an earlier collector.
			finishGroup()
		}
	}

	finishGroup()
	if !sawCapture {
		return "not_present", nil
	}
	if len(errorsOut) != 0 {
		return "invalid", errorsOut
	}
	return "verified", nil
}
