//go:build linux && (amd64 || arm64)

// Black-box acceptance host. Uses only the public .so/header; NOT an ICAgent plugin.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo LDFLAGS: -L${SRCDIR}/../../lib -lagentsight -Wl,-rpath,${SRCDIR}/../../lib
#include "agentsight.h"
#include <stdlib.h>
#include <poll.h>
#include <errno.h>
static int wait_event(int fd) {
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int rc = poll(&p, 1, 50);
    if (rc < 0) return -errno;
    if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) return -EIO;
    return rc;
}
*/
import "C"

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"
)

type object = map[string]interface{}

var logLock sync.Mutex

func report(v object) {
	logLock.Lock()
	defer logLock.Unlock()
	_ = json.NewEncoder(os.Stdout).Encode(v)
}
func attr(k string, v interface{}) object {
	value := object{}
	switch x := v.(type) {
	case json.Number:
		value["intValue"] = x.String()
	case bool:
		value["boolValue"] = x
	default:
		value["stringValue"] = fmt.Sprint(x)
	}
	return object{"key": k, "value": value}
}

type exportItem struct {
	span    object
	barrier chan struct{}
}
type exporter struct {
	queue                           chan exportItem
	done                            chan struct{}
	sent, failed, dropped, attempts atomic.Uint64
}

func newExporter(endpoint, service string) *exporter {
	e := &exporter{queue: make(chan exportItem, 1024), done: make(chan struct{})}
	go func() {
		defer close(e.done)
		client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		batch := make([]object, 0, 64)
		flush := func() {
			if len(batch) == 0 {
				return
			}
			payload, err := json.Marshal(object{"resourceSpans": []object{{
				"resource":   object{"attributes": []object{attr("service.name", service)}},
				"scopeSpans": []object{{"scope": object{"name": "agentsight-e2e", "version": "3"}, "spans": batch}},
			}}})
			ok := false
			for attempt := 0; err == nil && attempt < 3; attempt++ {
				e.attempts.Add(1)
				response, callErr := client.Post(endpoint, "application/json", bytes.NewReader(payload))
				retry := callErr != nil
				if callErr == nil {
					body, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
					response.Body.Close()
					var result struct {
						PartialSuccess *struct {
							Rejected json.Number `json:"rejectedSpans"`
							Message  string      `json:"errorMessage"`
						} `json:"partialSuccess"`
					}
					if response.StatusCode == 200 && readErr == nil && json.Unmarshal(body, &result) == nil {
						ok = result.PartialSuccess == nil || result.PartialSuccess.Rejected == "" || result.PartialSuccess.Rejected == "0"
						break // Partial success must never be retried.
					}
					switch response.StatusCode {
					case 408, 429, 502, 503, 504:
						retry = true
					}
				}
				if !retry {
					break
				}
				if attempt < 2 {
					time.Sleep(time.Duration(100<<attempt) * time.Millisecond)
				}
			}
			if ok {
				e.sent.Add(uint64(len(batch)))
			} else {
				e.failed.Add(uint64(len(batch)))
			}
			batch = batch[:0]
		}
		for {
			select {
			case item, open := <-e.queue:
				if !open {
					flush()
					return
				}
				if item.barrier != nil {
					flush()
					close(item.barrier)
					continue
				}
				batch = append(batch, item.span)
				if len(batch) == cap(batch) {
					flush()
				}
			case <-ticker.C:
				flush()
			}
		}
	}()
	return e
}
func (e *exporter) flush() { done := make(chan struct{}); e.queue <- exportItem{barrier: done}; <-done }

var names = []string{"", "file.open", "file.write", "file.rename", "process.exec", "file.delete", "dir.create", "dir.delete", "file.truncate", "file.read"}

func eventStatus(payload object) int {
	status := 0
	if outcome, ok := payload["outcome"].(string); ok {
		if outcome == "error" {
			status = 2
		} else if outcome == "success" {
			status = 1
		}
	}
	if r, ok := payload["syscall_return"].(json.Number); ok {
		n, _ := r.Int64()
		if n < 0 {
			status = 2
		} else {
			status = 1
		}
	}
	return status
}

func convert(event *C.AgentsightEvent) (object, object, error) {
	if event.schema_version != 3 || int(event.event_type) >= len(names) || event.event_type == 0 {
		return nil, nil, fmt.Errorf("unknown schema/type")
	}
	copyJSON := C.GoBytes(unsafe.Pointer(event.payload_json), C.int(event.payload_json_len))
	var payload object
	d := json.NewDecoder(bytes.NewReader(copyJSON))
	d.UseNumber()
	if err := d.Decode(&payload); err != nil {
		return nil, nil, err
	}
	traceID := hex.EncodeToString(C.GoBytes(unsafe.Pointer(&event.trace_id[0]), 16))
	parentID := hex.EncodeToString(C.GoBytes(unsafe.Pointer(&event.parent_span_id[0]), 8))
	var spanID [8]byte
	for {
		if _, err := rand.Read(spanID[:]); err != nil {
			return nil, nil, err
		}
		if spanID != [8]byte{} && hex.EncodeToString(spanID[:]) != parentID {
			break
		}
	}
	attributes := []object{attr("process.pid", json.Number(strconv.FormatUint(uint64(event.pid), 10))),
		attr("thread.id", json.Number(strconv.FormatUint(uint64(event.tid), 10))), attr("agentsight.evidence.type", strings.Split(names[event.event_type], ".")[0]),
		attr("agentsight.evidence.action", strings.Split(names[event.event_type], ".")[1])}
	var resourceID, resourceType interface{}
	if event.resource_id != nil {
		resourceID = C.GoString(event.resource_id)
		attributes = append(attributes, attr("gen_ai.resource.id", resourceID))
	}
	if event.resource_type != nil {
		resourceType = C.GoString(event.resource_type)
		attributes = append(attributes, attr("gen_ai.resource.type", resourceType))
	}
	for key, value := range payload {
		mapped := map[string]string{"agentsight_task_id": "agentsight.task.id", "agentsight_bound_task_id": "agentsight.bound.task.id", "agentsight_correlation_source": "agentsight.correlation.source", "filepath": "file.path", "source_path": "file.source.path", "destination_path": "file.destination.path", "comm": "process.command"}[key]
		if mapped == "" {
			mapped = "agentsight." + key
		}
		attributes = append(attributes, attr(mapped, value))
	}
	if event.duration_ns == 0 {
		attributes = append(attributes, attr("agentsight.duration.known", false))
	}
	status := eventStatus(payload)
	start := uint64(event.wall_time_ns)
	end := start + uint64(event.duration_ns)
	if end < start {
		return nil, nil, fmt.Errorf("timestamp overflow")
	}
	span := object{"traceId": traceID, "spanId": hex.EncodeToString(spanID[:]), "parentSpanId": parentID,
		"name": "agentsight." + names[event.event_type], "kind": 1, "flags": uint32(event.trace_flags),
		"startTimeUnixNano": strconv.FormatUint(start, 10), "endTimeUnixNano": strconv.FormatUint(end, 10),
		"attributes": attributes, "status": object{"code": status}}
	record := object{"record": "event", "event_type": uint32(event.event_type), "trace_id": traceID, "parent_span_id": parentID,
		"resource_id": resourceID, "resource_type": resourceType,
		"span_id": span["spanId"], "wall_time_ns": start, "duration_ns": uint64(event.duration_ns), "payload": payload}
	return span, record, nil
}

func run() (result error) {
	config := flag.String("config", "", "absolute JSON configuration file")
	endpoint := flag.String("endpoint", "http://127.0.0.1:4318/v1/traces", "OTLP/HTTP JSON endpoint")
	service := flag.String("service", "agentsight-v4-e2e", "business test service name")
	pause := flag.Duration("pause", 0, "initial consumption pause after READY, for bounded-queue tests")
	flag.Parse()
	if *config == "" || !filepath.IsAbs(*config) {
		return fmt.Errorf("an absolute -config path is required")
	}
	if C.agentsight_abi_version() != 5 || C.agentsight_abi_version() != C.AGENTSIGHT_ABI_VERSION {
		return fmt.Errorf("ABI v5 mismatch")
	}
	var h *C.AgentsightHandle
	if rc := C.agentsight_init(&h); rc != 0 {
		return fmt.Errorf("init=%d", rc)
	}
	defer C.agentsight_free(h)
	check := func(rc C.int32_t) error {
		if rc >= 0 {
			return nil
		}
		var message [4096]C.char
		C.agentsight_get_last_error(h, &message[0], C.size_t(len(message)))
		return fmt.Errorf("code=%d: %s", rc, C.GoString(&message[0]))
	}
	configPath := C.CString(*config)
	defer C.free(unsafe.Pointer(configPath))
	if err := check(C.agentsight_set_config(h, configPath)); err != nil {
		return err
	}
	fd := C.agentsight_get_eventfd(h)
	if err := check(fd); err != nil {
		return err
	}
	if err := check(C.agentsight_start(h)); err != nil {
		return err
	}
	if C.agentsight_set_config(h, configPath) != -C.EBUSY {
		return fmt.Errorf("running reconfiguration not rejected")
	}
	exp := newExporter(*endpoint, *service)
	defer func() { close(exp.queue); <-exp.done }()
	const batch = 64
	slots := C.malloc(C.size_t(batch) * C.size_t(unsafe.Sizeof(uintptr(0))))
	if slots == nil {
		return fmt.Errorf("event slots allocation failed")
	}
	defer C.free(slots)
	events := unsafe.Slice((**C.AgentsightEvent)(slots), batch)
	drain := func() error {
		for {
			n := C.agentsight_poll_events(h, (**C.AgentsightEvent)(slots), batch)
			if err := check(n); err != nil {
				return err
			}
			if n == 0 {
				return nil
			}
			for i, event := range events[:int(n)] {
				span, record, err := convert(event)
				C.agentsight_free_event(event)
				if err != nil {
					for _, pending := range events[i+1 : int(n)] {
						C.agentsight_free_event(pending)
					}
					return err
				}
				report(record)
				select {
				case exp.queue <- exportItem{span: span}:
				default:
					exp.dropped.Add(1)
				}
			}
		}
	}
	stats := func() C.AgentsightStats {
		var s C.AgentsightStats
		if err := check(C.agentsight_get_stats(h, &s, C.sizeof_AgentsightStats)); err != nil {
			panic(err)
		}
		return s
	}
	stop := func() error {
		if err := check(C.agentsight_stop(h)); err != nil {
			return err
		}
		if err := drain(); err != nil {
			return err
		}
		exp.flush()
		s := stats()
		report(object{"record": "stats", "enqueued": uint64(s.enqueued_events), "delivered": uint64(s.delivered_events),
			"dropped": uint64(s.queue_dropped_events), "kernel_ring_dropped": uint64(s.kernel_ring_dropped), "aggregate_overflow": uint64(s.aggregate_overflow),
			"evidence_dropped": uint64(s.output_dropped_records), "invalid": uint64(s.invalid_records), "backend_errors": uint64(s.backend_errors), "exported": exp.sent.Load(),
			"export_failed": exp.failed.Load(), "export_dropped": exp.dropped.Load(), "export_attempts": exp.attempts.Load()})
		return nil
	}
	type command struct {
		Command string `json:"command"`
		Config  string `json:"config"`
	}
	commands := make(chan command, 4)
	go func() {
		defer close(commands)
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			var c command
			if json.Unmarshal(scanner.Bytes(), &c) == nil {
				commands <- c
			}
		}
	}()
	var generation uint64
	previous := uint32(99)
	paused := false
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		select {
		case c, open := <-commands:
			if !open || c.Command == "stop" {
				return stop()
			}
			if c.Command == "pause" {
				if err := stop(); err != nil {
					return err
				}
				report(object{"record": "paused"})
			}
			if c.Command == "reconfigure" {
				if err := stop(); err != nil {
					return err
				}
				if !filepath.IsAbs(c.Config) {
					return fmt.Errorf("reconfiguration requires an absolute config path")
				}
				nextConfig := C.CString(c.Config)
				setRC := C.agentsight_set_config(h, nextConfig)
				C.free(unsafe.Pointer(nextConfig))
				if err := check(setRC); err != nil {
					return err
				}
				if err := check(C.agentsight_start(h)); err != nil {
					return err
				}
				report(object{"record": "reconfigured", "config": c.Config})
				previous = 99
			}
		default:
		}
		s := stats()
		if uint32(s.target_state) != previous || uint64(s.target_generation) != generation {
			previous = uint32(s.target_state)
			generation = uint64(s.target_generation)
			var msg [4096]C.char
			C.agentsight_get_last_error(h, &msg[0], C.size_t(len(msg)))
			report(object{"record": "state", "target_state": previous, "pid": int(s.target_pid), "generation": generation, "error": int(s.target_error), "message": C.GoString(&msg[0])})
		}
		if s.state == C.AGENTSIGHT_STATE_FAILED {
			return fmt.Errorf("capture worker failed")
		}
		if s.target_state == C.AGENTSIGHT_TARGET_READY && !paused && *pause > 0 {
			paused = true
			time.Sleep(*pause)
		}
		rc := C.wait_event(C.int(fd))
		if rc != -C.EINTR {
			if err := check(rc); err != nil {
				return err
			}
		}
		if err := drain(); err != nil {
			return err
		}
	}
	_ = stop()
	return fmt.Errorf("host safety timeout")
}
func main() {
	if err := run(); err != nil {
		report(object{"record": "fatal", "error": err.Error()})
		os.Exit(1)
	}
}
