package main

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"
)

// sourceReader is the /topn handler's view of the per-source map. An
// interface for the same reason as counterSource: testable with no kernel.
type sourceReader interface {
	sources() ([]talker, error)
	inserts() (uint64, error)
}

// topnResponse is the /topn JSON body.
type topnResponse struct {
	GeneratedAt  time.Time `json:"generated_at"`
	By           string    `json:"by"`
	MapEntries   int       `json:"map_entries"`
	MapCapacity  uint32    `json:"map_capacity"`
	InsertsTotal uint64    `json:"inserts_total"`
	Top          []talker  `json:"top"`
}

// topnHandler serves the top-N talkers as JSON.
//
// Why JSON and not Prometheus series: a label per source address is unbounded
// cardinality, and even "at most N series" is not bounded over time -- every
// address that passes through the top N leaves a series behind in the TSDB
// until it ages out. The 9 protocol series and 1 insert counter are the only
// time series this binary exports; per-source data is a point-in-time answer.
//
//	GET /topn             top -topn by packets
//	GET /topn?n=5&by=bytes
func topnHandler(src sourceReader, defaultN int, capacity uint32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := defaultN
		if v := r.URL.Query().Get("n"); v != "" {
			p, err := strconv.Atoi(v)
			if err != nil || p < 1 {
				http.Error(w, "n must be a positive integer", http.StatusBadRequest)
				return
			}
			// More than the map can hold is meaningless; clamp rather than
			// let a query string size an allocation.
			n = min(p, int(capacity))
		}

		by, byName := byPackets, "packets"
		switch r.URL.Query().Get("by") {
		case "", "packets":
		case "bytes":
			by, byName = byBytes, "bytes"
		default:
			http.Error(w, "by must be packets or bytes", http.StatusBadRequest)
			return
		}

		all, err := src.sources()
		if err != nil {
			http.Error(w, "read bpf map: "+err.Error(), http.StatusInternalServerError)
			return
		}
		ins, err := src.inserts()
		if err != nil {
			http.Error(w, "read bpf map: "+err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(topnResponse{
			GeneratedAt:  time.Now().UTC(),
			By:           byName,
			MapEntries:   len(all),
			MapCapacity:  capacity,
			InsertsTotal: ins,
			Top:          topN(all, n, by),
		}); err != nil {
			log.Printf("/topn: write response: %v", err)
		}
	})
}
