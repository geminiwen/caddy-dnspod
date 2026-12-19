package dnspod

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// TestAppendRecordsKeepsRecord checks that the records AppendRecords and
// SetRecords hand back carry the type and value asked for. DNSPod's
// Record.Create answers only id, name and status, and certmagic finds the
// TXT record it presented by type and value: a record built from that
// answer failed every DNS-01 challenge with "no memory of presenting a DNS
// record".
func TestAppendRecordsKeepsRecord(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/Domain.List":
			_, _ = w.Write([]byte(`{"status":{"code":"1","message":"ok"},"domains":[{"id":42,"name":"example.org"}]}`))
		case "/Record.Create":
			_, _ = w.Write([]byte(`{"status":{"code":"1","message":"ok"},"record":{"id":"1001","name":"_acme-challenge.www","status":"enabled"}}`))
		default:
			t.Errorf("unexpected call to %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := &Provider{APIToken: "1,token", baseURL: srv.URL + "/"}
	want := libdns.RR{Type: "TXT", Name: "_acme-challenge.www", Data: "key-auth", TTL: 120 * time.Second}

	for name, call := range map[string]func(context.Context, string, []libdns.Record) ([]libdns.Record, error){
		"AppendRecords": p.AppendRecords,
		"SetRecords":    p.SetRecords,
	} {
		got, err := call(context.Background(), "example.org.", []libdns.Record{libdns.TXT{Name: want.Name, Text: want.Data, TTL: want.TTL}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != 1 {
			t.Fatalf("%s: got %d records, want 1", name, len(got))
		}
		if rr := got[0].RR(); rr != want {
			t.Errorf("%s: got %+v, want %+v", name, rr, want)
		}
		if id := got[0].(Record).ID; id != "1001" {
			t.Errorf("%s: got ID %q, want 1001", name, id)
		}
	}
}

// TestProvider runs against the real DNSPod API: set DNSPOD_TOKEN ("ID,Token")
// and DNSPOD_TEST_ZONE to a zone the token manages. It creates, updates and
// deletes a TXT record named dnspodtest.
func TestProvider(t *testing.T) {
	token := os.Getenv("DNSPOD_TOKEN")
	zone := os.Getenv("DNSPOD_TEST_ZONE")
	if token == "" || zone == "" {
		t.Skip("DNSPOD_TOKEN and DNSPOD_TEST_ZONE not set")
	}
	recordName := "dnspodtest" // results in dnspodtest.<zone>

	p := &Provider{
		APIToken: token,
	}

	ctx := context.Background()

	// 1. Cleanup
	recs, _ := p.GetRecords(ctx, zone)
	for _, r := range recs {
		if r.RR().Name == recordName {
			p.DeleteRecords(ctx, zone, []libdns.Record{r})
		}
	}

	// 2. Append
	t.Logf("Testing AppendRecords")
	records := []libdns.Record{
		Record{
			base: libdns.RR{
				Type: "TXT",
				Name: recordName,
				Data: "test-v1",
				TTL:  600 * time.Second,
			},
		},
	}
	appended, err := p.AppendRecords(ctx, zone, records)
	if err != nil {
		t.Fatalf("AppendRecords failed: %v", err)
	}
	recordID := appended[0].(Record).ID

	// 3. SetRecords (Update via fallback)
	t.Logf("Testing SetRecords (Update)")
	updateRecord := Record{
		ID: recordID,
		base: libdns.RR{
			Type: "TXT",
			Name: recordName,
			Data: "test-v2",
			TTL:  600 * time.Second,
		},
	}

	updated, err := p.SetRecords(ctx, zone, []libdns.Record{updateRecord})
	if err != nil {
		t.Fatalf("SetRecords Update failed: %v", err)
	}

	// Since the response from API might be sparse, we verify by fetching again
	t.Logf("Verifying update via GetRecords")
	got, err := p.GetRecords(ctx, zone)
	if err != nil {
		t.Fatalf("GetRecords for verification failed: %v", err)
	}

	found := false
	for _, r := range got {
		if r.RR().Name == recordName && r.RR().Data == "test-v2" {
			found = true
			t.Logf("Found updated record: %+v", r)
			break
		}
	}
	if !found {
		t.Errorf("Updated record not found or value mismatch")
	} else {
		t.Logf("Update success!")
	}

	// 4. Cleanup
	p.DeleteRecords(ctx, zone, updated)
}
