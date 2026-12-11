package webui_context

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/free5gc/openapi/models"
	Nnrf_NFDiscovery "github.com/free5gc/openapi/nrf/NFDisc"
)

// useFakeNRF points the NF discovery client at an h2c test server that answers with one AMF
// and one SMF, and returns the number of discovery requests it has served.
func useFakeNRF(t *testing.T) *atomic.Int64 {
	t.Helper()

	profile := func(id string, nfType models.Nrf_NFMgmt_NFType, svc, ip string) models.Nrf_NFDisc_NFProfile {
		return models.Nrf_NFDisc_NFProfile{
			NfInstanceId: id,
			NfType:       nfType,
			NfStatus:     models.Nrf_NFMgmt_NFStatus_REGISTERED,
			NfServices: []models.Nrf_NFDisc_NFService{{
				ServiceInstanceId: "0",
				ServiceName:       models.Nrf_NFMgmt_ServiceName(svc),
				Scheme:            models.UriScheme_HTTP,
				NfServiceStatus:   models.Nrf_NFMgmt_NFServiceStatus_REGISTERED,
				IpEndPoints:       []models.Nrf_NFMgmt_IpEndPoint{{Ipv4Address: ip, Port: 8000}},
			}},
		}
	}
	byType := map[string]models.Nrf_NFDisc_NFProfile{
		"AMF": profile("amf-1", models.Nrf_NFMgmt_NFType_AMF, "namf-oam", "10.0.0.16"),
		"SMF": profile("smf-1", models.Nrf_NFMgmt_NFType_SMF, "nsmf-oam", "10.0.0.17"),
	}

	var searches atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("/nnrf-disc/v1/nf-instances", func(w http.ResponseWriter, r *http.Request) {
		searches.Add(1)
		p, ok := byType[r.URL.Query().Get("target-nf-type")]
		if !ok {
			http.Error(w, "unexpected target-nf-type", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(models.Nrf_NFDisc_SearchResult{
			ValidityPeriod: 100,
			NfInstances:    []models.Nrf_NFDisc_NFProfile{p},
		}); err != nil {
			t.Errorf("encode search result: %v", err)
		}
	})
	srv := httptest.NewServer(h2c.NewHandler(mux, &http2.Server{}))
	t.Cleanup(srv.Close)

	self := GetSelf()
	oldClient, oldOAuth := self.NFDiscoveryClient, self.OAuth2Required
	cfg := Nnrf_NFDiscovery.NewConfiguration()
	cfg.SetBasePath(srv.URL)
	self.NFDiscoveryClient = Nnrf_NFDiscovery.NewAPIClient(cfg)
	self.OAuth2Required = false
	self.NFProfiles, self.NFOamInstances = nil, nil
	t.Cleanup(func() {
		self.NFDiscoveryClient, self.OAuth2Required = oldClient, oldOAuth
		self.NFProfiles, self.NFOamInstances = nil, nil
	})
	return &searches
}

// Every webconsole API request calls UpdateNfProfiles; the cache must hold the latest NRF
// result, not one copy per request.
func TestUpdateNfProfilesDoesNotAccumulate(t *testing.T) {
	searches := useFakeNRF(t)
	self := GetSelf()

	for i := 0; i < 50; i++ {
		self.UpdateNfProfiles()
	}

	if got := searches.Load(); got != 100 {
		t.Fatalf("NRF discovery requests = %d, want 100 (AMF + SMF per call)", got)
	}
	if got := len(self.NFProfiles); got != 2 {
		t.Errorf("len(NFProfiles) after 50 calls = %d, want 2", got)
	}
	if got := len(self.NFOamInstances); got != 2 {
		t.Errorf("len(NFOamInstances) after 50 calls = %d, want 2", got)
	}
	if got := self.GetOamUris(models.Nrf_NFMgmt_NFType_AMF); len(got) != 1 || got[0] != "http://10.0.0.16:8000" {
		t.Errorf("GetOamUris(AMF) = %v, want [http://10.0.0.16:8000]", got)
	}
	if got := self.GetOamUris(models.Nrf_NFMgmt_NFType_SMF); len(got) != 1 || got[0] != "http://10.0.0.17:8000" {
		t.Errorf("GetOamUris(SMF) = %v, want [http://10.0.0.17:8000]", got)
	}
}

// gin serves requests concurrently; run with -race.
func TestUpdateNfProfilesConcurrent(t *testing.T) {
	useFakeNRF(t)
	self := GetSelf()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				self.UpdateNfProfiles()
				_ = self.GetOamUris(models.Nrf_NFMgmt_NFType_AMF)
				_ = self.GetOamUris(models.Nrf_NFMgmt_NFType_SMF)
			}
		}()
	}
	wg.Wait()

	self.nfMu.RLock()
	defer self.nfMu.RUnlock()
	if got := len(self.NFProfiles); got != 2 {
		t.Errorf("len(NFProfiles) = %d, want 2", got)
	}
	if got := len(self.NFOamInstances); got != 2 {
		t.Errorf("len(NFOamInstances) = %d, want 2 (no duplicate OAM entries)", got)
	}
}
