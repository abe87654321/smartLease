package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/redact"
)

func newCatalogTestHandler(t *testing.T) http.Handler {
	t.Helper()
	store := newFakeAuthStore()
	h, err := newHandler(store, stubApprovalStore{}, stubPolicyStore{}, store, store, Config{
		AppBaseURL:    "https://app.ql.example",
		SessionSecret: []byte("0123456789abcdef0123456789abcdef"),
		SecureCookies: false,
		Logger:        redact.NewLogger(io.Discard, nil),
	})
	if err != nil {
		t.Fatalf("newHandler: %v", err)
	}
	return h
}

func catalogGet(t *testing.T, h http.Handler, path string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func TestCatalogModelsEndpoint(t *testing.T) {
	h := newCatalogTestHandler(t)
	status, body := catalogGet(t, h, "/v1/catalog/models")
	if status != http.StatusOK {
		t.Fatalf("GET /v1/catalog/models status = %d body=%s", status, body)
	}
	var resp api.CatalogModelsResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode models: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 {
		t.Errorf("spec_version = %q, want %q", resp.SpecVersion, api.N11)
	}
	if len(resp.Models) != 2 {
		t.Fatalf("models = %+v, want 2", resp.Models)
	}
	if resp.Models[0].Model != "DeepSeek-V4.1-Flash" || resp.Models[0].DisplayName == nil ||
		*resp.Models[0].DisplayName != "DeepSeek V4.1 Flash" ||
		resp.Models[0].ContextIn == nil || *resp.Models[0].ContextIn != 300000 ||
		resp.Models[0].ContextOut == nil || *resp.Models[0].ContextOut != 32768 {
		t.Errorf("models[0] = %+v", resp.Models[0])
	}
	if resp.Models[1].Model != "Qwen3-32B" {
		t.Errorf("models[1] = %+v", resp.Models[1])
	}
}

func TestCatalogMachinesEndpoint(t *testing.T) {
	h := newCatalogTestHandler(t)

	status, body := catalogGet(t, h, "/v1/catalog/machines")
	if status != http.StatusOK {
		t.Fatalf("GET /v1/catalog/machines status = %d body=%s", status, body)
	}
	var all api.CatalogMachinesResponse
	if err := json.Unmarshal(body, &all); err != nil {
		t.Fatalf("decode machines: %v (%s)", err, body)
	}
	if all.SpecVersion != api.N11 || len(all.Machines) != 7 {
		t.Fatalf("machines response = %+v, want 7 machines", all)
	}
	for _, m := range all.Machines {
		if m.Region == nil || *m.Region == "" {
			t.Errorf("machine %+v missing region", m)
		}
		if m.NodeTrust == nil || *m.NodeTrust != api.MachineNodeTrustPlatform {
			t.Errorf("machine %+v trust = %v, want platform", m, m.NodeTrust)
		}
		if m.MemoryGb == nil || *m.MemoryGb <= 0 {
			t.Errorf("machine %+v missing memory_gb", m)
		}
		// Free capacity comes from the node registry (A1-11), not seed data.
		if m.FreeCount != nil {
			t.Errorf("machine %+v claimed free_count from seed data", m)
		}
	}

	status, body = catalogGet(t, h, "/v1/catalog/machines?region=cn-gd")
	if status != http.StatusOK {
		t.Fatalf("GET cn-gd machines status = %d body=%s", status, body)
	}
	var cnGD api.CatalogMachinesResponse
	if err := json.Unmarshal(body, &cnGD); err != nil {
		t.Fatalf("decode cn-gd machines: %v", err)
	}
	if len(cnGD.Machines) != 2 {
		t.Fatalf("cn-gd machines = %+v, want 2", cnGD.Machines)
	}
	if cnGD.Machines[0].NodeClass != "dgx-spark-128g" || *cnGD.Machines[0].MemoryGb != 128 ||
		cnGD.Machines[0].LocationClass == nil || *cnGD.Machines[0].LocationClass != api.SameCity {
		t.Errorf("cn-gd machines[0] = %+v", cnGD.Machines[0])
	}
	if cnGD.Machines[1].NodeClass != "l40s-48g" || *cnGD.Machines[1].MemoryGb != 48 {
		t.Errorf("cn-gd machines[1] = %+v", cnGD.Machines[1])
	}
	for _, m := range cnGD.Machines {
		if m.Region == nil || *m.Region != "cn-gd" {
			t.Errorf("cn-gd filter leaked machine %+v", m)
		}
	}

	status, body = catalogGet(t, h, "/v1/catalog/machines?region=us-west")
	if status != http.StatusOK {
		t.Fatalf("GET us-west machines status = %d body=%s", status, body)
	}
	var usWest api.CatalogMachinesResponse
	if err := json.Unmarshal(body, &usWest); err != nil {
		t.Fatalf("decode us-west machines: %v", err)
	}
	if len(usWest.Machines) != 1 || usWest.Machines[0].NodeClass != "l40s-48g" {
		t.Fatalf("us-west machines = %+v, want only l40s-48g", usWest.Machines)
	}

	assertCatalogBadRequest(t, h, "/v1/catalog/machines?region=zz-nowhere")
	for _, bad := range []string{"/v1/catalog/machines?region=", "/v1/catalog/machines?region=%20", "/v1/catalog/machines?region=CN-GD", "/v1/catalog/machines?region=cn",
		"/v1/catalog/recipes?region=", "/v1/catalog/recipes?region=%20", "/v1/catalog/recipes?region=CN-GD",
		"/v1/token-market/catalog?region=", "/v1/token-market/catalog?region=%20", "/v1/token-market/catalog?region=CN-GD"} {
		assertCatalogBadRequest(t, h, bad)
	}
}

// B0-02 (C-2): GET /v1/catalog/machines exposes each machine's structured
// accelerators (model, count, vram_gb_per_card, power_w, interconnect).
func TestCatalogMachinesAccelerators(t *testing.T) {
	h := newCatalogTestHandler(t)

	status, body := catalogGet(t, h, "/v1/catalog/machines?region=cn-gd")
	if status != http.StatusOK {
		t.Fatalf("GET cn-gd machines status = %d body=%s", status, body)
	}
	var cnGD api.CatalogMachinesResponse
	if err := json.Unmarshal(body, &cnGD); err != nil {
		t.Fatalf("decode cn-gd machines: %v (%s)", err, body)
	}
	if len(cnGD.Machines) != 2 {
		t.Fatalf("cn-gd machines = %+v, want 2", cnGD.Machines)
	}
	want := map[string]struct {
		model        string
		count        int
		vram         int
		power        int
		interconnect string
	}{
		"dgx-spark-128g": {"gb10", 1, 128, 0, "unified"},
		"l40s-48g":       {"l40s", 1, 48, 350, "pcie"},
	}
	seen := map[string]bool{}
	for _, m := range cnGD.Machines {
		w, ok := want[m.NodeClass]
		if !ok {
			t.Fatalf("unexpected machine %q in cn-gd: %+v", m.NodeClass, m)
		}
		if m.Accelerators == nil || len(*m.Accelerators) != 1 {
			t.Fatalf("machine %s accelerators = %v, want exactly 1 entry", m.NodeClass, m.Accelerators)
		}
		a := (*m.Accelerators)[0]
		if a.Model != w.model || a.Count != w.count || a.VramGbPerCard != w.vram ||
			a.Interconnect != w.interconnect || a.PowerW == nil || *a.PowerW != w.power {
			t.Errorf("machine %s accelerator = %+v, want %+v", m.NodeClass, a, w)
		}
		seen[m.NodeClass] = true
	}
	for class := range want {
		if !seen[class] {
			t.Errorf("machine %s missing from cn-gd accelerators response", class)
		}
	}

	// Every machine in the full catalog declares its accelerators.
	status, body = catalogGet(t, h, "/v1/catalog/machines")
	if status != http.StatusOK {
		t.Fatalf("GET machines status = %d body=%s", status, body)
	}
	var all api.CatalogMachinesResponse
	if err := json.Unmarshal(body, &all); err != nil {
		t.Fatalf("decode machines: %v (%s)", err, body)
	}
	if len(all.Machines) != 7 {
		t.Fatalf("machines = %+v, want 7", all.Machines)
	}
	for _, m := range all.Machines {
		if m.Accelerators == nil || len(*m.Accelerators) == 0 {
			t.Errorf("machine %s/%s missing accelerators", *m.Region, m.NodeClass)
		}
	}
}

func TestCatalogRecipesEndpoint(t *testing.T) {
	h := newCatalogTestHandler(t)

	status, body := catalogGet(t, h, "/v1/catalog/recipes")
	if status != http.StatusOK {
		t.Fatalf("GET /v1/catalog/recipes status = %d body=%s", status, body)
	}
	var all api.CatalogRecipesResponse
	if err := json.Unmarshal(body, &all); err != nil {
		t.Fatalf("decode recipes: %v (%s)", err, body)
	}
	if all.SpecVersion != api.N11 || len(all.Recipes) != 3 {
		t.Fatalf("recipes = %+v, want 3", all)
	}
	var rc12 *api.Recipe
	for i := range all.Recipes {
		if all.Recipes[i].RecipeId == "rc-12" {
			rc12 = &all.Recipes[i]
		}
	}
	if rc12 == nil {
		t.Fatalf("rc-12 missing from recipes: %+v", all.Recipes)
	}
	if rc12.Model != "DeepSeek-V4.1-Flash" || rc12.Quant != "fp8" || rc12.Engine != "vllm" ||
		rc12.CtxIn == nil || *rc12.CtxIn != 300000 || rc12.CtxOut == nil || *rc12.CtxOut != 32768 ||
		rc12.MemRequiredGb == nil || *rc12.MemRequiredGb != 110 {
		t.Errorf("rc-12 = %+v", *rc12)
	}
	// B0-05 (C-4): recipes expose their pinned engine image and version.
	if rc12.EngineImage == nil || *rc12.EngineImage != "vllm/vllm-openai" ||
		rc12.EngineVersion == nil || *rc12.EngineVersion != "0.11.0" {
		t.Errorf("rc-12 engine pin = image %v version %v, want vllm/vllm-openai/0.11.0", rc12.EngineImage, rc12.EngineVersion)
	}

	status, body = catalogGet(t, h, "/v1/catalog/recipes?region=us-west")
	if status != http.StatusOK {
		t.Fatalf("GET us-west recipes status = %d body=%s", status, body)
	}
	var usWest api.CatalogRecipesResponse
	if err := json.Unmarshal(body, &usWest); err != nil {
		t.Fatalf("decode us-west recipes: %v", err)
	}
	if len(usWest.Recipes) != 1 || usWest.Recipes[0].RecipeId != "rc-20" {
		t.Fatalf("us-west recipes = %+v, want only rc-20", usWest.Recipes)
	}

	assertCatalogBadRequest(t, h, "/v1/catalog/recipes?region=zz-nowhere")
}

func TestCatalogBenchmarksEndpoint(t *testing.T) {
	h := newCatalogTestHandler(t)

	status, body := catalogGet(t, h, "/v1/catalog/benchmarks")
	if status != http.StatusOK {
		t.Fatalf("GET /v1/catalog/benchmarks status = %d body=%s", status, body)
	}
	var resp api.CatalogBenchmarksResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("decode benchmarks: %v (%s)", err, body)
	}
	if resp.SpecVersion != api.N11 || len(resp.Benchmarks) != 4 {
		t.Fatalf("benchmarks = %+v, want 4", resp)
	}
	seen := map[string]bool{}
	var found bool
	for _, b := range resp.Benchmarks {
		if b.BenchmarkId == "" || seen[b.BenchmarkId] {
			t.Errorf("benchmark id %q empty or duplicated", b.BenchmarkId)
		}
		seen[b.BenchmarkId] = true
		if b.DecodeTokS <= 0 || b.TtftMs <= 0 || b.CtxIn <= 0 || b.MeasuredAt.IsZero() {
			t.Errorf("benchmark %+v has missing performance fields", b)
		}
		// B0-05 (C-4): benchmarks expose their pinned engine version and
		// measurement method.
		if b.EngineVersion == nil || *b.EngineVersion != "0.11.0" || b.Method == nil || *b.Method != "vllm-bench-serving" {
			t.Errorf("benchmark %s engine pin = version %v method %v, want 0.11.0/vllm-bench-serving", b.BenchmarkId, b.EngineVersion, b.Method)
		}
		if b.BenchmarkId == "bm-2026-12-dgxspark-dsv41f-fp8" {
			found = true
			if b.NodeClass != "dgx-spark-128g" || b.RecipeId != "rc-12" || b.CtxIn != 300000 ||
				b.DecodeTokS != 52 || b.TtftMs != 1500 {
				t.Errorf("dgxspark/dsv41f benchmark = %+v", b)
			}
		}
	}
	if !found {
		t.Error("documented benchmark bm-2026-12-dgxspark-dsv41f-fp8 missing")
	}
}

type tokenMarketItemJSON struct {
	Model      string    `json:"model"`
	Region     string    `json:"region"`
	Per1mIn    api.Money `json:"per_1m_in"`
	Per1mOut   api.Money `json:"per_1m_out"`
	Per1mCache api.Money `json:"per_1m_cache"`
}

type tokenMarketResponseJSON struct {
	SpecVersion api.SpecVersion       `json:"spec_version"`
	Items       []tokenMarketItemJSON `json:"items"`
}

func TestTokenMarketCatalogEndpoint(t *testing.T) {
	h := newCatalogTestHandler(t)

	status, body := catalogGet(t, h, "/v1/token-market/catalog")
	if status != http.StatusOK {
		t.Fatalf("GET /v1/token-market/catalog status = %d body=%s", status, body)
	}
	var all tokenMarketResponseJSON
	if err := json.Unmarshal(body, &all); err != nil {
		t.Fatalf("decode token market: %v (%s)", err, body)
	}
	if all.SpecVersion != api.N11 || len(all.Items) != 10 {
		t.Fatalf("token market items = %+v, want 10", all)
	}
	for _, it := range all.Items {
		if it.Region == "" || it.Model == "" || it.Per1mIn.Amount == "" || it.Per1mOut.Amount == "" ||
			it.Per1mIn.Currency == "" || it.Per1mOut.Currency == "" || it.Per1mCache.Currency == "" {
			t.Errorf("token market item missing fields: %+v", it)
		}
	}

	status, body = catalogGet(t, h, "/v1/token-market/catalog?region=cn-gd")
	if status != http.StatusOK {
		t.Fatalf("GET cn-gd token market status = %d body=%s", status, body)
	}
	var cnGD tokenMarketResponseJSON
	if err := json.Unmarshal(body, &cnGD); err != nil {
		t.Fatalf("decode cn-gd token market: %v", err)
	}
	if len(cnGD.Items) != 2 {
		t.Fatalf("cn-gd token market items = %+v, want 2", cnGD.Items)
	}
	for _, it := range cnGD.Items {
		if it.Region != "cn-gd" || it.Per1mIn.Currency != "CNY" || it.Per1mOut.Currency != "CNY" {
			t.Errorf("cn-gd item = %+v", it)
		}
		if it.Model == "DeepSeek-V4.1-Flash" && (it.Per1mIn.Amount != "2.00" || it.Per1mOut.Amount != "8.00") {
			t.Errorf("DeepSeek cn-gd prices = %+v", it)
		}
	}

	status, body = catalogGet(t, h, "/v1/token-market/catalog?region=us-west")
	if status != http.StatusOK {
		t.Fatalf("GET us-west token market status = %d body=%s", status, body)
	}
	var usWest tokenMarketResponseJSON
	if err := json.Unmarshal(body, &usWest); err != nil {
		t.Fatalf("decode us-west token market: %v", err)
	}
	if len(usWest.Items) != 2 {
		t.Fatalf("us-west token market items = %+v, want 2", usWest.Items)
	}
	for _, it := range usWest.Items {
		if it.Region != "us-west" || it.Per1mIn.Currency != "USD" {
			t.Errorf("us-west item = %+v", it)
		}
	}

	assertCatalogBadRequest(t, h, "/v1/token-market/catalog?region=zz-nowhere")
}

func assertCatalogBadRequest(t *testing.T, h http.Handler, path string) {
	t.Helper()
	status, body := catalogGet(t, h, path)
	if status != http.StatusBadRequest {
		t.Fatalf("GET %s status = %d body=%s, want 400", path, status, body)
	}
	var env struct {
		SpecVersion string `json:"spec_version"`
		Error       struct {
			Code        string `json:"code"`
			HTTP        int    `json:"http"`
			Detail      string `json:"detail"`
			Remediation struct {
				Untrusted bool     `json:"untrusted"`
				Options   []string `json:"options"`
			} `json:"remediation"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode error for %s: %v (%s)", path, err, body)
	}
	if env.SpecVersion != "1.1" || env.Error.Code != "INTERNAL" || env.Error.HTTP != 400 ||
		env.Error.Detail == "" || env.Error.Remediation.Untrusted || env.Error.Remediation.Options == nil {
		t.Errorf("error response for %s = %+v", path, env)
	}
}
