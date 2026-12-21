package butler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ql/compute-lease/api"
	"github.com/ql/compute-lease/internal/apierr"
)

type failingStore struct{ t *testing.T }

func (s failingStore) Get(string) (string, error) {
	s.t.Error("public catalog command accessed the secret store")
	return "", ErrSecretNotFound
}
func (s failingStore) Set(string, string) error {
	s.t.Error("public catalog command accessed the secret store")
	return nil
}
func (s failingStore) Delete(string) error {
	s.t.Error("public catalog command accessed the secret store")
	return nil
}

type catalogRequest struct {
	method        string
	path          string
	rawQuery      string
	authorization string
	signature     string
}

type fakeCatalogAPI struct {
	mu       sync.Mutex
	requests []catalogRequest
	server   *httptest.Server
}

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }
func ptr[T any](v T) *T       { return &v }

func writeFakeCatalogError(w http.ResponseWriter, status int, detail string) {
	e := apierr.New(apierr.CodeInternal, detail)
	e.HTTP = status
	apierr.Write(w, e)
}

func newFakeCatalogAPI(t *testing.T) *fakeCatalogAPI {
	t.Helper()
	f := &fakeCatalogAPI{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/catalog/models", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, http.StatusOK, api.CatalogModelsResponse{
			SpecVersion: api.N11,
			Models: []api.Model{
				{
					Model: "DeepSeek-V4.1-Flash", DisplayName: strPtr("DeepSeek V4.1 Flash"),
					ContextIn: intPtr(300000), ContextOut: intPtr(32768),
					Description: strPtr("Line one | pipe"),
				},
				{
					Model: "Qwen3-32B", DisplayName: strPtr("Qwen3 32B"),
					ContextIn: intPtr(131072), ContextOut: intPtr(8192),
				},
			},
		})
	})
	machinesByRegion := map[string][]api.Machine{
		"": {
			{NodeClass: "dgx-spark-128g", Region: strPtr("cn-gd"), LocationClass: ptr(api.SameCity), NodeTrust: ptr(api.MachineNodeTrustPlatform), MemoryGb: intPtr(128), Description: strPtr("DGX | seed")},
			{NodeClass: "l40s-48g", Region: strPtr("cn-gd"), LocationClass: ptr(api.SameCity), NodeTrust: ptr(api.MachineNodeTrustPlatform), MemoryGb: intPtr(48), Description: strPtr("L40S")},
			{NodeClass: "l40s-48g", Region: strPtr("us-west"), LocationClass: ptr(api.SameRegion), NodeTrust: ptr(api.MachineNodeTrustPlatform), MemoryGb: intPtr(48), Description: strPtr("L40S")},
		},
		"cn-gd": {
			{NodeClass: "dgx-spark-128g", Region: strPtr("cn-gd"), LocationClass: ptr(api.SameCity), NodeTrust: ptr(api.MachineNodeTrustPlatform), MemoryGb: intPtr(128), Description: strPtr("DGX | seed")},
			{NodeClass: "l40s-48g", Region: strPtr("cn-gd"), LocationClass: ptr(api.SameCity), NodeTrust: ptr(api.MachineNodeTrustPlatform), MemoryGb: intPtr(48), Description: strPtr("L40S")},
		},
		"us-west": {
			{NodeClass: "l40s-48g", Region: strPtr("us-west"), LocationClass: ptr(api.SameRegion), NodeTrust: ptr(api.MachineNodeTrustPlatform), MemoryGb: intPtr(48), Description: strPtr("L40S")},
		},
		"sg": {},
	}
	mux.HandleFunc("GET /v1/catalog/machines", func(w http.ResponseWriter, r *http.Request) {
		region := r.URL.Query().Get("region")
		list, ok := machinesByRegion[region]
		if !ok {
			writeFakeCatalogError(w, http.StatusBadRequest, `unknown region: "`+region+`"`)
			return
		}
		writeTestJSON(w, http.StatusOK, api.CatalogMachinesResponse{SpecVersion: api.N11, Machines: list})
	})
	rc12 := api.Recipe{
		RecipeId: "rc-12", Model: "DeepSeek-V4.1-Flash", Quant: "fp8", Engine: "vllm",
		CtxIn: intPtr(300000), CtxOut: intPtr(32768), MemRequiredGb: func() *float32 { v := float32(110); return &v }(),
	}
	rc20 := api.Recipe{
		RecipeId: "rc-20", Model: "Qwen3-32B", Quant: "fp8", Engine: "vllm",
		CtxIn: intPtr(32768), CtxOut: intPtr(8192), MemRequiredGb: func() *float32 { v := float32(40); return &v }(),
	}
	mux.HandleFunc("GET /v1/catalog/recipes", func(w http.ResponseWriter, r *http.Request) {
		region := r.URL.Query().Get("region")
		var list []api.Recipe
		switch region {
		case "":
			list = []api.Recipe{rc12, rc20}
		case "cn-gd":
			list = []api.Recipe{rc12, rc20}
		case "us-west":
			list = []api.Recipe{rc20}
		case "sg":
			list = []api.Recipe{}
		default:
			writeFakeCatalogError(w, http.StatusBadRequest, `unknown region: "`+region+`"`)
			return
		}
		writeTestJSON(w, http.StatusOK, api.CatalogRecipesResponse{SpecVersion: api.N11, Recipes: list})
	})
	measuredAt := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	mux.HandleFunc("GET /v1/catalog/benchmarks", func(w http.ResponseWriter, _ *http.Request) {
		writeTestJSON(w, http.StatusOK, api.CatalogBenchmarksResponse{
			SpecVersion: api.N11,
			Benchmarks: []api.Benchmark{
				{BenchmarkId: "bm-dgx-rc12", NodeClass: "dgx-spark-128g", RecipeId: "rc-12", CtxIn: 300000, DecodeTokS: 52, TtftMs: 1500, MeasuredAt: measuredAt},
				{BenchmarkId: "bm-dgx-rc20", NodeClass: "dgx-spark-128g", RecipeId: "rc-20", CtxIn: 32768, DecodeTokS: 78, TtftMs: 600, MeasuredAt: measuredAt},
				{BenchmarkId: "bm-l40s-rc20", NodeClass: "l40s-48g", RecipeId: "rc-20", CtxIn: 32768, DecodeTokS: 64, TtftMs: 700, MeasuredAt: measuredAt},
			},
		})
	})
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, catalogRequest{
			method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery,
			authorization: r.Header.Get("Authorization"), signature: r.Header.Get("X-QL-Agent-Sig"),
		})
		f.mu.Unlock()
		mux.ServeHTTP(w, r)
	}))
	return f
}

func (f *fakeCatalogAPI) Close()      { f.server.Close() }
func (f *fakeCatalogAPI) URL() string { return f.server.URL }

func (f *fakeCatalogAPI) takeRequests() []catalogRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]catalogRequest(nil), f.requests...)
	f.requests = nil
	return out
}

func newCatalogTestApp(t *testing.T, apiURL string, stdout, stderr *bytes.Buffer) *App {
	t.Helper()
	app := NewApp()
	app.Stdout = stdout
	app.Stderr = stderr
	app.Getenv = func(string) string { return "" }
	app.Now = func() time.Time { return time.Date(2026, 12, 17, 16, 0, 0, 0, time.UTC) }
	app.Sleep = func(time.Duration) {}
	app.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	app.Store = failingStore{t: t}
	return app
}

func TestCLICatalogJSONOutput(t *testing.T) {
	fake := newFakeCatalogAPI(t)
	defer fake.Close()
	var out, errOut bytes.Buffer
	app := newCatalogTestApp(t, fake.URL(), &out, &errOut)
	var allReqs []catalogRequest
	take := func() []catalogRequest {
		rs := fake.takeRequests()
		allReqs = append(allReqs, rs...)
		return rs
	}

	// Models without a region.
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "models"}); code != ExitOK {
		t.Fatalf("catalog models exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var models api.CatalogModelsResponse
	if err := json.Unmarshal(out.Bytes(), &models); err != nil {
		t.Fatalf("decode models JSON: %v (%s)", err, out.String())
	}
	if models.SpecVersion != api.N11 || len(models.Models) != 2 || models.Models[0].Model != "DeepSeek-V4.1-Flash" {
		t.Fatalf("models JSON = %+v", models)
	}
	reqs := take()
	if len(reqs) != 1 || reqs[0].method != http.MethodGet || reqs[0].path != "/v1/catalog/models" || reqs[0].rawQuery != "" {
		t.Fatalf("models requests = %+v", reqs)
	}

	// Machines filtered by region.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "machines", "--region", "cn-gd"}); code != ExitOK {
		t.Fatalf("catalog machines exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var machines api.CatalogMachinesResponse
	if err := json.Unmarshal(out.Bytes(), &machines); err != nil {
		t.Fatalf("decode machines JSON: %v (%s)", err, out.String())
	}
	if machines.SpecVersion != api.N11 || len(machines.Machines) != 2 || machines.Machines[0].NodeClass != "dgx-spark-128g" {
		t.Fatalf("machines JSON = %+v", machines)
	}
	reqs = take()
	if len(reqs) != 1 || reqs[0].path != "/v1/catalog/machines" || reqs[0].rawQuery != "region=cn-gd" {
		t.Fatalf("machines requests = %+v", reqs)
	}

	// Recipes filtered by region.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "recipes", "--region", "us-west"}); code != ExitOK {
		t.Fatalf("catalog recipes exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var recipes api.CatalogRecipesResponse
	if err := json.Unmarshal(out.Bytes(), &recipes); err != nil {
		t.Fatalf("decode recipes JSON: %v (%s)", err, out.String())
	}
	if len(recipes.Recipes) != 1 || recipes.Recipes[0].RecipeId != "rc-20" {
		t.Fatalf("recipes JSON = %+v", recipes)
	}
	reqs = take()
	if len(reqs) != 1 || reqs[0].path != "/v1/catalog/recipes" || reqs[0].rawQuery != "region=us-west" {
		t.Fatalf("recipes requests = %+v", reqs)
	}

	// Benchmarks filtered by region via the region's offered node classes.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "benchmarks", "--region", "us-west"}); code != ExitOK {
		t.Fatalf("catalog benchmarks exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	var benchmarks api.CatalogBenchmarksResponse
	if err := json.Unmarshal(out.Bytes(), &benchmarks); err != nil {
		t.Fatalf("decode benchmarks JSON: %v (%s)", err, out.String())
	}
	if len(benchmarks.Benchmarks) != 1 || benchmarks.Benchmarks[0].BenchmarkId != "bm-l40s-rc20" {
		t.Fatalf("benchmarks JSON = %+v", benchmarks)
	}
	reqs = take()
	if len(reqs) != 2 || reqs[0].path != "/v1/catalog/benchmarks" || reqs[1].path != "/v1/catalog/machines" || reqs[1].rawQuery != "region=us-west" {
		t.Fatalf("benchmarks requests = %+v", reqs)
	}

	// Models filtered by region via the region's available recipes.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "models", "--region", "us-west"}); code != ExitOK {
		t.Fatalf("catalog models --region exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	models = api.CatalogModelsResponse{}
	if err := json.Unmarshal(out.Bytes(), &models); err != nil {
		t.Fatalf("decode filtered models JSON: %v (%s)", err, out.String())
	}
	if len(models.Models) != 1 || models.Models[0].Model != "Qwen3-32B" {
		t.Fatalf("us-west models JSON = %+v, want only Qwen3-32B", models)
	}
	reqs = take()
	if len(reqs) != 2 || reqs[0].path != "/v1/catalog/models" || reqs[1].path != "/v1/catalog/recipes" || reqs[1].rawQuery != "region=us-west" {
		t.Fatalf("models --region requests = %+v", reqs)
	}

	// A region with no deployable recipes yields an empty models array.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "models", "--region", "sg"}); code != ExitOK {
		t.Fatalf("catalog models --region sg exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	models = api.CatalogModelsResponse{}
	if err := json.Unmarshal(out.Bytes(), &models); err != nil {
		t.Fatalf("decode empty models JSON: %v (%s)", err, out.String())
	}
	if models.Models == nil || len(models.Models) != 0 {
		t.Fatalf("sg models JSON = %+v, want empty non-null array", models)
	}
	take()

	// A region offering no benchmarked node class yields an empty benchmarks
	// array.
	out.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "benchmarks", "--region", "sg"}); code != ExitOK {
		t.Fatalf("catalog benchmarks --region sg exit=%d stderr=%s stdout=%s", code, errOut.String(), out.String())
	}
	benchmarks = api.CatalogBenchmarksResponse{}
	if err := json.Unmarshal(out.Bytes(), &benchmarks); err != nil {
		t.Fatalf("decode empty benchmarks JSON: %v (%s)", err, out.String())
	}
	if benchmarks.Benchmarks == nil || len(benchmarks.Benchmarks) != 0 {
		t.Fatalf("sg benchmarks JSON = %+v, want empty non-null array", benchmarks)
	}
	take()

	// Catalog reads are public: never send credentials or signatures, and
	// never touch the credential store (failingStore would fail the test).
	for _, r := range allReqs {
		if r.authorization != "" || r.signature != "" {
			t.Errorf("public catalog request sent credentials: %+v", r)
		}
	}
}

func TestCLICatalogMarkdownOutput(t *testing.T) {
	fake := newFakeCatalogAPI(t)
	defer fake.Close()
	var out, errOut bytes.Buffer
	app := newCatalogTestApp(t, fake.URL(), &out, &errOut)

	runMD := func(args ...string) string {
		t.Helper()
		out.Reset()
		full := append([]string{"--api", fake.URL(), "--format", "md"}, args...)
		if code := app.Run(context.Background(), full); code != ExitOK {
			t.Fatalf("%v exit=%d stderr=%s stdout=%s", args, code, errOut.String(), out.String())
		}
		return out.String()
	}

	models := runMD("catalog", "models")
	for _, want := range []string{"# Catalog: models", "| Model |", "DeepSeek-V4.1-Flash", "Qwen3-32B", `Line one \| pipe`} {
		if !strings.Contains(models, want) {
			t.Errorf("models md missing %q:\n%s", want, models)
		}
	}

	machines := runMD("catalog", "machines", "--region", "cn-gd")
	for _, want := range []string{"# Catalog: machines", "| Node class |", "dgx-spark-128g", "cn-gd", "same_city", "platform", "128", `DGX \| seed`} {
		if !strings.Contains(machines, want) {
			t.Errorf("machines md missing %q:\n%s", want, machines)
		}
	}

	recipes := runMD("catalog", "recipes", "--region", "us-west")
	for _, want := range []string{"# Catalog: recipes", "| Recipe |", "rc-20", "Qwen3-32B", "fp8", "vllm", "40"} {
		if !strings.Contains(recipes, want) {
			t.Errorf("recipes md missing %q:\n%s", want, recipes)
		}
	}
	if strings.Contains(recipes, "rc-12") {
		t.Errorf("recipes md for us-west leaked rc-12:\n%s", recipes)
	}

	benchmarks := runMD("catalog", "benchmarks", "--region", "us-west")
	for _, want := range []string{"# Catalog: benchmarks", "| Benchmark |", "bm-l40s-rc20", "l40s-48g", "rc-20", "64", "700", "2026-12-15"} {
		if !strings.Contains(benchmarks, want) {
			t.Errorf("benchmarks md missing %q:\n%s", want, benchmarks)
		}
	}
	if strings.Contains(benchmarks, "bm-dgx-rc12") {
		t.Errorf("benchmarks md for us-west leaked bm-dgx-rc12:\n%s", benchmarks)
	}

	// Empty result renders a header only, not stale rows.
	emptyRecipes := runMD("catalog", "recipes", "--region", "sg")
	if !strings.Contains(emptyRecipes, "# Catalog: recipes") || strings.Contains(emptyRecipes, "rc-12") || strings.Contains(emptyRecipes, "rc-20") {
		t.Errorf("empty recipes md = %s", emptyRecipes)
	}
}

func TestCLICatalogErrors(t *testing.T) {
	fake := newFakeCatalogAPI(t)
	var out, errOut bytes.Buffer
	app := newCatalogTestApp(t, fake.URL(), &out, &errOut)

	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "machines", "--region", "zz-nowhere"}); code != ExitAPIError {
		t.Fatalf("unknown region exit=%d, want %d (stderr=%s stdout=%s)", code, ExitAPIError, errOut.String(), out.String())
	}
	if !strings.Contains(out.String(), `"code":"INTERNAL"`) || !strings.Contains(out.String(), `"http":400`) ||
		!strings.Contains(out.String(), `"spec_version":"1.1"`) {
		t.Errorf("unknown region error output = %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "--format", "xml", "catalog", "models"}); code != ExitUsage {
		t.Fatalf("bad format exit=%d, want %d", code, ExitUsage)
	}

	fake.Close()
	// The CLI trims the region flag and omits an empty query; an explicit
	// empty `?region=` is rejected by the API's regionQueryValue.
	out.Reset()
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"--api", fake.URL(), "catalog", "models"}); code != ExitNetwork {
		t.Fatalf("closed server exit=%d, want %d (stderr=%s)", code, ExitNetwork, errOut.String())
	}
}
