package nodes

import (
	"errors"
	"testing"

	"github.com/ql/compute-lease/internal/region"
)

func TestDefaultCatalogSeed(t *testing.T) {
	cat := DefaultCatalog()

	classes := cat.NodeClasses()
	if len(classes) != 2 {
		t.Fatalf("NodeClasses() = %d, want 2: %+v", len(classes), classes)
	}
	if classes[0].ID != "dgx-spark-128g" || classes[0].MemoryGB != 128 {
		t.Errorf("classes[0] = %+v, want dgx-spark-128g/128GB", classes[0])
	}
	if classes[1].ID != "l40s-48g" || classes[1].MemoryGB != 48 {
		t.Errorf("classes[1] = %+v, want l40s-48g/48GB", classes[1])
	}

	all := cat.Machines("")
	if len(all) != 7 {
		t.Fatalf("Machines(\"\") = %d, want 7: %+v", len(all), all)
	}
	for i := 1; i < len(all); i++ {
		prev, cur := all[i-1], all[i]
		if prev.Region > cur.Region || (prev.Region == cur.Region && prev.NodeClass >= cur.NodeClass) {
			t.Errorf("Machines not sorted deterministically: %+v before %+v", prev, cur)
		}
	}

	reg := region.DefaultRegistry()
	for _, m := range all {
		if _, err := reg.Get(m.Region); err != nil {
			t.Errorf("machine %+v references unregistered region: %v", m, err)
		}
		if _, err := cat.NodeClass(m.NodeClass); err != nil {
			t.Errorf("machine %+v references unknown node class: %v", m, err)
		}
		if !m.LocationClass.Valid() {
			t.Errorf("machine %+v has invalid location class", m)
		}
		if !m.NodeTrust.Valid() {
			t.Errorf("machine %+v has invalid trust", m)
		}
	}

	wantRegions := []string{"cn-bj", "cn-gd", "sg", "us-east", "us-west"}
	gotRegions := cat.Regions()
	if len(gotRegions) != len(wantRegions) {
		t.Fatalf("Regions() = %v, want %v", gotRegions, wantRegions)
	}
	for i := range wantRegions {
		if gotRegions[i] != wantRegions[i] {
			t.Errorf("Regions()[%d] = %q, want %q", i, gotRegions[i], wantRegions[i])
		}
	}
}

// B0-02 (C-2): every node class declares its structured accelerators and the
// per-card VRAM sums to the class's total memory (DESIGN.md §4.5).
func TestNodeClassAcceleratorValidation(t *testing.T) {
	cat := DefaultCatalog()

	// The seed keeps its class IDs and total memory; accelerators are new data.
	dgx, err := cat.NodeClass("dgx-spark-128g")
	if err != nil {
		t.Fatalf("NodeClass(dgx-spark-128g): %v", err)
	}
	if len(dgx.Accelerators) != 1 || dgx.Accelerators[0] != (Accelerator{Model: "gb10", Count: 1, VRAMGB: 128, PowerW: 0, Interconnect: "unified"}) {
		t.Errorf("dgx-spark-128g accelerators = %+v, want 1x gb10/128GB/unified", dgx.Accelerators)
	}
	l40s, err := cat.NodeClass("l40s-48g")
	if err != nil {
		t.Fatalf("NodeClass(l40s-48g): %v", err)
	}
	if len(l40s.Accelerators) != 1 || l40s.Accelerators[0] != (Accelerator{Model: "l40s", Count: 1, VRAMGB: 48, PowerW: 350, Interconnect: "pcie"}) {
		t.Errorf("l40s-48g accelerators = %+v, want 1x l40s/48GB/350W/pcie", l40s.Accelerators)
	}

	regions := region.DefaultRegistry()
	tests := []struct {
		name   string
		class  NodeClass
		accept bool
	}{
		{
			name:   "accept single card class",
			class:  NodeClass{ID: "dgx-spark-128g", MemoryGB: 128, Accelerators: []Accelerator{{Model: "gb10", Count: 1, VRAMGB: 128, Interconnect: "unified"}}},
			accept: true,
		},
		{
			name:   "accept mixed card class summing to memory",
			class:  NodeClass{ID: "mixed-128g", MemoryGB: 128, Accelerators: []Accelerator{{Model: "a", Count: 1, VRAMGB: 32, Interconnect: "pcie"}, {Model: "b", Count: 2, VRAMGB: 48, Interconnect: "nvlink"}}},
			accept: true,
		},
		{
			name:   "accept multi card class",
			class:  NodeClass{ID: "gaudi2-8x96g", MemoryGB: 768, Accelerators: []Accelerator{{Model: "gaudi2", Count: 8, VRAMGB: 96, PowerW: 400, Interconnect: "roce"}}},
			accept: true,
		},
		{
			name:  "reject empty accelerators",
			class: NodeClass{ID: "dgx-spark-128g", MemoryGB: 128},
		},
		{
			name:  "reject accelerator sum mismatch",
			class: NodeClass{ID: "dgx-spark-128g", MemoryGB: 128, Accelerators: []Accelerator{{Model: "gb10", Count: 1, VRAMGB: 120, Interconnect: "unified"}}},
		},
		{
			name:  "reject zero card count",
			class: NodeClass{ID: "l40s-48g", MemoryGB: 48, Accelerators: []Accelerator{{Model: "l40s", Count: 0, VRAMGB: 48, Interconnect: "pcie"}}},
		},
		{
			name:  "reject zero per-card vram",
			class: NodeClass{ID: "l40s-48g", MemoryGB: 48, Accelerators: []Accelerator{{Model: "l40s", Count: 1, VRAMGB: 0, Interconnect: "pcie"}}},
		},
		{
			name:  "reject empty model",
			class: NodeClass{ID: "l40s-48g", MemoryGB: 48, Accelerators: []Accelerator{{Model: "", Count: 1, VRAMGB: 48, Interconnect: "pcie"}}},
		},
		{
			name:  "reject empty interconnect",
			class: NodeClass{ID: "l40s-48g", MemoryGB: 48, Accelerators: []Accelerator{{Model: "l40s", Count: 1, VRAMGB: 48, Interconnect: ""}}},
		},
		{
			name:  "reject negative power",
			class: NodeClass{ID: "l40s-48g", MemoryGB: 48, Accelerators: []Accelerator{{Model: "l40s", Count: 1, VRAMGB: 48, PowerW: -1, Interconnect: "pcie"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.class.Validate()
			if tt.accept && err != nil {
				t.Fatalf("Validate() = %v, want nil", err)
			}
			if !tt.accept && err == nil {
				t.Fatal("Validate() = nil, want error")
			}
			if !tt.accept && err != nil && !errors.Is(err, ErrInvalidNodeClass) {
				t.Errorf("Validate() error = %v, want ErrInvalidNodeClass", err)
			}
		})
	}

	// The catalog must reject a class whose accelerators do not validate.
	if _, err := NewCatalog(regions, []NodeClass{
		{ID: "bad-128g", MemoryGB: 128, Accelerators: []Accelerator{{Model: "x", Count: 1, VRAMGB: 64, Interconnect: "pcie"}}},
	}, nil); err == nil {
		t.Fatal("NewCatalog accepted a class whose accelerator sum does not match memory_gb")
	}

	// Callers must not be able to mutate the catalog through returned slices.
	cls, err := cat.NodeClass("dgx-spark-128g")
	if err != nil {
		t.Fatalf("NodeClass(dgx-spark-128g): %v", err)
	}
	cls.Accelerators[0].Count = 99
	if got, _ := cat.NodeClass("dgx-spark-128g"); got.Accelerators[0].Count != 1 {
		t.Error("NodeClass returned a slice sharing catalog accelerator storage")
	}
	all := cat.NodeClasses()
	for i := range all {
		all[i].Accelerators[0].VRAMGB = 1
	}
	if got, _ := cat.NodeClass("l40s-48g"); got.Accelerators[0].VRAMGB != 48 {
		t.Error("NodeClasses returned a slice sharing catalog accelerator storage")
	}
}

// B0-02 fix round 1 (C-2): tensor-parallel groups span cards of a single
// accelerator model only. Same-model entries coalesce; same-model entries
// with different per-card VRAM are rejected (one model implies one card spec).
func TestNodeClassTPGroups(t *testing.T) {
	t.Run("homogeneous class is one group", func(t *testing.T) {
		nc := NodeClass{ID: "gaudi2-8x96g", MemoryGB: 768,
			Accelerators: []Accelerator{{Model: "gaudi2", Count: 8, VRAMGB: 96, Interconnect: "roce"}}}
		groups := nc.TPGroups()
		if len(groups) != 1 || groups[0] != (AcceleratorGroup{Model: "gaudi2", Count: 8, VRAMGB: 96}) {
			t.Fatalf("TPGroups() = %+v, want one 8x gaudi2/96GB group", groups)
		}
	})
	t.Run("mixed class keeps one group per model, sorted by model", func(t *testing.T) {
		nc := NodeClass{ID: "mixed-232g", MemoryGB: 232,
			Accelerators: []Accelerator{
				{Model: "small", Count: 2, VRAMGB: 16, Interconnect: "pcie"},
				{Model: "big", Count: 2, VRAMGB: 100, Interconnect: "pcie"},
			}}
		groups := nc.TPGroups()
		if len(groups) != 2 || groups[0] != (AcceleratorGroup{Model: "big", Count: 2, VRAMGB: 100}) ||
			groups[1] != (AcceleratorGroup{Model: "small", Count: 2, VRAMGB: 16}) {
			t.Fatalf("TPGroups() = %+v, want big then small", groups)
		}
	})
	t.Run("same model entries coalesce", func(t *testing.T) {
		nc := NodeClass{ID: "duo-4x80g", MemoryGB: 320,
			Accelerators: []Accelerator{
				{Model: "a100", Count: 2, VRAMGB: 80, Interconnect: "pcie"},
				{Model: "a100", Count: 2, VRAMGB: 80, PowerW: 400, Interconnect: "pcie"},
			}}
		groups := nc.TPGroups()
		if len(groups) != 1 || groups[0] != (AcceleratorGroup{Model: "a100", Count: 4, VRAMGB: 80}) {
			t.Fatalf("TPGroups() = %+v, want one 4x a100/80GB group", groups)
		}
	})
	t.Run("same model with different vram is rejected", func(t *testing.T) {
		nc := NodeClass{ID: "duo-96g", MemoryGB: 96,
			Accelerators: []Accelerator{
				{Model: "x", Count: 1, VRAMGB: 48, Interconnect: "pcie"},
				{Model: "x", Count: 1, VRAMGB: 48, Interconnect: "pcie"},
			}}
		if err := nc.Validate(); err != nil {
			t.Fatalf("Validate() same-model same-vram = %v, want nil", err)
		}
		bad := NodeClass{ID: "bad-duo", MemoryGB: 128,
			Accelerators: []Accelerator{
				{Model: "x", Count: 1, VRAMGB: 48, Interconnect: "pcie"},
				{Model: "x", Count: 1, VRAMGB: 80, Interconnect: "pcie"},
			}}
		if err := bad.Validate(); err == nil {
			t.Fatal("Validate() accepted same-model entries with different per-card VRAM")
		}
	})
}

func TestCatalogMachinesFilterAndLookup(t *testing.T) {
	cat := DefaultCatalog()

	cnGD := cat.Machines("cn-gd")
	if len(cnGD) != 2 || cnGD[0].NodeClass != "dgx-spark-128g" || cnGD[1].NodeClass != "l40s-48g" {
		t.Fatalf("Machines(cn-gd) = %+v", cnGD)
	}
	for _, m := range cnGD {
		if m.Region != "cn-gd" {
			t.Errorf("Machines(cn-gd) leaked region %q", m.Region)
		}
	}

	usWest := cat.Machines("us-west")
	if len(usWest) != 1 || usWest[0].NodeClass != "l40s-48g" {
		t.Fatalf("Machines(us-west) = %+v", usWest)
	}
	if got := cat.Machines("zz-nowhere"); len(got) != 0 {
		t.Errorf("Machines(unknown) = %+v, want empty", got)
	}

	nc, err := cat.NodeClass("dgx-spark-128g")
	if err != nil || nc.MemoryGB != 128 {
		t.Fatalf("NodeClass(dgx-spark-128g) = %+v, %v", nc, err)
	}
	if _, err := cat.NodeClass("missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("NodeClass(missing) error = %v, want ErrNotFound", err)
	}

	// Callers must not be able to mutate the catalog via returned slices.
	all := cat.Machines("")
	all[0].NodeClass = "tampered"
	if cat.Machines("")[0].NodeClass == "tampered" {
		t.Error("Machines returned a slice sharing catalog storage")
	}
	cls := cat.NodeClasses()
	cls[0].MemoryGB = 1
	if cat.NodeClasses()[0].MemoryGB != 128 {
		t.Error("NodeClasses returned a slice sharing catalog storage")
	}
}

func TestNewCatalogValidation(t *testing.T) {
	regions := region.DefaultRegistry()
	validClass := NodeClass{
		ID: "dgx-spark-128g", MemoryGB: 128, Description: "node",
		Accelerators: []Accelerator{{Model: "gb10", Count: 1, VRAMGB: 128, Interconnect: "unified"}},
	}
	validMachine := Machine{
		NodeClass:     "dgx-spark-128g",
		Region:        "cn-gd",
		LocationClass: LocationSameCity,
		NodeTrust:     TrustPlatform,
	}

	tests := []struct {
		name     string
		classes  []NodeClass
		machines []Machine
	}{
		{
			name:    "duplicate node class",
			classes: []NodeClass{validClass, validClass},
		},
		{
			name:    "bad node class id",
			classes: []NodeClass{{ID: "DGX SPARK", MemoryGB: 128}},
		},
		{
			name:    "empty node class id",
			classes: []NodeClass{{ID: "", MemoryGB: 128}},
		},
		{
			name:    "zero memory",
			classes: []NodeClass{{ID: "dgx-spark-128g", MemoryGB: 0}},
		},
		{
			name:     "machine references unknown class",
			classes:  []NodeClass{validClass},
			machines: []Machine{{NodeClass: "missing", Region: "cn-gd", LocationClass: LocationSameCity, NodeTrust: TrustPlatform}},
		},
		{
			name:     "machine references unknown region",
			classes:  []NodeClass{validClass},
			machines: []Machine{{NodeClass: validClass.ID, Region: "zz-nowhere", LocationClass: LocationSameCity, NodeTrust: TrustPlatform}},
		},
		{
			name:     "machine invalid location class",
			classes:  []NodeClass{validClass},
			machines: []Machine{{NodeClass: validClass.ID, Region: "cn-gd", LocationClass: "moon", NodeTrust: TrustPlatform}},
		},
		{
			name:     "machine invalid trust",
			classes:  []NodeClass{validClass},
			machines: []Machine{{NodeClass: validClass.ID, Region: "cn-gd", LocationClass: LocationSameCity, NodeTrust: "third_party"}},
		},
		{
			name:     "duplicate machine region and class",
			classes:  []NodeClass{validClass},
			machines: []Machine{validMachine, validMachine},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewCatalog(regions, tt.classes, tt.machines); err == nil {
				t.Fatal("NewCatalog succeeded, want validation error")
			}
		})
	}

	cat, err := NewCatalog(regions, []NodeClass{validClass}, []Machine{validMachine})
	if err != nil {
		t.Fatalf("NewCatalog(valid) = %v", err)
	}
	if got := cat.Machines("cn-gd"); len(got) != 1 {
		t.Fatalf("Machines(cn-gd) = %+v", got)
	}
}
