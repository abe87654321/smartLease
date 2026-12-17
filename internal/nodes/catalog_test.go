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
	validClass := NodeClass{ID: "dgx-spark-128g", MemoryGB: 128, Description: "node"}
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
