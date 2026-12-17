// Package nodes owns the node-class catalog and, in later tasks, the node
// registry and node-agent control channel.
package nodes

import (
	"errors"
	"fmt"
	"regexp"
	"sort"

	"github.com/ql/compute-lease/internal/region"
)

var (
	// ErrInvalidNodeClass is returned for a malformed node-class definition.
	ErrInvalidNodeClass = errors.New("invalid node class")
	// ErrInvalidMachine is returned for a malformed machine catalog entry.
	ErrInvalidMachine = errors.New("invalid machine")
	// ErrNotFound is returned when a catalog lookup misses.
	ErrNotFound = errors.New("not found")
)

// LocationClass describes where a machine sits relative to the renter
// (DESIGN.md §4.4).
type LocationClass string

const (
	LocationOnPrem     LocationClass = "onprem"
	LocationSameCity   LocationClass = "same_city"
	LocationSameRegion LocationClass = "same_region"
	LocationRemote     LocationClass = "remote"
)

// Valid reports whether l is a known location class.
func (l LocationClass) Valid() bool {
	switch l {
	case LocationOnPrem, LocationSameCity, LocationSameRegion, LocationRemote:
		return true
	default:
		return false
	}
}

// Trust describes who operates a node (DESIGN.md §9.3). v1 leases are
// whole-node platform tenancy.
type Trust string

const (
	TrustPlatform  Trust = "platform"
	TrustCommunity Trust = "community"
)

// Valid reports whether t is a known node trust level.
func (t Trust) Valid() bool {
	switch t {
	case TrustPlatform, TrustCommunity:
		return true
	default:
		return false
	}
}

var nodeClassIDPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// NodeClass is a hardware class offered for rent, e.g. dgx-spark-128g.
type NodeClass struct {
	ID          string
	MemoryGB    int
	Description string
}

// Validate checks the node-class definition.
func (n NodeClass) Validate() error {
	if !nodeClassIDPattern.MatchString(n.ID) {
		return fmt.Errorf("%w: bad id %q", ErrInvalidNodeClass, n.ID)
	}
	if n.MemoryGB <= 0 {
		return fmt.Errorf("%w: %q memory_gb must be positive", ErrInvalidNodeClass, n.ID)
	}
	return nil
}

// Machine is a node class offered in one region.
type Machine struct {
	NodeClass     string
	Region        string
	LocationClass LocationClass
	NodeTrust     Trust
	Description   string
}

// Catalog is an immutable lookup table of node classes and regional machine
// offerings.
type Catalog struct {
	classes  map[string]NodeClass
	machines []Machine
	regions  *region.Registry
}

// SeedNodeClasses returns the illustrative development seed of node classes.
// These are placeholders until product inventory is confirmed.
func SeedNodeClasses() []NodeClass {
	return []NodeClass{
		{
			ID:          "dgx-spark-128g",
			MemoryGB:    128,
			Description: "NVIDIA DGX Spark with 128 GB unified memory (whole-node tenancy)",
		},
		{
			ID:          "l40s-48g",
			MemoryGB:    48,
			Description: "NVIDIA L40S with 48 GB GPU memory (whole-node tenancy)",
		},
	}
}

// SeedMachines returns the illustrative development seed of regional machine
// offerings. Free capacity is owned by the node registry (A1-11), not seed
// data, so no free_count is claimed here.
func SeedMachines() []Machine {
	return []Machine{
		{NodeClass: "dgx-spark-128g", Region: "cn-gd", LocationClass: LocationSameCity, NodeTrust: TrustPlatform},
		{NodeClass: "l40s-48g", Region: "cn-gd", LocationClass: LocationSameCity, NodeTrust: TrustPlatform},
		{NodeClass: "dgx-spark-128g", Region: "cn-bj", LocationClass: LocationSameRegion, NodeTrust: TrustPlatform},
		{NodeClass: "dgx-spark-128g", Region: "us-east", LocationClass: LocationSameRegion, NodeTrust: TrustPlatform},
		{NodeClass: "l40s-48g", Region: "us-east", LocationClass: LocationSameRegion, NodeTrust: TrustPlatform},
		{NodeClass: "l40s-48g", Region: "us-west", LocationClass: LocationSameRegion, NodeTrust: TrustPlatform},
		{NodeClass: "dgx-spark-128g", Region: "sg", LocationClass: LocationSameRegion, NodeTrust: TrustPlatform},
	}
}

// NewCatalog validates node classes and machine offerings against the region
// registry (default registry when nil) and builds an immutable catalog.
func NewCatalog(regions *region.Registry, classes []NodeClass, machines []Machine) (*Catalog, error) {
	if regions == nil {
		regions = region.DefaultRegistry()
	}
	byID := make(map[string]NodeClass, len(classes))
	for _, nc := range classes {
		if err := nc.Validate(); err != nil {
			return nil, err
		}
		if _, exists := byID[nc.ID]; exists {
			return nil, fmt.Errorf("%w: duplicate node class %q", ErrInvalidNodeClass, nc.ID)
		}
		byID[nc.ID] = nc
	}

	seenMachines := make(map[string]struct{}, len(machines))
	sortedMachines := make([]Machine, 0, len(machines))
	for _, m := range machines {
		if _, ok := byID[m.NodeClass]; !ok {
			return nil, fmt.Errorf("%w: unknown node class %q", ErrInvalidMachine, m.NodeClass)
		}
		if _, err := regions.Get(m.Region); err != nil {
			return nil, fmt.Errorf("%w: unknown region %q: %v", ErrInvalidMachine, m.Region, err)
		}
		if !m.LocationClass.Valid() {
			return nil, fmt.Errorf("%w: invalid location_class %q", ErrInvalidMachine, m.LocationClass)
		}
		if !m.NodeTrust.Valid() {
			return nil, fmt.Errorf("%w: invalid node_trust %q", ErrInvalidMachine, m.NodeTrust)
		}
		key := m.Region + "\x00" + m.NodeClass
		if _, dup := seenMachines[key]; dup {
			return nil, fmt.Errorf("%w: duplicate machine %q in region %q", ErrInvalidMachine, m.NodeClass, m.Region)
		}
		seenMachines[key] = struct{}{}
		sortedMachines = append(sortedMachines, m)
	}
	sort.Slice(sortedMachines, func(i, j int) bool {
		if sortedMachines[i].Region != sortedMachines[j].Region {
			return sortedMachines[i].Region < sortedMachines[j].Region
		}
		return sortedMachines[i].NodeClass < sortedMachines[j].NodeClass
	})

	return &Catalog{classes: byID, machines: sortedMachines, regions: regions}, nil
}

// DefaultCatalog builds the catalog from the built-in seed data and region
// registry. It panics if the seed data is invalid, matching
// region.DefaultRegistry.
func DefaultCatalog() *Catalog {
	cat, err := NewCatalog(region.DefaultRegistry(), SeedNodeClasses(), SeedMachines())
	if err != nil {
		panic(fmt.Sprintf("invalid default node catalog: %v", err))
	}
	return cat
}

// NodeClasses returns all node classes sorted by ID.
func (c *Catalog) NodeClasses() []NodeClass {
	if c == nil {
		return nil
	}
	out := make([]NodeClass, 0, len(c.classes))
	for _, nc := range c.classes {
		out = append(out, nc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// NodeClass looks up a node class by ID.
func (c *Catalog) NodeClass(id string) (NodeClass, error) {
	if c == nil {
		return NodeClass{}, fmt.Errorf("%w: node class %q", ErrNotFound, id)
	}
	nc, ok := c.classes[id]
	if !ok {
		return NodeClass{}, fmt.Errorf("%w: node class %q", ErrNotFound, id)
	}
	return nc, nil
}

// Machines returns machine offerings sorted by region then node class. An
// empty regionID returns all regions.
func (c *Catalog) Machines(regionID string) []Machine {
	if c == nil {
		return nil
	}
	out := make([]Machine, 0, len(c.machines))
	for _, m := range c.machines {
		if regionID != "" && m.Region != regionID {
			continue
		}
		out = append(out, m)
	}
	return out
}

// Regions returns the distinct region IDs that offer at least one machine,
// sorted by ID.
func (c *Catalog) Regions() []string {
	if c == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, m := range c.machines {
		if _, ok := seen[m.Region]; ok {
			continue
		}
		seen[m.Region] = struct{}{}
		out = append(out, m.Region)
	}
	sort.Strings(out)
	return out
}
