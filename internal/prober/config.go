package prober

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ConfigFile is the JSON document named by PERF_PROBER_CONFIG.
type ConfigFile struct {
	Region         string         `json:"region"`
	APIURL         string         `json:"api_url"`
	PromptSeedFile string         `json:"prompt_seed_file"`
	Identities     []IdentityFile `json:"identities"`
	// ModelCheckReferences names the owner-chosen reference deployment per
	// recipe for the B5-15 model check (recipe id -> pool deployment id).
	ModelCheckReferences map[string]string `json:"model_check_references,omitempty"`
}

// IdentityFile configures one probe agent identity.
type IdentityFile struct {
	Name            string            `json:"name"`
	ButlerConfigDir string            `json:"butler_config_dir"`
	PoolKeyFiles    map[string]string `json:"pool_key_files"`
}

// Identity is a validated identity with its pool keys loaded in memory.
type Identity struct {
	Name            string
	ButlerConfigDir string
	PoolKeys        map[string]string // recipe id -> qlk_ pool key (never logged)
}

// Config is the validated prober configuration.
type Config struct {
	Region               string
	APIURL               string
	PromptSeed           []byte
	Identities           []Identity
	ModelCheckReferences map[string]string // recipe id -> reference deployment id
}

// LoadConfig reads and validates PERF_PROBER_CONFIG's JSON file. Relative
// paths resolve against the config file's directory.
func LoadConfig(path string) (Config, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return Config{}, errors.New("prober: config path is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("prober: read config: %w", err)
	}
	var f ConfigFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return Config{}, fmt.Errorf("prober: parse config: %w", err)
	}
	base := filepath.Dir(path)
	resolve := func(p string) string {
		p = strings.TrimSpace(p)
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(base, p)
	}
	if strings.TrimSpace(f.Region) == "" {
		return Config{}, errors.New("prober: config region is required")
	}
	apiURL := strings.TrimRight(strings.TrimSpace(f.APIURL), "/")
	u, err := url.Parse(apiURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return Config{}, errors.New("prober: config api_url must be an absolute http(s) URL")
	}
	if len(f.Identities) < 3 {
		return Config{}, errors.New("prober: config requires at least three identities")
	}
	seedPath := resolve(f.PromptSeedFile)
	if seedPath == "" {
		return Config{}, errors.New("prober: config prompt_seed_file is required")
	}
	seed, err := os.ReadFile(seedPath)
	if err != nil {
		return Config{}, fmt.Errorf("prober: read prompt_seed_file: %w", err)
	}
	seed = []byte(strings.TrimSpace(string(seed)))
	if len(seed) < 32 {
		return Config{}, errors.New("prober: prompt_seed_file must contain at least 32 bytes of random data (for example: openssl rand -base64 48 > prompt-seed.txt)")
	}
	cfg := Config{
		Region: strings.TrimSpace(f.Region), APIURL: apiURL, PromptSeed: seed,
		ModelCheckReferences: map[string]string{},
	}
	for recipe, deploymentID := range f.ModelCheckReferences {
		recipe = strings.TrimSpace(recipe)
		deploymentID = strings.TrimSpace(deploymentID)
		if recipe == "" || deploymentID == "" {
			return Config{}, errors.New("prober: model_check_references entries need a recipe id and a deployment id")
		}
		cfg.ModelCheckReferences[recipe] = deploymentID
	}
	seenNames := map[string]bool{}
	for i, idf := range f.Identities {
		name := strings.TrimSpace(idf.Name)
		if name == "" {
			name = fmt.Sprintf("identity-%d", i+1)
		}
		if seenNames[name] {
			return Config{}, fmt.Errorf("prober: duplicate identity name %q", name)
		}
		seenNames[name] = true
		dir := resolve(idf.ButlerConfigDir)
		if dir == "" {
			return Config{}, fmt.Errorf("prober: identity %q butler_config_dir is required", name)
		}
		if len(idf.PoolKeyFiles) == 0 {
			return Config{}, fmt.Errorf("prober: identity %q requires pool_key_files", name)
		}
		id := Identity{Name: name, ButlerConfigDir: dir, PoolKeys: make(map[string]string, len(idf.PoolKeyFiles))}
		for recipe, keyPath := range idf.PoolKeyFiles {
			recipe = strings.TrimSpace(recipe)
			if recipe == "" {
				return Config{}, fmt.Errorf("prober: identity %q has an empty recipe pool key entry", name)
			}
			keyFile := resolve(keyPath)
			if keyFile == "" {
				return Config{}, fmt.Errorf("prober: identity %q recipe %q pool key file is required", name, recipe)
			}
			keyRaw, err := os.ReadFile(keyFile)
			if err != nil {
				return Config{}, fmt.Errorf("prober: identity %q recipe %q pool key file: %w", name, recipe, err)
			}
			key := strings.TrimSpace(string(keyRaw))
			if key == "" {
				return Config{}, fmt.Errorf("prober: identity %q recipe %q pool key file is empty", name, recipe)
			}
			id.PoolKeys[recipe] = key
		}
		cfg.Identities = append(cfg.Identities, id)
	}
	return cfg, nil
}
