package pricing

import (
	"github.com/shopspring/decimal"

	"github.com/ql/compute-lease/internal/money"
)

// Baseline source and date cited by cost reports when comparing wallet spend
// against official API reference prices. The seed values are illustrative
// placeholders until the owner confirms real baseline prices (IMPLEMENTATION.md
// §12.3).
const (
	BaselineSource = "official API price list (illustrative seed)"
	BaselineAsOf   = "2026-12-01"
)

// BaselinePrice is the official-API reference price per 1M tokens for one
// region and model, in the region's currency. Cost reports use it to compare
// actual spend (rental + usage - credits/refunds) with what the same token
// volume would have cost through an official API.
type BaselinePrice struct {
	Region     string
	Model      string
	Per1MIn    money.Amount
	Per1MOut   money.Amount
	Per1MCache money.Amount
	Source     string
	AsOf       string
}

// SeedBaselinePrices returns the illustrative development seed of official-API
// baseline prices. Values are placeholders, not launch data.
func SeedBaselinePrices() []BaselinePrice {
	regions := []struct {
		id       string
		currency string
	}{
		{"cn-gd", "CNY"},
		{"cn-bj", "CNY"},
		{"us-east", "USD"},
		{"us-west", "USD"},
		{"sg", "SGD"},
	}
	// Base CNY reference prices per 1M tokens, scaled per region like the
	// illustrative usage price seed.
	base := map[string]struct{ in, out, cache string }{
		"DeepSeek-V4.1-Flash": {"16.00", "64.00", "4.00"},
		"Qwen3-32B":           {"4.00", "12.00", "1.00"},
	}
	regionScale := map[string]string{
		"cn-gd": "1.00", "cn-bj": "1.00", "us-east": "0.15", "us-west": "0.15", "sg": "0.20",
	}
	var out []BaselinePrice
	for _, reg := range regions {
		scale := decimal.RequireFromString(regionScale[reg.id])
		for _, model := range []string{"DeepSeek-V4.1-Flash", "Qwen3-32B"} {
			p := base[model]
			parse := func(s string) money.Amount {
				d := decimal.RequireFromString(s).Mul(scale)
				amt, err := money.FromDecimal(d, money.Currency(reg.currency))
				if err != nil {
					panic(err)
				}
				return amt
			}
			out = append(out, BaselinePrice{
				Region:     reg.id,
				Model:      model,
				Per1MIn:    parse(p.in),
				Per1MOut:   parse(p.out),
				Per1MCache: parse(p.cache),
				Source:     BaselineSource,
				AsOf:       BaselineAsOf,
			})
		}
	}
	return out
}

// BaselinePrice looks up the official-API reference price for a region/model.
// ok is false when no baseline price exists.
func (c *Catalog) BaselinePrice(regionID, model string) (BaselinePrice, bool) {
	if c == nil {
		return BaselinePrice{}, false
	}
	bp, ok := c.baseline[regionID+"\x00"+model]
	return bp, ok
}
