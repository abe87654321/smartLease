package security

import (
	"bytes"
	"testing"

	"github.com/ql/compute-lease/internal/canonjson"
)

// SI-12: anything signed or hashed must use JCS so key reordering or
// insignificant whitespace can never change a contract hash/signature.
func TestSec_SI12_JCSKeyOrderIndependentHash(t *testing.T) {
	a := []byte(`{
		"contract_id": "ct-0199",
		"parties": {"lessor": {"platform": "ql", "node_class": "dgx-spark-128g"},
		            "lessee": {"wallet": "w_8a3f", "agent": "ag_c3d2"}},
		"pricing": {"rental": {"rate_per_day_list": 69}, "usage": {"enabled": true}},
		"region": "cn-gd"
	}`)
	b := []byte(`{"region":"cn-gd","pricing":{"usage":{"enabled":true},"rental":{"rate_per_day_list":69}},"parties":{"lessee":{"agent":"ag_c3d2","wallet":"w_8a3f"},"lessor":{"node_class":"dgx-spark-128g","platform":"ql"}},"contract_id":"ct-0199"}`)

	ca, err := canonjson.Canonicalize(a)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := canonjson.Canonicalize(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ca, cb) {
		t.Fatalf("canonical bytes differ:\n%s\n%s", ca, cb)
	}
	ha, err := canonjson.Hash(a)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := canonjson.Hash(b)
	if err != nil {
		t.Fatal(err)
	}
	if ha != hb {
		t.Fatalf("reordered JSON produced different hashes: %x vs %x", ha, hb)
	}

	// Any semantic change must change the hash.
	c := bytes.Replace(a, []byte(`69`), []byte(`70`), 1)
	hc, err := canonjson.Hash(c)
	if err != nil {
		t.Fatal(err)
	}
	if hc == ha {
		t.Fatal("changed rate produced the same hash")
	}

	// JSON escape equivalence is canonicalized before hashing.
	d, _ := canonjson.Hash([]byte(`{"a":"\u0041"}`))
	e, _ := canonjson.Hash([]byte(`{"a":"A"}`))
	if d != e {
		t.Fatalf("escape-equivalent strings hashed differently: %x vs %x", d, e)
	}
}
