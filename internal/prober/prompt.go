package prober

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/ql/compute-lease/internal/perf"
)

// builtinWords is the prompt vocabulary. Simple lowercase words keep the
// generated prompt token count close to its character/4 target and avoid
// requiring any external resource.
var builtinWords = []string{
	"amber", "apple", "atlas", "baker", "basin", "beach", "berry", "birch",
	"blade", "bloom", "board", "brace", "brave", "bread", "brick", "bridge",
	"bright", "brook", "brush", "cabin", "cable", "camel", "canal", "candle",
	"canvas", "canyon", "cargo", "carpet", "castle", "cedar", "chain", "chair",
	"chalk", "charm", "chart", "chase", "chest", "chief", "child", "chime",
	"chord", "cider", "circle", "claim", "clay", "clean", "clever", "cliff",
	"cloud", "clover", "coast", "coral", "corner", "cotton", "crane", "creek",
	"crest", "crown", "crystal", "dance", "delta", "desert", "design", "diamond",
	"dinner", "dolphin", "draft", "dragon", "dream", "drift", "eagle", "earth",
	"ember", "emerald", "engine", "evening", "fabric", "falcon", "feather", "field",
	"figure", "finch", "flame", "flint", "flower", "forest", "fountain", "fox",
	"frame", "friend", "frost", "garden", "gentle", "glass", "globe", "golden",
	"grain", "grass", "gravel", "green", "grove", "guide", "harbor", "harvest",
	"hazel", "heart", "heron", "hill", "hollow", "honey", "horizon", "house",
	"island", "ivory", "jasper", "jewel", "journey", "juniper", "kernel", "kettle",
	"kingdom", "kite", "knoll", "ladder", "lake", "lantern", "leaf", "lemon",
	"letter", "light", "lily", "linen", "lion", "listen", "little", "lobster",
	"lotus", "lunar", "maple", "marble", "market", "meadow", "melon", "meteor",
	"mirror", "mist", "morning", "mosaic", "mountain", "music", "nectar", "needle",
	"north", "oak", "ocean", "olive", "onion", "opal", "orchard", "orchid",
	"otter", "owl", "palm", "paper", "parrot", "pearl", "pebble", "pencil",
	"pepper", "petal", "piano", "pine", "planet", "plume", "pocket", "pollen",
	"pond", "poplar", "portal", "prairie", "prism", "puppy", "purple", "quarry",
	"quartz", "quiet", "rabbit", "radish", "rain", "ranger", "raven", "reach",
	"ribbon", "river", "robin", "rocket", "roof", "root", "rose", "ruby",
	"saddle", "saffron", "sage", "sail", "salmon", "sand", "sapphire", "scarlet",
	"school", "scout", "seed", "shadow", "shell", "shore", "silver", "sketch",
	"slate", "sleep", "slope", "small", "smile", "smoke", "snow", "solar",
	"solid", "south", "spark", "spear", "spice", "spiral", "spring", "spruce",
	"square", "stable", "star", "statue", "steam", "stone", "storm", "stream",
	"street", "string", "studio", "summer", "summit", "sunny", "sunset", "swan",
	"table", "talon", "tender", "thistle", "thunder", "tiger", "timber", "topaz",
	"trail", "train", "travel", "tree", "tulip", "turtle", "twilight", "valley",
	"velvet", "vessel", "violet", "vision", "walnut", "water", "weaver", "west",
	"whale", "wheat", "willow", "window", "winter", "wolf", "wonder", "wood",
	"yellow", "zenith", "zephyr", "zinnia",
}

// BuildPrompt makes one fresh prompt per round, identical for every
// deployment in the round. The first word rotates by round so consecutive
// rounds differ in their first characters (defeating provider prompt
// caches); the rest is an HMAC-SHA256 derived word stream sized near
// requests.go's tokens_in (about four characters per token).
func BuildPrompt(seed []byte, round int64, requestType string) (string, error) {
	spec, ok := perf.RequestType(requestType)
	if !ok {
		return "", fmt.Errorf("prober: unknown request type %q", requestType)
	}
	n := uint64(len(builtinWords))
	mac := hmac.New(sha256.New, seed)
	_, _ = mac.Write([]byte("prober/prompt/offset/1"))
	offset := binary.BigEndian.Uint64(mac.Sum(nil)[:8]) % n
	idx := (offset + uint64(round)%n) % n

	targetChars := spec.TokensIn * 4
	var b strings.Builder
	b.Grow(targetChars + 16)
	b.WriteString(builtinWords[idx])
	for counter := 0; b.Len() < targetChars; counter++ {
		mac := hmac.New(sha256.New, seed)
		_, _ = fmt.Fprintf(mac, "prober/prompt/1\x00%d\x00%s\x00%d", round, requestType, counter)
		sum := mac.Sum(nil)
		for i := 0; i+4 <= len(sum) && b.Len() < targetChars; i += 4 {
			w := builtinWords[binary.BigEndian.Uint32(sum[i:i+4])%uint32(n)]
			b.WriteByte(' ')
			b.WriteString(w)
		}
	}
	return b.String(), nil
}
