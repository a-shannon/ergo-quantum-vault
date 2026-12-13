package main

import (
	"encoding/hex"
	"encoding/json"
	"os"

	"github.com/btcsuite/btcd/btcutil/v2/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg/v2"
)

func must[Value any](value Value, err error) Value {
	if err != nil {
		panic(err)
	}
	return value
}

func public(key *hdkeychain.ExtendedKey) string {
	return hex.EncodeToString(must(key.ECPubKey()).SerializeCompressed())
}

func main() {
	cases := []struct {
		id, seed, expectedXpub string
		index                  uint32
	}{
		{"bip32-3", "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be", "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y", 0},
		{"bip32-4", "3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678", "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt", 1},
		{"btcd-399", "000000000000000000000000000000000000000000000000000000000000018f", "", 0},
	}
	results := make(map[string][]string)
	for _, fixture := range cases {
		parent := must(hdkeychain.NewMaster(must(hex.DecodeString(fixture.seed)), &chaincfg.MainNetParams))
		if fixture.id != "bip32-3" {
			parent = must(parent.Derive(hdkeychain.HardenedKeyStart))
			if !parent.IsAffectedByIssue172() {
				panic(fixture.id)
			}
		}
		index := hdkeychain.HardenedKeyStart + fixture.index
		strict := must(parent.Derive(index))
		legacy := must(parent.DeriveNonStandard(index))
		if fixture.expectedXpub != "" && must(strict.Neuter()).String() != fixture.expectedXpub {
			panic(fixture.id)
		}
		results[fixture.id] = []string{fixture.seed, public(strict), public(legacy)}
	}
	if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
		panic(err)
	}
}
