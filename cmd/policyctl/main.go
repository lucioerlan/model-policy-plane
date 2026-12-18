// policyctl emits only a public key or signed bundle on standard output.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/lucioerlan/model-policy-plane/internal/policy"
)

func main() {
	seedPath := flag.String("seed", "", "offline Ed25519 seed file (hex)")
	generate := flag.Bool("generate", false, "create a new seed file and emit its public key")
	in := flag.String("in", "", "unsigned JSON bundle")
	flag.Parse()
	if *seedPath == "" {
		log.Fatal("-seed required")
	}
	if *generate {
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			log.Fatal(err)
		}
		f, err := os.OpenFile(*seedPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := fmt.Fprintf(f, "%x\n", key.Seed()); err != nil {
			log.Fatal(err)
		}
		if err := f.Close(); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("%x\n", []byte(pub))
		return
	}
	raw, err := os.ReadFile(*seedPath)
	if err != nil {
		log.Fatal(err)
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		log.Fatal("invalid seed")
	}
	body, err := os.ReadFile(*in)
	if err != nil {
		log.Fatal(err)
	}
	out, err := policy.Sign(body, ed25519.NewKeyFromSeed(seed))
	if err != nil {
		log.Fatal(err)
	}
	if _, err := os.Stdout.Write(out); err != nil {
		log.Fatal(err)
	}
}
