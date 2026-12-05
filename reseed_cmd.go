package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// runReseedCmd: kitezh reseed keygen | sign
func runReseedCmd(args []string) {
	if len(args) == 0 {
		reseedUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "keygen":
		reseedKeygen(args[1:])
	case "sign":
		reseedSign(args[1:])
	default:
		reseedUsage()
		os.Exit(2)
	}
}

func reseedUsage() {
	fmt.Fprintln(os.Stderr, "Использование:")
	fmt.Fprintln(os.Stderr, "  reseed keygen [-out reseed.key]")
	fmt.Fprintln(os.Stderr, "  reseed sign -key reseed.key -peers peers.txt -out reseed.txt")
}

func reseedFail(msg string, err error) {
	fmt.Fprintln(os.Stderr, msg+":", err)
	os.Exit(1)
}

func reseedKeygen(args []string) {
	fs := flag.NewFlagSet("reseed keygen", flag.ExitOnError)
	out := fs.String("out", "reseed.key", "куда записать секретный ключ (seed, 32 байта)")
	fs.Parse(args)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		reseedFail("ключ не создался", err)
	}
	if err := saveKey(*out, priv.Seed()); err != nil {
		reseedFail("ключ не записался", err)
	}
	fmt.Println("Секретный ключ записан:", *out, "(храни только у себя, в репозиторий не клади)")
	fmt.Println("Публичный ключ:", hex.EncodeToString(pub))
	fmt.Println("Впиши его в reseed_keys.go, в список reseedPubKeys.")
}

func reseedSign(args []string) {
	fs := flag.NewFlagSet("reseed sign", flag.ExitOnError)
	keyPath := fs.String("key", "reseed.key", "секретный ключ ресида")
	peersPath := fs.String("peers", "peers.txt", "файл пиров (bootstrap и найденные)")
	outPath := fs.String("out", "reseed.txt", "куда записать подписанный список")
	fs.Parse(args)

	seed, err := os.ReadFile(*keyPath)
	if err != nil {
		reseedFail("ключ не прочитался", err)
	}
	if len(seed) != ed25519.SeedSize {
		reseedFail("ключ", fmt.Errorf("в файле должно быть %d байт, а их %d", ed25519.SeedSize, len(seed)))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)

	bootstrap, learned, err := loadPeers(*peersPath)
	if err != nil {
		reseedFail("пиры не прочитались", err)
	}
	all := append(append([]relayHop{}, bootstrap...), learned...)

	var b strings.Builder
	b.WriteString("# kitezh-reseed v1\n")
	b.WriteString("# time " + strconv.FormatInt(time.Now().Unix(), 10) + "\n")
	seen := map[string]bool{}
	count := 0
	for _, h := range all {
		if seen[h.addr] {
			continue
		}
		seen[h.addr] = true
		b.WriteString(h.addr + " " + hex.EncodeToString(h.key) + "\n")
		count++
	}
	if count == 0 {
		reseedFail("список", fmt.Errorf("в %s нет пиров", *peersPath))
	}
	if count > reseedMaxPeers {
		reseedFail("список", fmt.Errorf("пиров %d, а можно не больше %d", count, reseedMaxPeers))
	}

	body := b.String()
	sig := ed25519.Sign(priv, []byte(body))
	text := body + "# sig " + hex.EncodeToString(sig) + "\n"

	// самопроверка тем же кодом, которым будут проверять узлы
	if _, err := verifyReseed(text, [][]byte{pub}); err != nil {
		reseedFail("самопроверка не прошла", err)
	}
	if err := writeFileAtomic(*outPath, text); err != nil {
		reseedFail("файл не записался", err)
	}
	fmt.Println("Готово:", *outPath, "пиров:", count)
}
