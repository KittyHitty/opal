package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type artifact struct {
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type rsaKeyValue struct {
	XMLName  xml.Name `xml:"RSAKeyValue"`
	Modulus  string   `xml:"Modulus"`
	Exponent string   `xml:"Exponent"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: opal-release <keygen|manifest> [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "manifest":
		err = manifest(os.Args[2:])
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "opal-release:", err)
		os.Exit(1)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", ".", "directory for private.pem, public.pem, and public.xml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("keygen takes no positional arguments")
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	privDER := x509.MarshalPKCS1PrivateKey(key)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	xmlKey, err := publicXML(&key.PublicKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "private.pem"), privPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "public.pem"), pubPEM, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*out, "public.xml"), xmlKey, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "wrote %s, %s, %s\n", filepath.Join(*out, "private.pem"), filepath.Join(*out, "public.pem"), filepath.Join(*out, "public.xml"))
	return nil
}

func publicXML(pub *rsa.PublicKey) ([]byte, error) {
	value := rsaKeyValue{
		Modulus:  base64.StdEncoding.EncodeToString(pub.N.Bytes()),
		Exponent: base64.StdEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}
	body, err := xml.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), body...), nil
}

func manifest(args []string) error {
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	keyPath := fs.String("key", "", "RSA private key PEM")
	baseURL := fs.String("base-url", "", "URL prefix for artifact downloads")
	version := fs.String("version", "", "release version, e.g. 1.0.0")
	artifactsDir := fs.String("artifacts", ".", "directory containing opal_<version>_<os>_<arch>.tar.gz files")
	outDir := fs.String("out", ".", "directory for manifest.json and manifest.sig")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return errors.New("manifest takes no positional arguments")
	}
	if *keyPath == "" || *baseURL == "" || *version == "" {
		return errors.New("-key, -base-url, and -version are required")
	}
	key, err := loadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(*artifactsDir)
	if err != nil {
		return err
	}
	var found []artifact
	prefix := "opal_" + *version + "_"
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".tar.gz") {
			continue
		}
		stem := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".tar.gz")
		parts := strings.Split(stem, "_")
		if len(parts) != 2 || !validTarget(parts[0], parts[1]) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(*artifactsDir, name))
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		found = append(found, artifact{
			OS:     parts[0],
			Arch:   parts[1],
			URL:    strings.TrimRight(*baseURL, "/") + "/" + name,
			SHA256: hex.EncodeToString(sum[:]),
		})
	}
	if len(found) == 0 {
		return fmt.Errorf("no artifacts matching %s<os>_<arch>.tar.gz in %s", prefix, *artifactsDir)
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].OS != found[j].OS {
			return found[i].OS < found[j].OS
		}
		return found[i].Arch < found[j].Arch
	})

	// One artifact object per line keeps the manifest parseable by the POSIX
	// bootstrap without a JSON tool. The signature still covers the full bytes.
	var b strings.Builder
	b.WriteString("{\n  \"version\": ")
	writeJSONString(&b, *version)
	b.WriteString(",\n  \"artifacts\": [\n")
	for i, a := range found {
		b.WriteString("    {\"os\":")
		writeJSONString(&b, a.OS)
		b.WriteString(",\"arch\":")
		writeJSONString(&b, a.Arch)
		b.WriteString(",\"url\":")
		writeJSONString(&b, a.URL)
		b.WriteString(",\"sha256\":")
		writeJSONString(&b, a.SHA256)
		b.WriteString("}")
		if i < len(found)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("  ]\n}\n")
	body := []byte(b.String())

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	digest := sha256.Sum256(body)
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*outDir, "manifest.json"), body, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(*outDir, "manifest.sig"), []byte(base64.StdEncoding.EncodeToString(sig)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "wrote manifest for %d artifact(s) to %s\n", len(found), *outDir)
	return nil
}

func writeJSONString(b *strings.Builder, s string) {
	enc, _ := json.Marshal(s)
	b.Write(enc)
}

func validTarget(osName, arch string) bool {
	if arch != "amd64" && arch != "arm64" {
		return false
	}
	switch osName {
	case "linux", "darwin", "windows":
		return true
	}
	return false
}

func loadPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("private key is not PEM encoded")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not RSA")
	}
	return key, nil
}
