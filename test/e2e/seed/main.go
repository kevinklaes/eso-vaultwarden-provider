// Command seed fills a throwaway Vaultwarden with the accounts and items the
// end-to-end test expects, and writes what the test needs to know (the
// service account's credentials and the ids it has to put into the policy)
// as files into a directory.
//
// It registers accounts, so the server must allow sign-ups. Never point it at
// a server that holds real data.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/kevinklaes/eso-vaultwarden-provider/internal/bwcrypto"
	"github.com/kevinklaes/eso-vaultwarden-provider/internal/vwtest"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:8222", "Vaultwarden root URL")
	out := flag.String("out", "", "directory to write the results into")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "error: -out is required")
		os.Exit(2)
	}
	if err := run(*url, *out); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(url, out string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	const servicePassword = "e2e service account master password"
	owner, err := vwtest.Register(ctx, url, vwtest.RandomEmail("owner"), "e2e owner master password",
		bwcrypto.KDFConfig{Type: bwcrypto.KDFPBKDF2SHA256, Iterations: 600000})
	if err != nil {
		return err
	}
	service, err := vwtest.Register(ctx, url, vwtest.RandomEmail("eso"), servicePassword,
		bwcrypto.KDFConfig{Type: bwcrypto.KDFArgon2id, Iterations: 3, MemoryMiB: 64, Parallelism: 4})
	if err != nil {
		return err
	}
	org, err := owner.CreateOrganization(ctx, "Acme")
	if err != nil {
		return err
	}
	payments, err := owner.CreateCollection(ctx, org, "payments")
	if err != nil {
		return err
	}
	platform, err := owner.CreateCollection(ctx, org, "platform")
	if err != nil {
		return err
	}
	if err := owner.InviteAndConfirm(ctx, org, service, []vwtest.CollectionAccess{
		{ID: payments, ReadOnly: true}, {ID: platform, ReadOnly: true},
	}); err != nil {
		return err
	}

	items := []struct {
		by   *vwtest.Account
		item vwtest.Item
	}{
		{owner, vwtest.Item{
			Type: 1, Name: "payments-db", Username: "payments", Password: "payments-db-password",
			Fields: []vwtest.Field{{Name: "port", Value: "5432"}},
			Org:    org, CollectionIDs: []string{payments}, UseItemKey: true,
		}},
		{owner, vwtest.Item{
			Type: 1, Name: "platform api key", Username: "platform", Password: "platform-api-key-value",
			Org: org, CollectionIDs: []string{platform},
		}},
		// A secure note whose text is JSON, a common way to keep several
		// values in one item.
		{owner, vwtest.Item{
			Type: 2, Name: "payments-config", Notes: `{"API_URL":"https://pay.example","API_KEY":"k-123"}`,
			Org: org, CollectionIDs: []string{payments},
		}},
		{service, vwtest.Item{Type: 2, Name: "personal-note", Notes: "from the personal vault"}},
	}
	for _, it := range items {
		if _, err := it.by.CreateItem(ctx, it.item); err != nil {
			return err
		}
	}

	if err := os.MkdirAll(out, 0o700); err != nil {
		return err
	}
	for name, value := range map[string]string{
		"client-id":              service.ClientID,
		"client-secret":          service.ClientSecret,
		"master-password":        servicePassword,
		"org-id":                 org.ID,
		"payments-collection-id": payments,
		"platform-collection-id": platform,
	} {
		if err := os.WriteFile(filepath.Join(out, name), []byte(value), 0o600); err != nil {
			return err
		}
	}
	fmt.Println("seeded", url)
	return nil
}
