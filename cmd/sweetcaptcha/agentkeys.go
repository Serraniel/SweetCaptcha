package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/httpsig"
)

const directoryPath = "/.well-known/http-message-signatures-directory"

// agentKeys fetches an agent operator's key directory once, on the operator's
// request, and prints a signed_agents entry to paste into the configuration.
// The server itself never fetches directories.
func agentKeys(args []string) error {
	fs := flag.NewFlagSet("agent-keys", flag.ExitOnError)
	name := fs.String("name", "", "name for the agent in the configuration (default: from the host)")
	unsigned := fs.Bool("allow-unsigned", false, "also print keys that did not sign the directory response")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: sweetcaptcha agent-keys [--name NAME] [--allow-unsigned] https://agent.example")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("expected one directory URL or origin")
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		// A redirect could lead anywhere; ask the operator to use the final URL.
		CheckRedirect: func(req *http.Request, _ []*http.Request) error {
			return fmt.Errorf("the directory redirects to %s; run again with that URL if you trust it", req.URL)
		},
	}
	out, err := fetchAgentKeys(context.Background(), client, fs.Arg(0), *name, *unsigned, time.Now())
	if err != nil {
		return err
	}
	_, err = os.Stdout.WriteString(out)
	return err
}

var nonName = regexp.MustCompile(`[^a-z0-9]+`)

func fetchAgentKeys(ctx context.Context, client *http.Client, target, name string, allowUnsigned bool, now time.Time) (string, error) {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a URL", target)
	}
	if u.Scheme != "https" {
		return "", errors.New("the directory must be fetched over https")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = directoryPath
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/http-message-signatures-directory+json, application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("directory answered %s", resp.Status)
	}
	var dir struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&dir); err != nil {
		return "", fmt.Errorf("directory is not a JSON key set: %w", err)
	}
	keys := map[string]httpsig.Key{}
	var jwks []httpsig.JWK
	var skipped int
	for _, raw := range dir.Keys {
		var j httpsig.JWK
		if json.Unmarshal(raw, &j) != nil {
			skipped++
			continue
		}
		k, err := httpsig.ParseJWK(j)
		if err != nil {
			skipped++
			continue
		}
		if _, dup := keys[k.ID]; !dup {
			keys[k.ID] = k
			jwks = append(jwks, j)
		}
	}
	if len(jwks) == 0 {
		return "", errors.New("the directory has no Ed25519 keys")
	}
	authority := strings.ToLower(u.Host)
	proven := httpsig.VerifyDirectory(authority, resp.Header.Get("Signature-Input"), resp.Header.Get("Signature"), keys, now)
	if name == "" {
		name = strings.Trim(nonName.ReplaceAllString(strings.ToLower(u.Hostname()), "-"), "-")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# From %s, fetched %s.\n", u, now.UTC().Format(time.RFC3339))
	b.WriteString("# Paste under a gate's allow.signed_agents or a site's signed_agents, indented to match.\n")
	fmt.Fprintf(&b, "# %d of %d Ed25519 keys signed the directory response", len(proven), len(jwks))
	if skipped > 0 {
		fmt.Fprintf(&b, "; %d other keys ignored", skipped)
	}
	b.WriteString(".\n")
	fmt.Fprintf(&b, "- name: %s\n  agent: %s://%s\n  keys:\n", name, u.Scheme, u.Host)
	printed := 0
	for _, j := range jwks {
		k, _ := httpsig.ParseJWK(j)
		note := ""
		if !proven[k.ID] {
			if !allowUnsigned {
				continue
			}
			note = ", NOT signed: check it with the agent operator"
		}
		fmt.Fprintf(&b, "    - {kty: OKP, crv: Ed25519, x: %q}  # keyid %s%s\n", j.X, k.ID, note)
		printed++
	}
	if printed == 0 {
		return "", errors.New("no key signed the directory response, so none is proven to belong to its publisher; use --allow-unsigned after checking the keys another way")
	}
	return b.String(), nil
}
