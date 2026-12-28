// Package httpsig verifies HTTP Message Signatures (RFC 9421) as used by
// automated clients to identify themselves (IETF webbotauth): Ed25519 keys
// identified by their JWK thumbprint (RFC 7638), a "web-bot-auth" tag, and a
// signature over at least the target authority.
package httpsig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Tag is the signature tag automated clients use.
const Tag = "web-bot-auth"

// DirectoryTag is the tag on the signatures with which a key directory's
// response proves that its publisher holds each key's private half.
const DirectoryTag = "http-message-signatures-directory"

// MaxValidity bounds how long a signature may claim to be valid.
const MaxValidity = 24 * time.Hour

// clockSkew tolerates clients whose clocks run slightly ahead.
const clockSkew = time.Minute

// JWK is an Ed25519 public key in JSON Web Key form.
type JWK struct {
	Kty string `json:"kty" yaml:"kty"`
	Crv string `json:"crv" yaml:"crv"`
	X   string `json:"x" yaml:"x"`
}

// Key is a parsed public key with its thumbprint.
type Key struct {
	ID  string
	Pub ed25519.PublicKey
}

// ParseJWK validates an Ed25519 JWK and computes its RFC 7638 thumbprint.
func ParseJWK(k JWK) (Key, error) {
	if k.Kty != "OKP" || k.Crv != "Ed25519" {
		return Key{}, errors.New("only OKP Ed25519 keys are supported")
	}
	raw, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return Key{}, errors.New("x must be a base64url Ed25519 public key")
	}
	// Members in lexicographic order, no whitespace, as RFC 7638 requires.
	canon, _ := json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
	}{k.Crv, k.Kty, k.X})
	sum := sha256.Sum256(canon)
	return Key{ID: base64.RawURLEncoding.EncodeToString(sum[:]), Pub: ed25519.PublicKey(raw)}, nil
}

// Request holds what verification needs from a request.
type Request struct {
	Authority      string // the target host, lower case, with port if not default
	SignatureAgent string // raw Signature-Agent field value, may be empty
	SignatureInput string
	Signature      string
}

// Result describes a valid signature.
type Result struct {
	KeyID   string
	Label   string
	Created time.Time
	Expires time.Time
	// Nonce is the signature's nonce, if it has one. A signer that sends one
	// asks for replays to be rejected.
	Nonce string
}

// Errors.
var (
	ErrNoSignature = errors.New("no web-bot-auth signature")
	ErrUnknownKey  = errors.New("unknown key")
	ErrInvalid     = errors.New("invalid signature")
	ErrExpired     = errors.New("signature outside its validity window")
)

type params struct {
	components []string
	raw        string // the serialized inner list with parameters
	created    int64
	expires    int64
	keyID      string
	alg        string
	tag        string
	nonce      string
}

// Verify checks the first web-bot-auth signature on r against keys.
func Verify(r Request, keys map[string]Key, now time.Time) (Result, error) {
	inputs, err := parseInputs(r.SignatureInput)
	if err != nil {
		return Result{}, ErrInvalid
	}
	sigs := parseSignatures(r.Signature)
	for _, label := range orderedLabels(r.SignatureInput) {
		p := inputs[label]
		if p.tag != Tag {
			continue
		}
		sig, ok := sigs[label]
		if !ok {
			return Result{}, ErrInvalid
		}
		if p.alg != "" && p.alg != "ed25519" {
			return Result{}, ErrInvalid
		}
		key, ok := keys[p.keyID]
		if !ok {
			return Result{}, ErrUnknownKey
		}
		if !contains(p.components, "@authority") || (r.SignatureAgent != "" && !contains(p.components, "signature-agent")) {
			return Result{}, ErrInvalid
		}
		created, expires := time.Unix(p.created, 0), time.Unix(p.expires, 0)
		if p.created == 0 || p.expires == 0 || created.After(now.Add(clockSkew)) || !expires.After(now) || expires.Sub(created) > MaxValidity {
			return Result{}, ErrExpired
		}
		base, err := signatureBase(r, p)
		if err != nil {
			return Result{}, ErrInvalid
		}
		if !ed25519.Verify(key.Pub, []byte(base), sig) {
			return Result{}, ErrInvalid
		}
		return Result{KeyID: key.ID, Label: label, Created: created, Expires: expires, Nonce: p.nonce}, nil
	}
	return Result{}, ErrNoSignature
}

// VerifyDirectory checks the signatures on a key directory's HTTP response,
// fetched from authority, and returns the IDs of the keys among keys that
// signed it. Only signatures tagged DirectoryTag over exactly the request's
// authority ("@authority";req) count.
func VerifyDirectory(authority, signatureInput, signature string, keys map[string]Key, now time.Time) map[string]bool {
	proven := map[string]bool{}
	inputs, err := parseInputs(signatureInput)
	if err != nil {
		return proven
	}
	sigs := parseSignatures(signature)
	for label, p := range inputs {
		key, ok := keys[p.keyID]
		sig, signed := sigs[label]
		if !ok || !signed || p.tag != DirectoryTag || (p.alg != "" && p.alg != "ed25519") {
			continue
		}
		if len(p.components) != 1 || p.components[0] != "@authority;req" {
			continue
		}
		created, expires := time.Unix(p.created, 0), time.Unix(p.expires, 0)
		if p.created == 0 || p.expires == 0 || created.After(now.Add(clockSkew)) || !expires.After(now) {
			continue
		}
		base := `"@authority";req: ` + strings.ToLower(authority) + "\n" + `"@signature-params": ` + p.raw
		if ed25519.Verify(key.Pub, []byte(base), sig) {
			proven[key.ID] = true
		}
	}
	return proven
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func signatureBase(r Request, p params) (string, error) {
	var b strings.Builder
	for _, c := range p.components {
		var v string
		switch c {
		case "@authority":
			v = strings.ToLower(r.Authority)
		case "signature-agent":
			if r.SignatureAgent == "" {
				return "", ErrInvalid
			}
			v = strings.TrimSpace(r.SignatureAgent)
		default:
			// Other components cannot be reconstructed behind a forward-auth
			// proxy, so signatures that cover them are not accepted.
			return "", ErrInvalid
		}
		b.WriteString(`"` + c + `": ` + v + "\n")
	}
	b.WriteString(`"@signature-params": ` + p.raw)
	return b.String(), nil
}

// orderedLabels returns the labels of a Signature-Input dictionary in order.
func orderedLabels(field string) []string {
	var out []string
	for _, member := range splitTop(field) {
		if i := strings.IndexByte(member, '='); i > 0 {
			out = append(out, strings.TrimSpace(member[:i]))
		}
	}
	return out
}

// splitTop splits a structured-field dictionary at top-level commas.
func splitTop(field string) []string {
	var out []string
	depth, quoted, start := 0, false, 0
	for i := 0; i < len(field); i++ {
		switch c := field[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == ',' && depth == 0:
			out = append(out, strings.TrimSpace(field[start:i]))
			start = i + 1
		}
	}
	if rest := strings.TrimSpace(field[start:]); rest != "" {
		out = append(out, rest)
	}
	return out
}

func parseInputs(field string) (map[string]params, error) {
	out := map[string]params{}
	for _, member := range splitTop(field) {
		i := strings.IndexByte(member, '=')
		if i <= 0 {
			return nil, ErrInvalid
		}
		label, rest := strings.TrimSpace(member[:i]), strings.TrimSpace(member[i+1:])
		if !strings.HasPrefix(rest, "(") {
			return nil, ErrInvalid
		}
		end := strings.IndexByte(rest, ')')
		if end < 0 {
			return nil, ErrInvalid
		}
		p := params{raw: rest}
		for _, item := range strings.Fields(rest[1:end]) {
			// A component is a quoted name, optionally with parameters such as
			// ;req. It is kept as name plus parameters, e.g. @authority;req.
			q := strings.IndexByte(item[min(1, len(item)):], '"') + 1
			if q <= 0 {
				return nil, ErrInvalid
			}
			s, ok := unquote(item[:q+1])
			if !ok {
				return nil, ErrInvalid
			}
			p.components = append(p.components, s+item[q+1:])
		}
		for _, kv := range strings.Split(rest[end+1:], ";") {
			kv = strings.TrimSpace(kv)
			if kv == "" {
				continue
			}
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "created", "expires":
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil {
					return nil, ErrInvalid
				}
				if k == "created" {
					p.created = n
				} else {
					p.expires = n
				}
			case "keyid", "alg", "tag", "nonce":
				s, ok := unquote(v)
				if !ok {
					return nil, ErrInvalid
				}
				switch k {
				case "keyid":
					p.keyID = s
				case "alg":
					p.alg = s
				case "nonce":
					p.nonce = s
				default:
					p.tag = s
				}
			}
		}
		out[label] = p
	}
	return out, nil
}

func unquote(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", false
	}
	return strings.ReplaceAll(strings.ReplaceAll(s[1:len(s)-1], `\"`, `"`), `\\`, `\`), true
}

func parseSignatures(field string) map[string][]byte {
	out := map[string][]byte{}
	for _, member := range splitTop(field) {
		label, v, ok := strings.Cut(member, "=")
		v = strings.TrimSpace(v)
		if !ok || len(v) < 2 || v[0] != ':' || v[len(v)-1] != ':' {
			continue
		}
		if sig, err := base64.StdEncoding.DecodeString(v[1 : len(v)-1]); err == nil {
			out[strings.TrimSpace(label)] = sig
		}
	}
	return out
}
