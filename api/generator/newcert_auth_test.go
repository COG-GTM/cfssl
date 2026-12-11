package generator

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/cfssl/auth"
	"github.com/cloudflare/cfssl/config"
	"github.com/cloudflare/cfssl/csr"
	"github.com/cloudflare/cfssl/signer/local"
)

const testNewCertAuthKey = "0123456789ABCDEF0123456789ABCDEF"

func newCertTestServer(t *testing.T) (*httptest.Server, auth.Provider) {
	provider, err := auth.New(testNewCertAuthKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := &config.Signing{
		Profiles: map[string]*config.SigningProfile{
			"authed": {
				Usage:         []string{"signing", "key encipherment", "server auth"},
				Expiry:        time.Hour,
				Provider:      provider,
				NameWhitelist: regexp.MustCompile(`^(.*\.)?example\.com$`),
			},
		},
		Default: &config.SigningProfile{
			Usage:  []string{"signing", "key encipherment", "server auth"},
			Expiry: time.Hour,
		},
	}
	s, err := local.NewSignerFromFile(testCaFile, testCaKeyFile, policy)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewCertGeneratorHandlerFromSigner(CSRValidate, s))
	t.Cleanup(ts.Close)
	return ts, provider
}

func newCertRequest(t *testing.T, cn, profile string) []byte {
	req := map[string]interface{}{
		"request": &csr.CertificateRequest{
			CN:         cn,
			Hosts:      []string{cn},
			KeyRequest: csr.NewKeyRequest(),
		},
		"profile": profile,
	}
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func authenticate(t *testing.T, provider auth.Provider, req []byte) []byte {
	token, err := provider.Token(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(&auth.AuthenticatedRequest{Token: token, Request: req})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func postNewCert(t *testing.T, url string, body []byte) (int, map[string]interface{}) {
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func TestNewCertRejectsUnauthenticatedRequests(t *testing.T) {
	ts, _ := newCertTestServer(t)

	for _, profile := range []string{"", "authed"} {
		status, out := postNewCert(t, ts.URL, newCertRequest(t, "attacker.example.com", profile))
		if status == http.StatusOK || out["success"] == true {
			t.Fatalf("profile %q: unauthenticated newcert request was signed: %v", profile, out)
		}
	}
}

func TestNewCertRejectsInvalidToken(t *testing.T) {
	ts, _ := newCertTestServer(t)

	wrong, err := auth.New("FEDCBA9876543210FEDCBA9876543210", nil)
	if err != nil {
		t.Fatal(err)
	}
	body := authenticate(t, wrong, newCertRequest(t, "www.example.com", "authed"))
	status, out := postNewCert(t, ts.URL, body)
	if status == http.StatusOK || out["success"] == true {
		t.Fatalf("newcert request with invalid token was signed: %v", out)
	}
}

func TestNewCertRejectsAuthenticatedRequestForProfileWithoutAuth(t *testing.T) {
	ts, provider := newCertTestServer(t)

	body := authenticate(t, provider, newCertRequest(t, "www.example.com", ""))
	status, out := postNewCert(t, ts.URL, body)
	if status == http.StatusOK || out["success"] == true {
		t.Fatalf("newcert request for a profile without auth_key was signed: %v", out)
	}
}

func TestNewCertEnforcesNameWhitelist(t *testing.T) {
	ts, provider := newCertTestServer(t)

	body := authenticate(t, provider, newCertRequest(t, "www.attacker.test", "authed"))
	status, out := postNewCert(t, ts.URL, body)
	if status == http.StatusOK || out["success"] == true {
		t.Fatalf("newcert request outside the profile name whitelist was signed: %v", out)
	}
}

func TestNewCertSignsAuthenticatedRequest(t *testing.T) {
	ts, provider := newCertTestServer(t)

	body := authenticate(t, provider, newCertRequest(t, "www.example.com", "authed"))
	status, out := postNewCert(t, ts.URL, body)
	if status != http.StatusOK || out["success"] != true {
		t.Fatalf("authenticated newcert request failed: %d %v", status, out)
	}
	result, _ := out["result"].(map[string]interface{})
	if cert, _ := result["certificate"].(string); cert == "" {
		t.Fatalf("no certificate returned: %v", out)
	}
}

func TestNewCertRejectsRequestWithoutIdentity(t *testing.T) {
	ts, provider := newCertTestServer(t)

	req, err := json.Marshal(map[string]interface{}{
		"request": &csr.CertificateRequest{
			CN:         "  ",
			Hosts:      []string{"", " "},
			KeyRequest: csr.NewKeyRequest(),
		},
		"profile": "authed",
	})
	if err != nil {
		t.Fatal(err)
	}
	status, out := postNewCert(t, ts.URL, authenticate(t, provider, req))
	if status != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out["errors"]), "request must specify a CN or at least one host") {
		t.Fatalf("newcert request without a CN or host was not rejected by the identity check: %d %v", status, out)
	}
}
