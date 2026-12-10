package admin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"testing"
	"time"

	"hermex/internal/directory"
)

func testBIMIRootPEM(t *testing.T, cn string, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoErr(t, err, "generate key")
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	mustNoErr(t, err, "create cert")
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestBIMIRootCARESTAndAuthz(t *testing.T) {
	caPEM := testBIMIRootPEM(t, "MVA Root", true)
	leafPEM := testBIMIRootPEM(t, "Leaf", false)

	// Domain admin cannot manage system BIMI root CAs.
	domDir := &fakeDir{authOK: true, uid: 2, roles: []directory.AdminRole{{Role: directory.AdminDomain, ScopeID: 1}}}
	domTS := adminServer(t, domDir)
	domSess, domCSRF := loginCookies(t, domTS)
	wantStatus(t, authedGET(t, domTS, "/admin/bimi-roots", domSess), http.StatusForbidden, "domain admin GET bimi-roots")
	wantStatus(t, authedReq(t, domTS, "POST", "/admin/bimi-roots", domSess, domCSRF, `{}`), http.StatusForbidden, "domain admin POST bimi-roots")

	// Read-only system admin can list, cannot add/delete.
	roDir := &fakeDir{authOK: true, uid: 3, perms: []directory.Permission{{Name: directory.PermSystemAdminRO}}}
	roTS := adminServer(t, roDir)
	roSess, roCSRF := loginCookies(t, roTS)
	wantStatus(t, authedGET(t, roTS, "/admin/bimi-roots", roSess), http.StatusOK, "system RO GET bimi-roots")
	wantStatus(t, authedReq(t, roTS, "POST", "/admin/bimi-roots", roSess, roCSRF, `{}`), http.StatusForbidden, "system RO POST bimi-roots")

	// Full system admin can create, list, reject invalid cert, and delete.
	sysDir := systemAdminDir()
	sysTS := adminServer(t, sysDir)
	sysSess, sysCSRF := loginCookies(t, sysTS)

	badBody, err := json.Marshal(map[string]string{"label": "Bad", "cert_pem": leafPEM})
	mustNoErr(t, err, "marshal bad")
	wantStatus(t, authedReq(t, sysTS, "POST", "/admin/bimi-roots", sysSess, sysCSRF, string(badBody)), http.StatusBadRequest, "reject non-CA BIMI root")

	goodBody, err := json.Marshal(map[string]string{"label": "Entrust VMC", "cert_pem": caPEM})
	mustNoErr(t, err, "marshal good")
	createdResp := authedReq(t, sysTS, "POST", "/admin/bimi-roots", sysSess, sysCSRF, string(goodBody))
	createdJSON := wantBody(t, createdResp, http.StatusCreated, "create BIMI root")
	var created directory.BIMIRootCA
	mustNoErr(t, json.Unmarshal([]byte(createdJSON), &created), "decode created BIMI root")
	if created.ID <= 0 || len(created.FingerprintSHA256) != 64 {
		t.Fatalf("unexpected BIMI root record: %+v", created)
	}

	listedBody := wantBody(t, authedGET(t, sysTS, "/admin/bimi-roots", sysSess), http.StatusOK, "list BIMI roots")
	wantContains(t, listedBody, created.FingerprintSHA256, "listed fingerprint")

	delPath := fmt.Sprintf("/admin/bimi-roots/%d", created.ID)
	wantStatus(t, authedReq(t, sysTS, "DELETE", delPath, sysSess, sysCSRF, ""), http.StatusNoContent, "delete BIMI root")
	if len(sysDir.bimiRoots) != 0 {
		t.Fatalf("expected empty bimiRoots after delete, got %d", len(sysDir.bimiRoots))
	}
}

func TestBIMIRootCAUIFlow(t *testing.T) {
	caPEM := testBIMIRootPEM(t, "UI MVA Root", true)
	d := systemAdminDir()
	ts := adminServer(t, d)
	session, csrf := loginCookies(t, ts)

	badResp := htmxPOST(t, ts, "/admin/ui/tls/bimi-roots", session, csrf, url.Values{
		"label": {"Invalid"}, "cert_pem": {"not-a-cert"},
	})
	badBody := wantBody(t, badResp, http.StatusOK, "UI invalid PEM")
	wantContains(t, badBody, "rejected", "UI shows invalid PEM notice")
	if len(d.bimiRoots) != 0 {
		t.Fatal("invalid UI BIMI root must not be saved")
	}

	addResp := htmxPOST(t, ts, "/admin/ui/tls/bimi-roots", session, csrf, url.Values{
		"label": {"DigiCert VMC"}, "cert_pem": {caPEM},
	})
	addBody := wantBody(t, addResp, http.StatusOK, "UI add BIMI root")
	wantContains(t, addBody, "DigiCert VMC", "UI renders saved BIMI root")
	if len(d.bimiRoots) != 1 {
		t.Fatalf("expected 1 bimiRoot, got %d", len(d.bimiRoots))
	}

	delPath := fmt.Sprintf("/admin/ui/tls/bimi-roots/%d/delete", d.bimiRoots[0].ID)
	delResp := htmxPOST(t, ts, delPath, session, csrf, url.Values{})
	wantStatus(t, delResp, http.StatusOK, "UI delete BIMI root")
	if len(d.bimiRoots) != 0 {
		t.Fatalf("expected 0 bimiRoots after UI delete, got %d", len(d.bimiRoots))
	}
}
