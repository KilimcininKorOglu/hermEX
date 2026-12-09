package nspi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"maps"
	"math/big"
	"strings"
	"testing"
	"time"

	"hermex/internal/directory"
	"hermex/internal/ext"
	"hermex/internal/mapi"
	"hermex/internal/objectstore"
)

type modPropsTestGAL struct {
	entries []directory.GALEntry
	props   map[string]map[uint32]string
}

func (g *modPropsTestGAL) SearchGAL(caller, query string, limit int, hide uint32) ([]directory.GALEntry, error) {
	var out []directory.GALEntry
	q := strings.ToLower(strings.TrimSpace(query))
	for i := range g.entries {
		e := g.entries[i]
		if e.HiddenFrom&hide != 0 {
			continue
		}
		if q == "" || strings.Contains(strings.ToLower(e.Address), q) || strings.Contains(strings.ToLower(e.DisplayName), q) {
			out = append(out, e)
		}
	}
	return out, nil
}

func (g *modPropsTestGAL) GetUserProperties(username string) (map[uint32]string, error) {
	key := strings.ToLower(username)
	cp := make(map[uint32]string, len(g.props[key]))
	maps.Copy(cp, g.props[key])
	return cp, nil
}

func (g *modPropsTestGAL) SetUserProperties(username string, props map[uint32]string) (bool, error) {
	key := strings.ToLower(username)
	if g.props[key] == nil {
		g.props[key] = map[uint32]string{}
	}
	for k, v := range props {
		if v == "" {
			delete(g.props[key], k)
		} else {
			g.props[key][k] = v
		}
	}
	return true, nil
}

func testSelfSignedCertDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "alice@hermex.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func setupModPropsTestServer(t *testing.T) (*Server, *modPropsTestGAL, uint32, uint32) {
	t.Helper()
	aliceStore := t.TempDir()
	st, err := objectstore.Open(aliceStore)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	gal := &modPropsTestGAL{
		entries: []directory.GALEntry{
			{DisplayName: "Alice", Address: "alice@hermex.test", DisplayType: mapi.DisplayTypeMailUser, StorePath: aliceStore},
			{DisplayName: "Bob", Address: "bob@hermex.test", DisplayType: mapi.DisplayTypeMailUser},
			{DisplayName: "Team", Address: "team@hermex.test", DisplayType: mapi.DisplayTypeDistList, Owner: "alice@hermex.test", ListType: 0},
			{DisplayName: "Computed", Address: "all@hermex.test", DisplayType: mapi.DisplayTypeDistList, Owner: "alice@hermex.test", ListType: 2},
		},
		props: map[string]map[uint32]string{},
	}
	srv := NewServer(gal, mapi.GUID{Data1: 7})
	snap := srv.snapshot("alice@hermex.test")
	aliceU := mustGALUserByAddr(t, snap, "alice@hermex.test")
	teamU := mustGALUserByAddr(t, snap, "team@hermex.test")
	return srv, gal, aliceU.mid, teamU.mid
}

func buildModPropsHTTP(mid uint32, removeTags []mapi.PropTag, setVals mapi.PropertyValues) []byte {
	p := ext.NewPush(abkFlags)
	p.Uint32(0) // Reserved
	p.Uint8(1)  // HasState
	pushStat(p, stat{curRec: mid, codePage: 1252})
	p.Uint8(1) // HasPropsToRemove
	if err := p.PropTagsLong(removeTags); err != nil {
		panic(err)
	}
	p.Uint8(1) // HasPropertyValues
	if err := p.PropertyValuesLong(setVals); err != nil {
		panic(err)
	}
	p.Uint32(0) // AuxiliaryBufferSize
	return p.Bytes()
}

func decodeModPropsHTTP(t *testing.T, resp []byte) uint32 {
	t.Helper()
	p := ext.NewPull(resp, abkFlags)
	status, err := p.Uint32()
	if err != nil || status != 0 {
		t.Fatalf("ModProps HTTP status=%#x err=%v", status, err)
	}
	code, err := p.Uint32()
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func buildModPropsRPC(mid uint32, removeTags []mapi.PropTag, row mapi.PropertyValues) []byte {
	p := inHandle()
	p.Uint32(0) // Reserved
	pushStatNDR(p, stat{curRec: mid, codePage: 1252})
	p.UniquePtr(true)
	pushProptagsNDR(p, removeTags)
	if err := pushPropertyRowNDR(p, rowTags(row), row); err != nil {
		panic(err)
	}
	return p.Bytes()
}

func TestModPropsUserProfileAndX509Cert(t *testing.T) {
	srv, gal, aliceMID, teamMID := setupModPropsTestServer(t)
	cert := testSelfSignedCertDER(t)

	// MAPI/HTTP: update own PrTitle + PrUserX509Certificate.
	body := buildModPropsHTTP(aliceMID, nil, mapi.PropertyValues{
		{Tag: mapi.PrTitle, Value: "Staff Engineer"},
		{Tag: mapi.PrUserX509Certificate, Value: [][]byte{cert}},
	})
	if code := decodeModPropsHTTP(t, srv.ModProps(body, "alice@hermex.test")); code != ecSuccess {
		t.Fatalf("MAPI/HTTP ModProps = %#x, want ecSuccess", code)
	}
	if gal.props["alice@hermex.test"][uint32(mapi.PrTitle)] != "Staff Engineer" {
		t.Fatalf("PrTitle not written: %v", gal.props["alice@hermex.test"])
	}

	// Verify GetProps serves both PrEmsAbX509Cert and PrUserX509Certificate.
	res, row := decodeGetProps(t, srv.GetProps(buildGetProps(stat{curRec: aliceMID, codePage: 1252},
		[]mapi.PropTag{mapi.PrUserX509Certificate, mapi.PrEmsAbX509Cert}), "alice@hermex.test"))
	if res != ecSuccess {
		t.Fatalf("GetProps = %#x", res)
	}
	assertRowCertEquals(t, row, mapi.PrUserX509Certificate, cert)
	assertRowCertEquals(t, row, mapi.PrEmsAbX509Cert, cert)

	// RPC/HTTP: update distlist PrDisplayName (owner) and clear user cert via pPropTags.
	rpcDL := buildModPropsRPC(teamMID, nil, mapi.PropertyValues{{Tag: mapi.PrDisplayName, Value: "Core Team"}})
	if out, fault := srv.DispatchRPC(opNspiModProps, rpcDL, "alice@hermex.test"); fault != 0 || tailResult(out) != ecSuccess {
		t.Fatalf("RPC distlist ModProps = (fault=%#x, res=%#x)", fault, tailResult(out))
	}
	rpcDel := buildModPropsRPC(aliceMID, []mapi.PropTag{mapi.PrUserX509Certificate}, nil)
	if out, fault := srv.DispatchRPC(opNspiModProps, rpcDel, "alice@hermex.test"); fault != 0 || tailResult(out) != ecSuccess {
		t.Fatalf("RPC delete cert ModProps = (fault=%#x, res=%#x)", fault, tailResult(out))
	}
	resAfter, rowAfter := decodeGetProps(t, srv.GetProps(buildGetProps(stat{curRec: aliceMID, codePage: 1252},
		[]mapi.PropTag{mapi.PrUserX509Certificate}), "alice@hermex.test"))
	if resAfter != ecWarnWithErrors || len(rowAfter) != 1 {
		t.Fatalf("expected ecWarnWithErrors after cert delete, got %#x (len=%d)", resAfter, len(rowAfter))
	}
}

func assertRowCertEquals(t *testing.T, row mapi.PropertyValues, tag mapi.PropTag, want []byte) {
	t.Helper()
	val, ok := row.Get(tag)
	if !ok {
		t.Fatalf("missing tag %#x", uint32(tag))
	}
	list, ok := val.([][]byte)
	if !ok || len(list) != 1 || !bytes.Equal(list[0], want) {
		t.Fatalf("tag %#x cert mismatch", uint32(tag))
	}
}

func TestModPropsAccessControlAndAtomicity(t *testing.T) {
	srv, gal, aliceMID, teamMID := setupModPropsTestServer(t)
	snap := srv.snapshot("alice@hermex.test")
	compU := mustGALUserByAddr(t, snap, "all@hermex.test")

	// Cross-user attempt refused.
	crossBody := buildModPropsHTTP(aliceMID, nil, mapi.PropertyValues{{Tag: mapi.PrTitle, Value: "Hacked"}})
	if code := decodeModPropsHTTP(t, srv.ModProps(crossBody, "bob@hermex.test")); code != ecAccessDenied {
		t.Fatalf("cross-user ModProps = %#x, want ecAccessDenied", code)
	}

	// Computed distlist rejected as invalid object.
	compBody := buildModPropsHTTP(compU.mid, nil, mapi.PropertyValues{{Tag: mapi.PrDisplayName, Value: "Nope"}})
	if code := decodeModPropsHTTP(t, srv.ModProps(compBody, "alice@hermex.test")); code != ecInvalidObject {
		t.Fatalf("computed distlist ModProps = %#x, want ecInvalidObject", code)
	}

	// Non-owner cannot rename explicit distlist, and distlist rejects non-display tags.
	dlNonOwner := buildModPropsHTTP(teamMID, nil, mapi.PropertyValues{{Tag: mapi.PrDisplayName, Value: "Stolen"}})
	if code := decodeModPropsHTTP(t, srv.ModProps(dlNonOwner, "bob@hermex.test")); code != ecAccessDenied {
		t.Fatalf("non-owner DL = %#x, want ecAccessDenied", code)
	}
	dlBadTag := buildModPropsHTTP(teamMID, nil, mapi.PropertyValues{{Tag: mapi.PrTitle, Value: "Invalid"}})
	if code := decodeModPropsHTTP(t, srv.ModProps(dlBadTag, "alice@hermex.test")); code != ecAccessDenied {
		t.Fatalf("distlist PrTitle = %#x, want ecAccessDenied", code)
	}

	// Invalid DER cert aborts atomically before writing PrDepartmentName.
	badAtomic := buildModPropsHTTP(aliceMID, nil, mapi.PropertyValues{
		{Tag: mapi.PrDepartmentName, Value: "AtomicDept"},
		{Tag: mapi.PrUserX509Certificate, Value: [][]byte{[]byte("not-a-der-cert")}},
	})
	if code := decodeModPropsHTTP(t, srv.ModProps(badAtomic, "alice@hermex.test")); code != ecInvalidParam {
		t.Fatalf("bad DER ModProps = %#x, want ecInvalidParam", code)
	}
	if gal.props["alice@hermex.test"][uint32(mapi.PrDepartmentName)] != "" {
		t.Fatalf("atomic failure wrote PrDepartmentName")
	}
}
