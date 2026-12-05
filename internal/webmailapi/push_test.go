package webmailapi

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"testing"

	"hermex/internal/directory"
)

// TestVapidKeysStableAndValid proves the VAPID keypair derived from the secret is
// stable (the same secret yields the same keys, so it survives restarts with no
// storage and matches across instances), well-formed (a 65-byte uncompressed P-256
// public point and a 32-byte private scalar, as the web-push library expects), and
// secret-bound (a different secret yields a different key).
func TestVapidKeysStableAndValid(t *testing.T) {
	pub1, priv1, err := vapidKeys([]byte("secret-one"))
	mustNoErr(t, "derive keys", err)
	pub2, priv2, err := vapidKeys([]byte("secret-one"))
	mustNoErr(t, "derive keys again", err)
	if pub1 != pub2 || priv1 != priv2 {
		t.Fatal("vapidKeys is not stable for the same secret; a restart would invalidate every subscription")
	}

	pubBytes, err := base64.RawURLEncoding.DecodeString(pub1)
	mustNoErr(t, "decode public key", err)
	if len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		t.Fatalf("public key is not a 65-byte uncompressed P-256 point: %d bytes starting %#x", len(pubBytes), pubBytes[0])
	}
	privBytes, err := base64.RawURLEncoding.DecodeString(priv1)
	mustNoErr(t, "decode private key", err)
	wantEq(t, "private key length (a P-256 scalar)", len(privBytes), 32)
	// RFC 8292: the push service verifies the JWT with the public key, so it must
	// be the point of this private scalar, or every push is refused.
	key, err := ecdh.P256().NewPrivateKey(privBytes)
	mustNoErr(t, "private key is a valid P-256 scalar", err)
	if !bytes.Equal(key.PublicKey().Bytes(), pubBytes) {
		t.Fatal("the public key is not the point of the private key")
	}

	pubOther, privOther, err := vapidKeys([]byte("secret-two"))
	mustNoErr(t, "derive second key pair", err)
	if privOther == priv1 {
		t.Fatal("different secrets produced the same private key")
	}
	if pubOther == pub1 {
		t.Fatal("different secrets produced the same public key")
	}
}

type fakeNodePushStore struct {
	gotNodeID int
}

func (f *fakeNodePushStore) SavePushSubscription(directory.PushSubscription) error { return nil }
func (f *fakeNodePushStore) ListPushSubscriptions(string) ([]directory.PushSubscription, error) {
	return nil, nil
}
func (f *fakeNodePushStore) DeletePushSubscription(string) error { return nil }
func (f *fakeNodePushStore) PushSubscriberEmails() ([]string, error) {
	return []string{"global@example.com"}, nil
}
func (f *fakeNodePushStore) PushSubscriberEmailsByHomeserver(nodeID int) ([]string, error) {
	f.gotNodeID = nodeID
	return []string{"node2@example.com"}, nil
}

func TestPushPollUsesNodeScopedSubscribers(t *testing.T) {
	srv := &Server{}
	srv.SetNodeID(2)
	store := &fakeNodePushStore{}
	got, err := srv.subscriberEmailsForNode(store)
	mustNoErr(t, "subscriberEmailsForNode", err)
	wantEq(t, "queried nodeID", store.gotNodeID, 2)
	if len(got) != 1 || got[0] != "node2@example.com" {
		t.Fatalf("subscriberEmailsForNode = %v, want [node2@example.com]", got)
	}
}
