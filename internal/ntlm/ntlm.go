package ntlm

import (
	"crypto/rand"
	"errors"
)

// [MS-NLMP] 2.2.2.5 NegotiateFlags constants.
const (
	FlagUnicode            uint32 = 0x00000001
	FlagOEM                uint32 = 0x00000002
	FlagRequestTarget      uint32 = 0x00000004
	FlagSign               uint32 = 0x00000010
	FlagSeal               uint32 = 0x00000020
	FlagNTLM               uint32 = 0x00000200
	FlagAlwaysSign         uint32 = 0x00008000
	FlagTargetTypeDomain   uint32 = 0x00010000
	FlagTargetTypeServer   uint32 = 0x00020000
	FlagExtendedSessionSec uint32 = 0x00080000
	FlagTargetInfo         uint32 = 0x00800000
	FlagVersion            uint32 = 0x02000000
	Flag128                uint32 = 0x20000000
	FlagKeyExch            uint32 = 0x40000000
	Flag56                 uint32 = 0x80000000
)

const (
	msgTypeNegotiate    uint32 = 1
	msgTypeChallenge    uint32 = 2
	msgTypeAuthenticate uint32 = 3

	avEOL         uint16 = 0x0000
	avNbComputer  uint16 = 0x0001
	avNbDomain    uint16 = 0x0002
	avDNSComputer uint16 = 0x0003
	avDNSDomain   uint16 = 0x0004
	avFlags       uint16 = 0x0006
	avTimestamp   uint16 = 0x0007
	avFlagMIC     uint32 = 0x00000002
	sigVersion1   uint32 = 0x00000001
)

var (
	ntlmSignature = [8]byte{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0}
	defaultVer    = [8]byte{0x06, 0x01, 0xB1, 0x1D, 0x00, 0x00, 0x00, 0x0F}

	ErrBadMessage       = errors.New("ntlm: malformed message")
	ErrAuthFailed       = errors.New("ntlm: authentication failed")
	ErrBadSignature     = errors.New("ntlm: invalid signature or sequence")
	ErrUnsupportedFlags = errors.New("ntlm: unsupported negotiate flags")
)

// ServerContext holds per-connection NTLMv2 handshake and RPC session keys.
type ServerContext struct {
	state        int
	flags        uint32
	challenge    [8]byte
	negotiate    []byte
	challengeMsg []byte
	targetInfo   []byte
	domain       string
	username     string
	sessionKey   [16]byte
	clientSign   [16]byte
	serverSign   [16]byte
	clientSeal   *rc4Stream
	serverSeal   *rc4Stream
	clientSeq    uint32
	serverSeq    uint32
}

// Authenticated reports whether the 3-leg NTLM handshake succeeded.
func (c *ServerContext) Authenticated() bool { return c.state == 2 }

// Flags returns the negotiated NTLM capability flags.
func (c *ServerContext) Flags() uint32 { return c.flags }

// Username returns the authenticated NTLM user string.
func (c *ServerContext) Username() string { return c.username }

// Domain returns the NTLM domain string presented in AUTHENTICATE_MESSAGE.
func (c *ServerContext) Domain() string { return c.domain }

// Negotiate consumes Type 1 (NEGOTIATE_MESSAGE) and emits Type 2 (CHALLENGE_MESSAGE).
func (c *ServerContext) Negotiate(type1 []byte, targetName, dnsDomain, dnsComputer string) ([]byte, error) {
	if c.state != 0 {
		return nil, ErrBadMessage
	}
	clientFlags, err := parseNegotiate(type1)
	if err != nil {
		return nil, err
	}
	if n, err := rand.Read(c.challenge[:]); err != nil || n != len(c.challenge) {
		if err != nil {
			return nil, err
		}
		return nil, ErrBadMessage
	}
	c.flags = selectChallengeFlags(clientFlags)
	if c.flags&(FlagExtendedSessionSec|FlagNTLM) != (FlagExtendedSessionSec | FlagNTLM) {
		return nil, ErrUnsupportedFlags
	}
	c.negotiate = append([]byte(nil), type1...)
	c.targetInfo = buildTargetInfo(targetName, dnsDomain, dnsComputer, windowsTimestampNow())
	c.challengeMsg = buildChallengeMessage(c.flags, c.challenge, targetName, c.targetInfo)
	c.state = 1
	return append([]byte(nil), c.challengeMsg...), nil
}

// Authenticate validates Type 3 (AUTHENTICATE_MESSAGE) against candidate NT hashes.
func (c *ServerContext) Authenticate(type3 []byte, lookup func(user, domain string) ([][16]byte, error)) (string, error) {
	if c.state != 1 {
		return "", ErrBadMessage
	}
	auth, sessionKey, err := c.deriveAuthenticateKey(type3, lookup)
	if err != nil {
		return "", err
	}
	if err := verifyType3MIC(c.negotiate, c.challengeMsg, type3, auth, sessionKey); err != nil {
		return "", err
	}
	c.initSessionCrypto(auth.user, auth.domain, sessionKey)
	return c.username, nil
}

func (c *ServerContext) deriveAuthenticateKey(type3 []byte, lookup func(user, domain string) ([][16]byte, error)) (authenticateFields, [16]byte, error) {
	auth, err := parseAuthenticate(type3)
	if err != nil {
		return authenticateFields{}, [16]byte{}, err
	}
	if auth.flags != 0 {
		c.flags &= auth.flags | FlagTargetTypeServer | FlagTargetInfo
	}
	if len(auth.ntResp) < 44 || auth.user == "" {
		return authenticateFields{}, [16]byte{}, ErrAuthFailed
	}
	hashes, err := lookup(auth.user, auth.domain)
	if err != nil || len(hashes) == 0 {
		return authenticateFields{}, [16]byte{}, ErrAuthFailed
	}
	baseKey, ok := matchNTLMv2Hashes(hashes, auth.user, auth.domain, c.challenge, auth.ntResp)
	if !ok {
		return authenticateFields{}, [16]byte{}, ErrAuthFailed
	}
	sessionKey, ok := deriveExportedKey(c.flags, baseKey, auth.encSessKey)
	if !ok {
		return authenticateFields{}, [16]byte{}, ErrAuthFailed
	}
	return auth, sessionKey, nil
}

func (c *ServerContext) initSessionCrypto(user, domain string, sessionKey [16]byte) {
	c.username = user
	c.domain = domain
	c.sessionKey = sessionKey
	c.clientSign = deriveSubKey(sessionKey, "session key to client-to-server signing key magic constant\x00")
	c.serverSign = deriveSubKey(sessionKey, "session key to server-to-client signing key magic constant\x00")
	cSealKey := sealSubKey(sessionKey, "session key to client-to-server sealing key magic constant\x00", c.flags)
	sSealKey := sealSubKey(sessionKey, "session key to server-to-client sealing key magic constant\x00", c.flags)
	c.clientSeal = newRC4Stream(cSealKey)
	c.serverSeal = newRC4Stream(sSealKey)
	c.state = 2
}

// SealAndSign seals plainBody in place (only when sealBody is true) and produces
// the 16-byte server-to-client NTLMSSP_MESSAGE_SIGNATURE over signInput.
func (c *ServerContext) SealAndSign(plainBody []byte, signChunks [][]byte, sealBody bool) ([]byte, []byte, error) {
	if c.state != 2 {
		return nil, nil, ErrAuthFailed
	}
	outBody := append([]byte(nil), plainBody...)
	if sealBody {
		c.serverSeal.xorKeyStream(outBody, plainBody)
	}
	sig := makeSignature(c.flags, c.serverSign, c.serverSeal, c.serverSeq, signChunks)
	c.serverSeq++
	return outBody, sig, nil
}

// UnsealAndVerify decrypts body (when sealed is true) and verifies the client's
// 16-byte NTLMSSP_MESSAGE_SIGNATURE against buildSignChunks(plaintextBody).
func (c *ServerContext) UnsealAndVerify(body, sig []byte, sealed bool, buildSignChunks func(plainBody []byte) [][]byte) ([]byte, error) {
	if c.state != 2 {
		return nil, ErrAuthFailed
	}
	plain := append([]byte(nil), body...)
	if sealed {
		c.clientSeal.xorKeyStream(plain, body)
	}
	if err := verifySignature(c.flags, c.clientSign, c.clientSeal, c.clientSeq, buildSignChunks(plain), sig); err != nil {
		return nil, err
	}
	c.clientSeq++
	return plain, nil
}
