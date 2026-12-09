package ntlm

// rc4Stream implements the stateful RC4 keystream cipher required by NTLMSSP
// session confidentiality and KEY_EXCH signatures ([MS-NLMP] 3.4.3 / 3.4.4.2).
type rc4Stream struct {
	s    [256]byte
	i, j byte
}

func newRC4Stream(key []byte) *rc4Stream {
	var st rc4Stream
	for i := range 256 {
		st.s[i] = byte(i)
	}
	var j byte
	klen := len(key)
	for i := range 256 {
		j += st.s[i] + key[i%klen]
		st.s[i], st.s[j] = st.s[j], st.s[i]
	}
	return &st
}

func (c *rc4Stream) xorKeyStream(dst, src []byte) {
	i, j := c.i, c.j
	for k, v := range src {
		i++
		j += c.s[i]
		c.s[i], c.s[j] = c.s[j], c.s[i]
		dst[k] = v ^ c.s[c.s[i]+c.s[j]]
	}
	c.i, c.j = i, j
}

func rc4Oneshot(key, src []byte) []byte {
	dst := make([]byte, len(src))
	newRC4Stream(key).xorKeyStream(dst, src)
	return dst
}
