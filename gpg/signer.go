package gpg

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
)

// allowedSignatureHashes are the hashes a signature must use to be accepted: the SHA-2 family
// that the sign endpoint offers. Signatures over MD5, SHA-1 or RIPEMD-160 are refused, as
// collisions make them forgeable.
var allowedSignatureHashes = []crypto.Hash{crypto.SHA224, crypto.SHA256, crypto.SHA384, crypto.SHA512}

// readArmoredEntity reads the first key of an ASCII-armored key block. A well-formed block that
// holds no key is an error, not an empty result.
func readArmoredEntity(armored string) (*openpgp.Entity, error) {
	el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil {
		return nil, err
	}
	if len(el) == 0 {
		return nil, errors.New("no key found in the key block")
	}
	return el[0], nil
}

// checkSignedBy returns an error unless the message carries a valid signature made by a key of
// the signer entity with an allowed hash. The message's UnverifiedBody must have been read to
// its end before, as the signature is only checked then.
func checkSignedBy(md *openpgp.MessageDetails, signer *openpgp.Entity) error {
	if !md.IsSigned || md.SignedBy == nil || md.Signature == nil {
		return errors.New("the message is not signed by a known key")
	}
	if md.SignatureError != nil {
		return md.SignatureError
	}
	// The keyring the message was read with holds the stored key too, so a valid signature alone
	// doesn't say who made it: it must come from the signer.
	if md.SignedBy.Entity == nil || !bytes.Equal(md.SignedBy.Entity.PrimaryKey.Fingerprint, signer.PrimaryKey.Fingerprint) {
		return errors.New("the message is not signed by the signer key")
	}
	if !slices.Contains(allowedSignatureHashes, md.Signature.Hash) {
		return fmt.Errorf("the signature uses the hash %s, which is not accepted", md.Signature.Hash)
	}
	return nil
}
