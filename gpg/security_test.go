package gpg

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"io"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/openbao/openbao/sdk/v2/logical"
)

// testEntity is a key made for a test, with its armored private and public key blocks.
type testEntity struct {
	entity     *openpgp.Entity
	privateKey string
	publicKey  string
}

func newTestEntity(t *testing.T, name string) testEntity {
	t.Helper()
	entity, err := openpgp.NewEntity(name, "", "test@example.com", &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}

	var private, public bytes.Buffer
	w, err := armor.Encode(&private, openpgp.PrivateKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = entity.SerializePrivate(w, nil); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	w, err = armor.Encode(&public, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = entity.Serialize(w); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}

	return testEntity{entity: entity, privateKey: private.String(), publicKey: public.String()}
}

// encryptTo returns an armored message for the recipient, signed by signer unless it is nil.
func encryptTo(t *testing.T, recipient, signer *openpgp.Entity) string {
	t.Helper()
	var out bytes.Buffer
	a, err := armor.Encode(&out, "PGP MESSAGE", nil)
	if err != nil {
		t.Fatal(err)
	}
	w, err := openpgp.Encrypt(a, []*openpgp.Entity{recipient}, signer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(w, "Alpacas"); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if err = a.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// emptyKeyBlock returns a well-formed armor block that holds no key at all.
func emptyKeyBlock(t *testing.T, blockType string) string {
	t.Helper()
	var out bytes.Buffer
	w, err := armor.Encode(&out, blockType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// importTestKey stores the key as "test".
func importTestKey(t *testing.T, b logical.Backend, storage logical.Storage, key testEntity) {
	const name = "test"
	t.Helper()
	resp, err := b.HandleRequest(context.Background(), &logical.Request{
		Storage:   storage,
		Operation: logical.UpdateOperation,
		Path:      "keys/" + name,
		Data: map[string]interface{}{
			"generate": false,
			"key":      key.privateKey,
		},
	})
	if err != nil || resp.IsError() {
		t.Fatalf("importing %s: %v %#v", name, err, resp)
	}
}

func request(b logical.Backend, storage logical.Storage, path string, data map[string]interface{}) (*logical.Response, error) {
	return b.HandleRequest(context.Background(), &logical.Request{
		Storage:   storage,
		Operation: logical.UpdateOperation,
		Path:      path,
		Data:      data,
	})
}

// TestGPG_SignerKeyBindsTheSigner checks that decrypt and show-session-key accept a message for a
// signer key only when that signer signed it, and not when the stored key or nobody did.
func TestGPG_SignerKeyBindsTheSigner(t *testing.T) {
	storage := &logical.InmemStorage{}
	b := Backend()

	stored := newTestEntity(t, "Stored")
	signer := newTestEntity(t, "Signer")
	importTestKey(t, b, storage, stored)

	signedBySigner := encryptTo(t, stored.entity, signer.entity)
	signedByStored := encryptTo(t, stored.entity, stored.entity)
	unsigned := encryptTo(t, stored.entity, nil)

	for _, path := range []string{"decrypt/test", "show-session-key/test"} {
		accepted := func(ciphertext, signerKey string) bool {
			t.Helper()
			resp, err := request(b, storage, path, map[string]interface{}{
				"ciphertext": ciphertext,
				"format":     "ascii-armor",
				"signer_key": signerKey,
			})
			return err == nil && resp != nil && !resp.IsError()
		}

		if !accepted(signedBySigner, signer.publicKey) {
			t.Errorf("%s: a message signed by the signer key was refused", path)
		}
		if !accepted(signedByStored, stored.publicKey) {
			t.Errorf("%s: a message signed by the stored key was refused with the stored key as signer key", path)
		}
		if accepted(signedByStored, signer.publicKey) {
			t.Errorf("%s: a message signed by the stored key was accepted for another signer key", path)
		}
		if accepted(unsigned, signer.publicKey) {
			t.Errorf("%s: an unsigned message was accepted with a signer key", path)
		}
	}

	// The signature check must not change the session key that is given out.
	sessionKey := func(signerKey string) interface{} {
		resp, err := request(b, storage, "show-session-key/test", map[string]interface{}{
			"ciphertext": signedBySigner,
			"format":     "ascii-armor",
			"signer_key": signerKey,
		})
		if err != nil || resp.IsError() {
			t.Fatalf("show-session-key: %v %#v", err, resp)
		}
		return resp.Data["session_key"]
	}
	if with, without := sessionKey(signer.publicKey), sessionKey(""); with != without {
		t.Errorf("session key with signer key %v differs from the one without %v", with, without)
	}
}

// TestGPG_EmptyKeyBlock checks that an armor block without any key is refused rather than
// crashing the plugin.
func TestGPG_EmptyKeyBlock(t *testing.T) {
	storage := &logical.InmemStorage{}
	b := Backend()

	stored := newTestEntity(t, "Stored")
	importTestKey(t, b, storage, stored)
	ciphertext := encryptTo(t, stored.entity, stored.entity)
	emptyPublic := emptyKeyBlock(t, openpgp.PublicKeyType)

	for path, data := range map[string]map[string]interface{}{
		"keys/empty": {
			"generate": false,
			"key":      emptyKeyBlock(t, openpgp.PrivateKeyType),
		},
		"decrypt/test": {
			"ciphertext": ciphertext,
			"format":     "ascii-armor",
			"signer_key": emptyPublic,
		},
		"show-session-key/test": {
			"ciphertext": ciphertext,
			"format":     "ascii-armor",
			"signer_key": emptyPublic,
		},
	} {
		resp, _ := request(b, storage, path, data)
		if !resp.IsError() {
			t.Errorf("%s: an empty key block was accepted", path)
		}
	}
}

// TestGPG_ShowSessionKeyForSignerKeyID checks that a message encrypted to the signer key, whose
// private part the plugin doesn't hold, is refused rather than crashing the plugin.
func TestGPG_ShowSessionKeyForSignerKeyID(t *testing.T) {
	storage := &logical.InmemStorage{}
	b := Backend()

	stored := newTestEntity(t, "Stored")
	signer := newTestEntity(t, "Signer")
	importTestKey(t, b, storage, stored)

	resp, _ := request(b, storage, "show-session-key/test", map[string]interface{}{
		"ciphertext": encryptTo(t, signer.entity, signer.entity),
		"format":     "ascii-armor",
		"signer_key": signer.publicKey,
	})
	if !resp.IsError() {
		t.Error("the session key of a message for the signer key was given out")
	}
}

func TestGPG_CreateErrorGeneratedKeyTooLargeKeyBits(t *testing.T) {
	storage := &logical.InmemStorage{}
	b := Backend()

	resp, err := request(b, storage, "keys/test", map[string]interface{}{
		"real_name": "Vault GPG test",
		"key_bits":  maxKeyBits + 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.IsError() {
		t.Fatal("Key creation has been accepted but should have been denied due to too large key size")
	}
}

// signWith returns an armored detached binary signature of data by the entity over the hash. It
// is made by hand, as the library refuses to sign over SHA-1.
func signWith(t *testing.T, entity *openpgp.Entity, data []byte, hash crypto.Hash) string {
	t.Helper()
	noSaltNotation := false // the salt notation has no length defined for SHA-1
	config := &packet.Config{DefaultHash: hash, NonDeterministicSignaturesViaNotation: &noSaltNotation}
	sig := &packet.Signature{
		SigType:      packet.SigTypeBinary,
		PubKeyAlgo:   entity.PrivateKey.PubKeyAlgo,
		Hash:         hash,
		CreationTime: config.Now(),
		IssuerKeyId:  &entity.PrivateKey.KeyId,
	}
	h, err := sig.PrepareSign(config)
	if err != nil {
		t.Fatal(err)
	}
	h.Write(data)
	if err = sig.Sign(h, entity.PrivateKey, config); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	w, err := armor.Encode(&out, openpgp.SignatureType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = sig.Serialize(w); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// TestGPG_VerifyRefusesWeakHashes checks that verify doesn't accept a valid signature over SHA-1,
// in any format, while the same signature over SHA-256 passes.
func TestGPG_VerifyRefusesWeakHashes(t *testing.T) {
	storage := &logical.InmemStorage{}
	b := Backend()

	stored := newTestEntity(t, "Stored")
	importTestKey(t, b, storage, stored)
	input := []byte("Alpacas\n")

	verify := func(signature, format string) bool {
		t.Helper()
		data := map[string]interface{}{
			"signature": signature,
			"format":    format,
		}
		if format != "clearsign" {
			data["input"] = base64.StdEncoding.EncodeToString(input)
		}
		resp, err := request(b, storage, "verify/test", data)
		if err != nil || resp.IsError() {
			t.Fatalf("verify: %v %#v", err, resp)
		}
		return resp.Data["valid"].(bool)
	}

	// The text of a cleartext signature, and what its signature covers.
	var clearsigned bytes.Buffer
	w, err := clearsign.Encode(&clearsigned, stored.entity.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(input); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	block, _ := clearsign.Decode(clearsigned.Bytes())
	if block == nil {
		t.Fatal("no cleartext signature")
	}
	text, _, _ := strings.Cut(clearsigned.String(), "-----BEGIN PGP SIGNATURE-----")

	for _, tc := range []struct {
		hash   crypto.Hash
		header string
		valid  bool
	}{
		{crypto.SHA256, "SHA256", true},
		{crypto.SHA1, "SHA1", false},
	} {
		armored := signWith(t, stored.entity, input, tc.hash)
		armorBlock, err := armor.Decode(strings.NewReader(armored))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(armorBlock.Body)
		if err != nil {
			t.Fatal(err)
		}
		document := strings.Replace(text, "Hash: SHA256", "Hash: "+tc.header, 1) +
			signWith(t, stored.entity, block.Bytes, tc.hash)

		for format, signature := range map[string]string{
			"base64":      base64.StdEncoding.EncodeToString(raw),
			"ascii-armor": armored,
			"clearsign":   document,
		} {
			if got := verify(signature, format); got != tc.valid {
				t.Errorf("%s signature over %s: valid is %v, want %v", format, tc.hash, got, tc.valid)
			}
		}
	}
}
