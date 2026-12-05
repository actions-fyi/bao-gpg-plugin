package gpg

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func TestGPG_SignVerify(t *testing.T) {
	var b *backend
	storage := &logical.InmemStorage{}

	b = Backend()

	req := &logical.Request{
		Storage:   storage,
		Operation: logical.UpdateOperation,
		Path:      "keys/test",
		Data: map[string]interface{}{
			"real_name": "Vault GPG test",
			"email":     "vault@example.com",
		},
	}
	req2 := &logical.Request{
		Storage:   storage,
		Operation: logical.UpdateOperation,
		Path:      "keys/test2",
		Data: map[string]interface{}{
			"real_name": "Vault GPG test2",
			"email":     "vault@example.com",
		},
	}
	req3 := &logical.Request{
		Storage:   storage,
		Operation: logical.UpdateOperation,
		Path:      "keys/test3",
		Data: map[string]interface{}{
			"real_name": "Vault GPG test3",
			"email":     "vault@example.com",
		},
	}
	_, err := b.HandleRequest(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.HandleRequest(context.Background(), req2)
	if err != nil {
		t.Fatal(err)
	}
	_, err = b.HandleRequest(context.Background(), req3)
	if err != nil {
		t.Fatal(err)
	}

	signRequest := func(req *logical.Request, keyName string, errExpected bool, postpath string) string {
		req.Path = "sign/" + keyName + postpath
		response, err := b.HandleRequest(context.Background(), req)
		if err != nil && !errExpected {
			t.Fatal(err)
		}
		if response == nil {
			t.Fatal("expected non-nil response")
		}
		if errExpected {
			if !response.IsError() {
				t.Fatalf("expected error response: %#v", *response)
			}
			return ""
		}
		if response.IsError() {
			t.Fatalf("not expected error response: %#v", *response)
		}
		signature, ok := response.Data["signature"]
		if !ok {
			t.Fatalf("no signature found in response data: %#v", response.Data)
		}
		return signature.(string)
	}

	verifyRequest := func(req *logical.Request, keyName string, errExpected, validSignature bool, signature string) {
		req.Path = "verify/" + keyName
		req.Data["signature"] = signature
		response, err := b.HandleRequest(context.Background(), req)
		if err != nil && !errExpected {
			t.Fatalf("error: %v, signature was %v", err, signature)
		}
		if errExpected {
			if response != nil && !response.IsError() {
				t.Fatalf("expected error response: %#v", *response)
			}
			return
		}
		if response == nil {
			t.Fatal("expected non-nil response")
		}
		if response.IsError() {
			t.Fatalf("not expected error response: %#v", *response)
		}
		value, ok := response.Data["valid"]
		if !ok {
			t.Fatalf("no valid key found in response data %#v", response.Data)
		}
		if validSignature && !value.(bool) {
			t.Fatalf("not expected failing signature verification %#v %#v", *req, *response)
		}
		if !validSignature && value.(bool) {
			t.Fatalf("expected failing signature verification %#v %#v", *req, *response)
		}
	}

	req.Data = map[string]interface{}{
		"input": "dGhlIHF1aWNrIGJyb3duIGZveA==",
	}

	// Test defaults
	signature := signRequest(req, "test", false, "")
	verifyRequest(req, "test", false, true, signature)
	verifyRequest(req, "test2", false, false, signature)

	// Test algorithm selection in path
	signature = signRequest(req, "test", false, "/sha2-224")
	verifyRequest(req, "test", false, true, signature)

	// Test algorithm selection in the data
	req.Data["algorithm"] = "sha2-224"
	signature = signRequest(req, "test", false, "")
	verifyRequest(req, "test", false, true, signature)

	req.Data["algorithm"] = "sha2-384"
	signature = signRequest(req, "test", false, "")
	verifyRequest(req, "test", false, true, signature)

	req.Data["algorithm"] = "sha2-512"
	signature = signRequest(req, "test", false, "")
	verifyRequest(req, "test", false, true, signature)

	req.Data["algorithm"] = "notexisting"
	signRequest(req, "test", true, "")
	delete(req.Data, "algorithm")

	// Test format selection
	req.Data["format"] = "ascii-armor"
	signature = signRequest(req, "test", false, "")
	verifyRequest(req, "test", false, true, signature)

	// Test validation format mismatch
	req.Data["format"] = "ascii-armor"
	signature = signRequest(req, "test", false, "")
	req.Data["format"] = "base64"
	verifyRequest(req, "test", false, false, signature)

	// Test bad format
	req.Data["format"] = "notexisting"
	signRequest(req, "test", true, "")
	verifyRequest(req, "test", true, true, signature)
	delete(req.Data, "format")

	// Test non existent key
	signRequest(req, "notfound", true, "")
	verifyRequest(req, "notfound", true, false, signature)

	// Test bad input
	req.Data["input"] = "foobar"
	signRequest(req, "test", true, "")
	verifyRequest(req, "test", true, false, signature)
}

func TestGPG_ClearSignVerify(t *testing.T) {
	storage := &logical.InmemStorage{}
	b := Backend()

	for _, name := range []string{"test", "other"} {
		_, err := b.HandleRequest(context.Background(), &logical.Request{
			Storage:   storage,
			Operation: logical.UpdateOperation,
			Path:      "keys/" + name,
			Data: map[string]interface{}{
				"real_name": "OpenBao GPG test",
				"email":     "bao@example.com",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	keyResponse, err := b.HandleRequest(context.Background(), &logical.Request{
		Storage:   storage,
		Operation: logical.ReadOperation,
		Path:      "keys/test",
	})
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := openpgp.ReadArmoredKeyRing(strings.NewReader(keyResponse.Data["public_key"].(string)))
	if err != nil {
		t.Fatal(err)
	}

	sign := func(input []byte, algorithm string) string {
		t.Helper()
		response, err := b.HandleRequest(context.Background(), &logical.Request{
			Storage:   storage,
			Operation: logical.UpdateOperation,
			Path:      "sign/test",
			Data: map[string]interface{}{
				"input":     base64.StdEncoding.EncodeToString(input),
				"format":    "clearsign",
				"algorithm": algorithm,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if response == nil || response.IsError() {
			t.Fatalf("not expected error response: %#v", response)
		}
		return response.Data["signature"].(string)
	}
	verify := func(keyName, signature string, input []byte) bool {
		t.Helper()
		data := map[string]interface{}{
			"signature": signature,
			"format":    "clearsign",
		}
		if input != nil {
			data["input"] = base64.StdEncoding.EncodeToString(input)
		}
		response, err := b.HandleRequest(context.Background(), &logical.Request{
			Storage:   storage,
			Operation: logical.UpdateOperation,
			Path:      "verify/" + keyName,
			Data:      data,
		})
		if err != nil {
			t.Fatal(err)
		}
		if response == nil || response.IsError() {
			t.Fatalf("not expected error response: %#v", response)
		}
		return response.Data["valid"].(bool)
	}

	// The shape of an apt Release file, with a line that needs dash-escaping.
	release := []byte("Origin: example\nSuite: stable\n- dashed line\nSHA256:\n abc 123 main/binary-amd64/Packages\n")

	for algorithm, header := range map[string]string{
		"sha2-256": "Hash: SHA256",
		"sha2-384": "Hash: SHA384",
		"sha2-512": "Hash: SHA512",
	} {
		signed := sign(release, algorithm)
		if !strings.HasPrefix(signed, "-----BEGIN PGP SIGNED MESSAGE-----\n"+header+"\n") {
			t.Fatalf("not a cleartext signature with %s:\n%s", header, signed)
		}

		// Checked with the library directly, as a client such as apt would with the public key.
		block, rest := clearsign.Decode([]byte(signed))
		if block == nil || len(rest) != 0 {
			t.Fatalf("the cleartext signature doesn't decode:\n%s", signed)
		}
		if _, err := block.VerifySignature(keyring, nil); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(block.Plaintext, release) {
			t.Fatalf("plaintext differs: %q", block.Plaintext)
		}

		if !verify("test", signed, nil) {
			t.Fatal("expected the signature to verify without input")
		}
		if !verify("test", signed, release) {
			t.Fatal("expected the signature to verify with its input")
		}
	}

	signed := sign(release, "sha2-256")
	if verify("other", signed, nil) {
		t.Fatal("expected verification with another key to fail")
	}
	if verify("test", signed, []byte("something else\n")) {
		t.Fatal("expected verification against another input to fail")
	}
	if verify("test", strings.Replace(signed, "Suite: stable", "Suite: testing", 1), nil) {
		t.Fatal("expected a tampered text to fail")
	}
	if verify("test", "unsigned preamble\n"+signed, nil) {
		t.Fatal("expected text before the signed block to fail")
	}
	if verify("test", signed+"unsigned trailer\n", nil) {
		t.Fatal("expected text after the signed block to fail")
	}
	if verify("test", "not a signature", nil) {
		t.Fatal("expected a document without a signed block to fail")
	}
	// A cleartext signature doesn't keep whitespace at the end of a line.
	trailing := []byte("Origin: example \t\nSuite: stable\r\n")
	if !verify("test", sign(trailing, "sha2-256"), trailing) {
		t.Fatal("expected an input with trailing whitespace to verify")
	}
	if !verify("test", "\n"+signed+"\n", nil) {
		t.Fatal("expected surrounding blank lines to be accepted")
	}
}
