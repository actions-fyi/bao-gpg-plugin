package gpg

import (
	"bytes"
	"context"
	"crypto"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/openbao/openbao/sdk/v2/framework"
	"github.com/openbao/openbao/sdk/v2/logical"
)

func pathSign(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "sign/" + framework.GenericNameRegex("name") + framework.OptionalParamRegex("urlalgorithm"),
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeString,
				Description: "The key to use",
			},
			"input": {
				Type:        framework.TypeString,
				Description: "The base64-encoded input data",
			},
			"urlalgorithm": {
				Type:        framework.TypeString,
				Description: "Hash algorithm to use (POST URL parameter)",
			},
			"algorithm": {
				Type:    framework.TypeString,
				Default: "sha2-256",
				Description: `Hash algorithm to use (POST body parameter). Valid values are:

* sha2-224
* sha2-256
* sha2-384
* sha2-512

Defaults to "sha2-256".`,
			},
			"format": {
				Type:        framework.TypeString,
				Default:     "base64",
				Description: `Encoding format to use. Can be "base64" or "ascii-armor" for a detached signature, or "clearsign" for the input wrapped in a cleartext signature. Defaults to "base64".`,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathSignWrite,
			},
		},
		HelpSynopsis:    pathSignHelpSyn,
		HelpDescription: pathSignHelpDesc,
	}
}

func pathVerify(b *backend) *framework.Path {
	return &framework.Path{
		Pattern: "verify/" + framework.GenericNameRegex("name"),
		Fields: map[string]*framework.FieldSchema{
			"name": {
				Type:        framework.TypeString,
				Description: "The key to use",
			},
			"input": {
				Type:        framework.TypeString,
				Description: `The base64-encoded input data to verify. Optional with the "clearsign" format, where the signed text is part of the signature; when given, it must match that text.`,
			},
			"signature": {
				Type:        framework.TypeString,
				Description: "The signature",
			},
			"format": {
				Type:        framework.TypeString,
				Default:     "base64",
				Description: `Encoding format the signature use. Can be "base64", "ascii-armor" or "clearsign". Defaults to "base64".`,
			},
		},
		Operations: map[logical.Operation]framework.OperationHandler{
			logical.UpdateOperation: &framework.PathOperation{
				Callback: b.pathVerifyWrite,
			},
		},
		HelpSynopsis:    pathVerifyHelpSyn,
		HelpDescription: pathVerifyHelpDesc,
	}
}

func (b *backend) pathSignWrite(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	inputB64 := data.Get("input").(string)
	input, err := base64.StdEncoding.DecodeString(inputB64)
	if err != nil {
		return logical.ErrorResponse(fmt.Sprintf("unable to decode input as base64: %s", err)), logical.ErrInvalidRequest
	}

	config := packet.Config{}

	algorithm := data.Get("urlalgorithm").(string)
	if algorithm == "" {
		algorithm = data.Get("algorithm").(string)
	}
	switch algorithm {
	case "sha2-224":
		config.DefaultHash = crypto.SHA224
	case "sha2-256":
		config.DefaultHash = crypto.SHA256
	case "sha2-384":
		config.DefaultHash = crypto.SHA384
	case "sha2-512":
		config.DefaultHash = crypto.SHA512
	default:
		return logical.ErrorResponse(fmt.Sprintf("unsupported algorithm %s", algorithm)), nil
	}

	format := data.Get("format").(string)
	switch format {
	case "base64":
	case "ascii-armor":
	case "clearsign":
	default:
		return logical.ErrorResponse(fmt.Sprintf("unsupported encoding format %s; must be \"base64\", \"ascii-armor\" or \"clearsign\"", format)), nil
	}

	entry, err := b.key(ctx, req.Storage, data.Get("name").(string))
	if err != nil {
		return nil, err
	}
	if entry == nil {
		return logical.ErrorResponse("key not found"), logical.ErrInvalidRequest
	}
	entity, err := b.entity(entry)
	if err != nil {
		return nil, err
	}

	if format == "clearsign" {
		clearsigned, err := clearSign(entity, input, &config)
		if err != nil {
			return nil, err
		}
		return &logical.Response{
			Data: map[string]interface{}{
				"signature": clearsigned,
			},
		}, nil
	}

	message := bytes.NewReader(input)

	var armoredSignatureBuffer bytes.Buffer
	err = openpgp.ArmoredDetachSign(&armoredSignatureBuffer, entity, message, &config)
	if err != nil {
		return nil, err
	}

	var outputSignature bytes.Buffer
	switch format {
	case "ascii-armor":
		outputSignature = armoredSignatureBuffer
	case "base64":
		block, err := armor.Decode(bytes.NewReader(armoredSignatureBuffer.Bytes()))
		if err != nil {
			return nil, err
		}

		encoder := base64.NewEncoder(base64.StdEncoding, &outputSignature)
		bufBody := &bytes.Buffer{}
		_, err = bufBody.ReadFrom(block.Body)
		if err != nil {
			return nil, err
		}
		_, err = encoder.Write(bufBody.Bytes())
		if err != nil {
			return nil, err
		}
		err = encoder.Close()
		if err != nil {
			return nil, err
		}
	}

	return &logical.Response{
		Data: map[string]interface{}{
			"signature": outputSignature.String(),
		},
	}, nil
}

func (b *backend) pathVerifyWrite(ctx context.Context, req *logical.Request, data *framework.FieldData) (*logical.Response, error) {
	inputB64 := data.Get("input").(string)
	input, err := base64.StdEncoding.DecodeString(inputB64)
	if err != nil {
		return logical.ErrorResponse(fmt.Sprintf("unable to decode input as base64: %s", err)), logical.ErrInvalidRequest
	}

	format := data.Get("format").(string)
	switch format {
	case "base64":
	case "ascii-armor":
	case "clearsign":
	default:
		return logical.ErrorResponse(fmt.Sprintf("unsupported encoding format %s; must be \"base64\", \"ascii-armor\" or \"clearsign\"", format)), nil
	}

	keyEntry, err := b.key(ctx, req.Storage, data.Get("name").(string))
	if err != nil {
		return nil, err
	}
	if keyEntry == nil {
		return logical.ErrorResponse("key not found"), logical.ErrInvalidRequest
	}

	r := bytes.NewReader(keyEntry.SerializedKey)
	keyring, err := openpgp.ReadKeyRing(r)
	if err != nil {
		return nil, err
	}

	if format == "clearsign" {
		return &logical.Response{
			Data: map[string]interface{}{
				"valid": verifyClearSigned(keyring, data.Get("signature").(string), input),
			},
		}, nil
	}

	signature := strings.NewReader(data.Get("signature").(string))
	message := bytes.NewReader(input)
	switch format {
	case "base64":
		decoder := base64.NewDecoder(base64.StdEncoding, signature)
		_, err = openpgp.CheckDetachedSignatureAndHash(keyring, message, decoder, allowedSignatureHashes, nil)
	case "ascii-armor":
		var block *armor.Block
		block, err = armor.Decode(signature)
		if err == nil && block.Type != openpgp.SignatureType {
			err = fmt.Errorf("expected %q, got %q", openpgp.SignatureType, block.Type)
		}
		if err == nil {
			_, err = openpgp.CheckDetachedSignatureAndHash(keyring, message, block.Body, allowedSignatureHashes, nil)
		}
	}

	resp := &logical.Response{
		Data: map[string]interface{}{
			"valid": err == nil,
		},
	}

	return resp, nil
}

// clearSign wraps the input in a cleartext signature (RFC 9580, section 7), as apt expects it in
// an InRelease file.
func clearSign(entity *openpgp.Entity, input []byte, config *packet.Config) (string, error) {
	signingKey, ok := entity.SigningKey(config.Now())
	if !ok || signingKey.PrivateKey == nil {
		return "", fmt.Errorf("the key has no usable signing key")
	}

	var clearsigned bytes.Buffer
	plaintext, err := clearsign.Encode(&clearsigned, signingKey.PrivateKey, config)
	if err != nil {
		return "", err
	}
	if _, err = plaintext.Write(input); err != nil {
		return "", err
	}
	if err = plaintext.Close(); err != nil {
		return "", err
	}

	return clearsigned.String(), nil
}

// verifyClearSigned reports whether the document is a single cleartext signature made with a key
// of the keyring, over a hash of the SHA-2 family. Text around the signed block is not covered by the signature, so a document
// that has any is rejected. A non-empty input must be the text the document signs, whitespace at
// the end of its lines aside.
func verifyClearSigned(keyring openpgp.KeyRing, document string, input []byte) bool {
	raw := []byte(strings.TrimLeft(document, " \t\r\n"))
	if !bytes.HasPrefix(raw, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) {
		return false
	}
	block, rest := clearsign.Decode(raw)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	// block.VerifySignature would accept any hash, so the signature is checked like a detached one.
	if _, err := openpgp.CheckDetachedSignatureAndHash(keyring, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, allowedSignatureHashes, nil); err != nil {
		return false
	}

	return len(input) == 0 || bytes.Equal(trimLineEnds(block.Plaintext), trimLineEnds(input))
}

// trimLineEnds drops what a cleartext signature doesn't keep of a text: the spaces, tabs and
// carriage returns that end a line.
func trimLineEnds(text []byte) []byte {
	lines := bytes.Split(text, []byte("\n"))
	for i, line := range lines {
		lines[i] = bytes.TrimRight(line, " \t\r")
	}
	return bytes.Join(lines, []byte("\n"))
}

const pathSignHelpSyn = "Generate a signature for input data using the named GPG key"
const pathSignHelpDesc = "Generates a signature of the input data using the named GPG key."
const pathVerifyHelpSyn = "Verify a signature for input data created using the named GPG key"
const pathVerifyHelpDesc = "Verifies a signature of the input data using the named GPG key."
