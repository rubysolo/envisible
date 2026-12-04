// Package gcp implements the pkg/kms provider interfaces for Google Cloud KMS.
//
// Importing this package registers GCP with the kms provider registry via init().
// Callers normally don't reference any symbols here directly:
//
//	import _ "github.com/rubysolo/envisible/pkg/kms/gcp"
//
// Authentication uses Application Default Credentials (ADC) — gcloud auth, service
// account JSON via GOOGLE_APPLICATION_CREDENTIALS, workload identity in GKE, etc.
package gcp

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"

	cloudkms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"

	envcrypto "github.com/rubysolo/envisible/pkg/crypto"
	"github.com/rubysolo/envisible/pkg/kms"
)

func init() {
	kms.RegisterUnwrapper(kms.GCP, newUnwrapper)
	kms.RegisterBootstrap(kms.GCP, fetchPublicKey)
	kms.RegisterDecapsulator(kms.GCP, newDecapsulator)
}

// kmsClient is the subset of *cloudkms.KeyManagementClient we depend on. Exposed
// as an interface so tests can substitute a fake without the SDK's mock plumbing.
type kmsClient interface {
	AsymmetricDecrypt(ctx context.Context, req *kmspb.AsymmetricDecryptRequest, opts ...gax.CallOption) (*kmspb.AsymmetricDecryptResponse, error)
	GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...gax.CallOption) (*kmspb.PublicKey, error)
	Decapsulate(ctx context.Context, req *kmspb.DecapsulateRequest, opts ...gax.CallOption) (*kmspb.DecapsulateResponse, error)
	Close() error
}

// crc32cTable is the polynomial GCP KMS uses for integrity checksums.
// Verifying the response checksum is GCP's recommended defense against the
// network or SDK silently corrupting a payload.
var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// newKMSClient builds the read-path SDK client. It's a package var rather than a
// direct call so tests can inject a fake and exercise newUnwrapper/fetchPublicKey
// end-to-end without Application Default Credentials.
var newKMSClient = func(ctx context.Context) (kmsClient, error) {
	return cloudkms.NewKeyManagementClient(ctx)
}

func newUnwrapper(ctx context.Context, info *kms.PublicKeyInfo) (kms.Unwrapper, error) {
	client, err := newKMSClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("gcp kms: create client: %w", err)
	}
	return newUnwrapperWithClient(client, info.Resource), nil
}

func newUnwrapperWithClient(client kmsClient, resource string) *unwrapper {
	return &unwrapper{client: client, resource: resource}
}

type unwrapper struct {
	client   kmsClient
	resource string
}

func (u *unwrapper) Unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	resp, err := u.client.AsymmetricDecrypt(ctx, &kmspb.AsymmetricDecryptRequest{
		Name:       u.resource,
		Ciphertext: wrapped,
	})
	if err != nil {
		return nil, fmt.Errorf("gcp kms: asymmetric decrypt: %w", err)
	}
	if crcWrapper := resp.GetPlaintextCrc32C(); crcWrapper != nil {
		want := crcWrapper.GetValue()
		got := int64(crc32.Checksum(resp.GetPlaintext(), crc32cTable))
		if want != got {
			return nil, fmt.Errorf("gcp kms: plaintext CRC32C mismatch (got %d, want %d) — discard and retry", got, want)
		}
	}
	return resp.GetPlaintext(), nil
}

func newDecapsulator(ctx context.Context, info *kms.PublicKeyInfo) (kms.Decapsulator, error) {
	client, err := newKMSClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("gcp kms: create client: %w", err)
	}
	return &decapsulator{client: client, resource: info.Resource}, nil
}

type decapsulator struct {
	client   kmsClient
	resource string
}

// Decapsulate runs ML-KEM decapsulation in Cloud KMS, with CRC32C checks on
// the ciphertext sent and the secret returned, as Google recommends. A bad
// ciphertext is rejected implicitly by ML-KEM (a pseudo-random secret, not an
// error), so a wrong key or tampering shows up later as an AEAD failure.
func (d *decapsulator) Decapsulate(ctx context.Context, ciphertext []byte) ([]byte, error) {
	resp, err := d.client.Decapsulate(ctx, &kmspb.DecapsulateRequest{
		Name:             d.resource,
		Ciphertext:       ciphertext,
		CiphertextCrc32C: wrapperspb.Int64(int64(crc32.Checksum(ciphertext, crc32cTable))),
	})
	if err != nil {
		return nil, fmt.Errorf("gcp kms: decapsulate: %w", err)
	}
	if !resp.GetVerifiedCiphertextCrc32C() {
		return nil, errors.New("gcp kms: decapsulate: the request's ciphertext checksum was not verified — discard and retry")
	}
	ss := resp.GetSharedSecret()
	if resp.SharedSecretCrc32C != nil {
		if got := int64(crc32.Checksum(ss, crc32cTable)); got != resp.GetSharedSecretCrc32C() {
			return nil, fmt.Errorf("gcp kms: shared secret CRC32C mismatch (got %d, want %d) — discard and retry", got, resp.GetSharedSecretCrc32C())
		}
	}
	if len(ss) != 32 {
		return nil, fmt.Errorf("gcp kms: decapsulate returned a %d-byte shared secret, want 32", len(ss))
	}
	return ss, nil
}

func fetchPublicKey(ctx context.Context, resource string) (*kms.PublicKeyInfo, error) {
	client, err := newKMSClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("gcp kms: create client: %w", err)
	}
	defer client.Close()
	return fetchPublicKeyWithClient(ctx, client, resource)
}

func fetchPublicKeyWithClient(ctx context.Context, client kmsClient, resource string) (*kms.PublicKeyInfo, error) {
	resp, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: resource})
	if err != nil {
		return nil, fmt.Errorf("gcp kms: get public key: %w", err)
	}
	switch got := resp.GetAlgorithm(); got {
	case kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256:
	case kmspb.CryptoKeyVersion_ML_KEM_768:
		return fetchMLKEMPublicKey(ctx, client, resource)
	default:
		return nil, fmt.Errorf("gcp kms: unsupported key algorithm %s (expected RSA_DECRYPT_OAEP_2048_SHA256 or ML_KEM_768)", got)
	}
	if crcWrapper := resp.GetPemCrc32C(); crcWrapper != nil {
		want := crcWrapper.GetValue()
		got := int64(crc32.Checksum([]byte(resp.GetPem()), crc32cTable))
		if want != got {
			return nil, fmt.Errorf("gcp kms: public key PEM CRC32C mismatch (got %d, want %d)", got, want)
		}
	}
	pub, err := kms.ParseRSAPublicKeyPEM(resp.GetPem())
	if err != nil {
		return nil, err
	}
	return &kms.PublicKeyInfo{
		Kind:     kms.GCP,
		Resource: resource,
		Alg:      kms.RSAOAEPSHA256_2048,
		PubKey:   pub,
	}, nil
}

// fetchMLKEMPublicKey asks for the key again in NIST_PQC format, the raw FIPS
// 203 encapsulation key, as Google's ML-KEM documentation does.
func fetchMLKEMPublicKey(ctx context.Context, client kmsClient, resource string) (*kms.PublicKeyInfo, error) {
	resp, err := client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name:            resource,
		PublicKeyFormat: kmspb.PublicKey_NIST_PQC,
	})
	if err != nil {
		return nil, fmt.Errorf("gcp kms: get public key (NIST_PQC): %w", err)
	}
	if got := resp.GetAlgorithm(); got != kmspb.CryptoKeyVersion_ML_KEM_768 {
		return nil, fmt.Errorf("gcp kms: key algorithm changed to %s between requests", got)
	}
	data := resp.GetPublicKey().GetData()
	if crcWrapper := resp.GetPublicKey().GetCrc32CChecksum(); crcWrapper != nil {
		if got := int64(crc32.Checksum(data, crc32cTable)); got != crcWrapper.GetValue() {
			return nil, fmt.Errorf("gcp kms: public key CRC32C mismatch (got %d, want %d)", got, crcWrapper.GetValue())
		}
	}
	pub, err := envcrypto.ParseV4PublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("gcp kms: %w", err)
	}
	return &kms.PublicKeyInfo{
		Kind:     kms.GCP,
		Resource: resource,
		Alg:      kms.MLKEM768,
		KEMKey:   pub,
	}, nil
}
