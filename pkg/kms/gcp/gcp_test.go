package gcp

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"hash/crc32"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"

	envcrypto "github.com/rubysolo/envisible/pkg/crypto"
	"github.com/rubysolo/envisible/pkg/kms"
)

// fakeKMSClient stands in for *cloudkms.KeyManagementClient. AsymmetricDecrypt
// uses a local RSA private key so envelope round-trips can be exercised without
// real GCP credentials. CRC32C fields are populated to match what the live API
// would return — flip the crcSkew bit to simulate corruption. The Name of every
// request is recorded so tests can assert which key version was asked for.
type fakeKMSClient struct {
	priv      *rsa.PrivateKey
	algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm

	corruptPlaintextCRC bool
	corruptPemCRC       bool
	getPubKeyErr        error
	asymmetricErr       error

	lastGetPublicKeyName string
	lastDecryptName      string

	closeCalled bool

	// mlkem, when set, makes the fake an ML_KEM_768 key version.
	mlkem              *mlkem.DecapsulationKey768
	lastPubKeyFormats  []kmspb.PublicKey_PublicKeyFormat
	lastDecapReq       *kmspb.DecapsulateRequest
	decapErr           error
	skipVerifyCRC      bool
	corruptSecretCRC   bool
	corruptMLKEMKeyCRC bool
}

func (f *fakeKMSClient) Decapsulate(_ context.Context, req *kmspb.DecapsulateRequest, _ ...gax.CallOption) (*kmspb.DecapsulateResponse, error) {
	f.lastDecapReq = req
	if f.decapErr != nil {
		return nil, f.decapErr
	}
	ss, err := f.mlkem.Decapsulate(req.GetCiphertext())
	if err != nil {
		return nil, err
	}
	crc := int64(crc32.Checksum(ss, crc32cTable))
	if f.corruptSecretCRC {
		crc++
	}
	verified := !f.skipVerifyCRC && req.GetCiphertextCrc32C().GetValue() == int64(crc32.Checksum(req.GetCiphertext(), crc32cTable))
	return &kmspb.DecapsulateResponse{
		Name:                     req.GetName(),
		SharedSecret:             ss,
		SharedSecretCrc32C:       &crc,
		VerifiedCiphertextCrc32C: verified,
	}, nil
}

func newFakeMLKEMClient(t *testing.T) *fakeKMSClient {
	t.Helper()
	k, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return &fakeKMSClient{mlkem: k, algorithm: kmspb.CryptoKeyVersion_ML_KEM_768}
}

func (f *fakeKMSClient) GetPublicKey(_ context.Context, req *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
	f.lastGetPublicKeyName = req.GetName()
	f.lastPubKeyFormats = append(f.lastPubKeyFormats, req.GetPublicKeyFormat())
	if f.getPubKeyErr != nil {
		return nil, f.getPubKeyErr
	}
	if f.mlkem != nil {
		// Like the live API, the default request answers in PEM and names
		// the algorithm; NIST_PQC answers with the raw key.
		resp := &kmspb.PublicKey{Algorithm: f.algorithm, Name: req.GetName()}
		raw := f.mlkem.EncapsulationKey().Bytes()
		if req.GetPublicKeyFormat() == kmspb.PublicKey_NIST_PQC {
			crc := int64(crc32.Checksum(raw, crc32cTable))
			if f.corruptMLKEMKeyCRC {
				crc++
			}
			resp.PublicKey = &kmspb.ChecksummedData{Data: raw, Crc32CChecksum: wrapperspb.Int64(crc)}
			resp.PublicKeyFormat = kmspb.PublicKey_NIST_PQC
		} else {
			resp.Pem = "-----BEGIN PUBLIC KEY-----\n(ML-KEM SPKI elided)\n-----END PUBLIC KEY-----\n"
		}
		return resp, nil
	}
	der, err := x509.MarshalPKIXPublicKey(&f.priv.PublicKey)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	crc := int64(crc32.Checksum(pemBytes, crc32cTable))
	if f.corruptPemCRC {
		crc++
	}
	return &kmspb.PublicKey{
		Pem:       string(pemBytes),
		Algorithm: f.algorithm,
		PemCrc32C: &wrapperspb.Int64Value{Value: crc},
	}, nil
}

func (f *fakeKMSClient) AsymmetricDecrypt(_ context.Context, req *kmspb.AsymmetricDecryptRequest, _ ...gax.CallOption) (*kmspb.AsymmetricDecryptResponse, error) {
	f.lastDecryptName = req.GetName()
	if f.asymmetricErr != nil {
		return nil, f.asymmetricErr
	}
	pt, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, f.priv, req.GetCiphertext(), nil)
	if err != nil {
		return nil, err
	}
	crc := int64(crc32.Checksum(pt, crc32cTable))
	if f.corruptPlaintextCRC {
		crc++
	}
	return &kmspb.AsymmetricDecryptResponse{
		Plaintext:       pt,
		PlaintextCrc32C: &wrapperspb.Int64Value{Value: crc},
	}, nil
}

func (f *fakeKMSClient) Close() error {
	f.closeCalled = true
	return nil
}

func newFakeClient(t *testing.T) (*rsa.PrivateKey, *fakeKMSClient) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	return priv, &fakeKMSClient{
		priv:      priv,
		algorithm: kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256,
	}
}

func TestInitRegistersGCP(t *testing.T) {
	if !kms.IsUnwrapperRegistered(kms.GCP) {
		t.Errorf("gcp.init() did not register an unwrapper for kms.GCP")
	}
	if !kms.IsBootstrapRegistered(kms.GCP) {
		t.Errorf("gcp.init() did not register a bootstrap fetcher for kms.GCP")
	}
}

// swapKMSClient replaces the package-level read-path client constructor with fn
// and returns a restore func suitable for t.Cleanup.
func swapKMSClient(fn func(context.Context) (kmsClient, error)) func() {
	prev := newKMSClient
	newKMSClient = fn
	return func() { newKMSClient = prev }
}

func TestNewUnwrapperThroughInjectedClient(t *testing.T) {
	priv, client := newFakeClient(t)
	t.Cleanup(swapKMSClient(func(context.Context) (kmsClient, error) { return client, nil }))

	resource := "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	u, err := newUnwrapper(context.Background(), &kms.PublicKeyInfo{Resource: resource})
	if err != nil {
		t.Fatalf("newUnwrapper: %v", err)
	}
	if u == nil {
		t.Fatal("newUnwrapper returned a nil unwrapper")
	}

	// The descriptor's resource must be what the unwrapper decrypts against.
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, make([]byte, 32), nil)
	if err != nil {
		t.Fatalf("EncryptOAEP: %v", err)
	}
	if _, err := u.Unwrap(context.Background(), wrapped); err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if client.lastDecryptName != resource {
		t.Errorf("AsymmetricDecrypt Name = %q, want %q", client.lastDecryptName, resource)
	}
}

func TestNewUnwrapperClientError(t *testing.T) {
	t.Cleanup(swapKMSClient(func(context.Context) (kmsClient, error) {
		return nil, errors.New("ADC not found")
	}))
	if _, err := newUnwrapper(context.Background(), &kms.PublicKeyInfo{Resource: "x"}); err == nil {
		t.Error("expected client-construction error")
	}
}

func TestFetchPublicKeyThroughInjectedClient(t *testing.T) {
	priv, client := newFakeClient(t)
	t.Cleanup(swapKMSClient(func(context.Context) (kmsClient, error) { return client, nil }))

	resource := "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	info, err := fetchPublicKey(context.Background(), resource)
	if err != nil {
		t.Fatalf("fetchPublicKey: %v", err)
	}
	if info.PubKey.N.Cmp(priv.PublicKey.N) != 0 {
		t.Error("returned public key does not match the fake's key")
	}
	if client.lastGetPublicKeyName != resource {
		t.Errorf("GetPublicKey Name = %q, want %q", client.lastGetPublicKeyName, resource)
	}
	if info.Resource != resource {
		t.Errorf("info.Resource = %q, want %q", info.Resource, resource)
	}
}

func TestFetchPublicKeyClientError(t *testing.T) {
	t.Cleanup(swapKMSClient(func(context.Context) (kmsClient, error) {
		return nil, errors.New("ADC not found")
	}))
	if _, err := fetchPublicKey(context.Background(), "x"); err == nil {
		t.Error("expected client-construction error")
	}
}

func TestFetchPublicKeyHappyPath(t *testing.T) {
	priv, client := newFakeClient(t)
	resource := "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"

	info, err := fetchPublicKeyWithClient(context.Background(), client, resource)
	if err != nil {
		t.Fatalf("fetchPublicKeyWithClient: %v", err)
	}
	if client.lastGetPublicKeyName != resource {
		t.Errorf("GetPublicKey Name = %q, want %q", client.lastGetPublicKeyName, resource)
	}
	if info.Kind != kms.GCP {
		t.Errorf("info.Kind = %v, want %v", info.Kind, kms.GCP)
	}
	if info.Resource != resource {
		t.Errorf("info.Resource = %q, want %q", info.Resource, resource)
	}
	if info.Alg != kms.RSAOAEPSHA256_2048 {
		t.Errorf("info.Alg = %v, want %v", info.Alg, kms.RSAOAEPSHA256_2048)
	}
	if info.PubKey.N.Cmp(priv.PublicKey.N) != 0 || info.PubKey.E != priv.PublicKey.E {
		t.Errorf("returned public key does not match fake's key")
	}
}

func TestFetchPublicKeyRejectsWrongAlgorithm(t *testing.T) {
	_, client := newFakeClient(t)
	client.algorithm = kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_4096_SHA512
	_, err := fetchPublicKeyWithClient(context.Background(), client, "ignored")
	if err == nil {
		t.Fatalf("expected algorithm rejection, got nil error")
	}
	if !strings.Contains(err.Error(), "unsupported key algorithm") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestFetchPublicKeyDetectsPemCRCMismatch(t *testing.T) {
	_, client := newFakeClient(t)
	client.corruptPemCRC = true
	_, err := fetchPublicKeyWithClient(context.Background(), client, "ignored")
	if err == nil {
		t.Fatalf("expected CRC mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "CRC32C") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestFetchPublicKeyPropagatesAPIError(t *testing.T) {
	_, client := newFakeClient(t)
	client.getPubKeyErr = errors.New("PERMISSION_DENIED: caller lacks cloudkms.cryptoKeyVersions.viewPublicKey")
	_, err := fetchPublicKeyWithClient(context.Background(), client, "ignored")
	if err == nil {
		t.Fatalf("expected API error to surface")
	}
	if !strings.Contains(err.Error(), "PERMISSION_DENIED") {
		t.Errorf("error did not preserve API message: %v", err)
	}
}

func TestUnwrapperRoundTrip(t *testing.T) {
	priv, client := newFakeClient(t)
	resource := "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	u := newUnwrapperWithClient(client, resource)

	dk := make([]byte, 32)
	if _, err := rand.Read(dk); err != nil {
		t.Fatalf("rand: %v", err)
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, dk, nil)
	if err != nil {
		t.Fatalf("EncryptOAEP: %v", err)
	}

	got, err := u.Unwrap(context.Background(), wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if string(got) != string(dk) {
		t.Errorf("Unwrap returned wrong plaintext")
	}

	// GCP ciphertext does not identify its key: Name alone selects the key
	// version that decrypts, so it must be the pinned resource.
	if client.lastDecryptName != resource {
		t.Errorf("AsymmetricDecrypt Name = %q, want %q", client.lastDecryptName, resource)
	}
}

func TestUnwrapperDetectsPlaintextCRCMismatch(t *testing.T) {
	priv, client := newFakeClient(t)
	client.corruptPlaintextCRC = true
	u := newUnwrapperWithClient(client, "ignored")

	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, make([]byte, 32), nil)
	if err != nil {
		t.Fatalf("EncryptOAEP: %v", err)
	}
	_, err = u.Unwrap(context.Background(), wrapped)
	if err == nil || !strings.Contains(err.Error(), "CRC32C") {
		t.Errorf("expected CRC mismatch error, got %v", err)
	}
}

func TestUnwrapperPropagatesAPIError(t *testing.T) {
	_, client := newFakeClient(t)
	client.asymmetricErr = errors.New("NOT_FOUND: key version was destroyed")
	u := newUnwrapperWithClient(client, "ignored")
	_, err := u.Unwrap(context.Background(), []byte("anything"))
	if err == nil || !strings.Contains(err.Error(), "NOT_FOUND") {
		t.Errorf("expected API error, got %v", err)
	}
}

func TestFetchPublicKeyMLKEM768(t *testing.T) {
	client := newFakeMLKEMClient(t)
	name := "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	info, err := fetchPublicKeyWithClient(context.Background(), client, name)
	if err != nil {
		t.Fatal(err)
	}
	if info.Alg != kms.MLKEM768 || info.Version() != 4 || info.Resource != name {
		t.Fatalf("info = %+v, want an ML-KEM-768 (v4) key", info)
	}
	if !bytes.Equal(info.KEMKey.Bytes(), client.mlkem.EncapsulationKey().Bytes()) {
		t.Error("public key does not match the fake's")
	}
	if got := client.lastPubKeyFormats; len(got) != 2 || got[1] != kmspb.PublicKey_NIST_PQC {
		t.Errorf("GetPublicKey formats = %v, want the default then NIST_PQC", got)
	}
}

func TestFetchPublicKeyMLKEMDetectsCRCMismatch(t *testing.T) {
	client := newFakeMLKEMClient(t)
	client.corruptMLKEMKeyCRC = true
	if _, err := fetchPublicKeyWithClient(context.Background(), client, "v"); err == nil || !strings.Contains(err.Error(), "CRC32C") {
		t.Errorf("err = %v, want a CRC32C mismatch", err)
	}
}

func TestDecapsulatorRoundTripAndChecks(t *testing.T) {
	client := newFakeMLKEMClient(t)
	name := "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	blob, err := envcrypto.SealV4(client.mlkem.EncapsulationKey(), []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	ct := blob[:envcrypto.V4EncSize]
	d := &decapsulator{client: client, resource: name}

	ss, err := d.Decapsulate(context.Background(), ct)
	if err != nil || len(ss) != 32 {
		t.Fatalf("Decapsulate = %d bytes, %v", len(ss), err)
	}
	if client.lastDecapReq.GetName() != name || client.lastDecapReq.GetCiphertextCrc32C() == nil {
		t.Errorf("request = %v, want the version name and a ciphertext CRC32C", client.lastDecapReq)
	}

	client.corruptSecretCRC = true
	if _, err := d.Decapsulate(context.Background(), ct); err == nil || !strings.Contains(err.Error(), "CRC32C") {
		t.Errorf("corrupt secret CRC: err = %v", err)
	}
	client.corruptSecretCRC, client.skipVerifyCRC = false, true
	if _, err := d.Decapsulate(context.Background(), ct); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Errorf("unverified ciphertext CRC: err = %v", err)
	}
	client.skipVerifyCRC, client.decapErr = false, errors.New("PermissionDenied: cloudkms.cryptoKeyVersions.useToDecapsulate")
	if _, err := d.Decapsulate(context.Background(), ct); err == nil || !strings.Contains(err.Error(), "PermissionDenied") {
		t.Errorf("API error: err = %v", err)
	}
}
