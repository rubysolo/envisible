package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/googleapis/gax-go/v2"

	"github.com/rubysolo/envisible/pkg/kms"
)

type fakeCreatorClient struct {
	createReq          *kmspb.CreateCryptoKeyRequest
	createResp         *kmspb.CryptoKey
	createErr          error
	getVersionResponse *kmspb.CryptoKeyVersion
	getVersionErr      error
	getVersionCalls    int
	getVersionNames    []string // Name of each poll request, in order
}

func (f *fakeCreatorClient) CreateCryptoKey(_ context.Context, req *kmspb.CreateCryptoKeyRequest, _ ...gax.CallOption) (*kmspb.CryptoKey, error) {
	f.createReq = req
	if f.createErr != nil {
		return nil, f.createErr
	}
	return f.createResp, nil
}

func (f *fakeCreatorClient) GetCryptoKeyVersion(_ context.Context, req *kmspb.GetCryptoKeyVersionRequest, _ ...gax.CallOption) (*kmspb.CryptoKeyVersion, error) {
	f.getVersionCalls++
	f.getVersionNames = append(f.getVersionNames, req.GetName())
	if f.getVersionErr != nil {
		return nil, f.getVersionErr
	}
	return f.getVersionResponse, nil
}

func (f *fakeCreatorClient) Close() error { return nil }

func TestCreateKeyThroughInjectedClient(t *testing.T) {
	versionName := "projects/p/locations/us/keyRings/r/cryptoKeys/mykey/cryptoKeyVersions/1"
	fake := &fakeCreatorClient{
		createResp: &kmspb.CryptoKey{
			Primary: &kmspb.CryptoKeyVersion{Name: versionName, State: kmspb.CryptoKeyVersion_ENABLED},
		},
	}
	prev := newCreatorClient
	newCreatorClient = func(context.Context) (creatorClient, error) { return fake, nil }
	t.Cleanup(func() { newCreatorClient = prev })

	got, err := CreateKey(context.Background(), CreateKeyParams{Project: "p", Location: "us", Keyring: "r", Name: "mykey"})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	if got != versionName {
		t.Errorf("CreateKey returned %q, want %q", got, versionName)
	}
	if got, want := fake.createReq.GetParent(), "projects/p/locations/us/keyRings/r"; got != want {
		t.Errorf("CreateCryptoKey Parent = %q, want %q", got, want)
	}
	if got := fake.createReq.GetCryptoKeyId(); got != "mykey" {
		t.Errorf("CreateCryptoKey CryptoKeyId = %q, want %q", got, "mykey")
	}
}

func TestCreateKeyClientConstructionError(t *testing.T) {
	prev := newCreatorClient
	newCreatorClient = func(context.Context) (creatorClient, error) {
		return nil, errors.New("ADC not found")
	}
	t.Cleanup(func() { newCreatorClient = prev })

	if _, err := CreateKey(context.Background(), CreateKeyParams{Project: "p", Location: "us", Keyring: "r", Name: "k"}); err == nil {
		t.Error("expected client-construction error")
	}
}

func TestCreateKeyHappyPath(t *testing.T) {
	versionName := "projects/p/locations/us/keyRings/r/cryptoKeys/mykey/cryptoKeyVersions/1"
	client := &fakeCreatorClient{
		createResp: &kmspb.CryptoKey{
			Name: "projects/p/locations/us/keyRings/r/cryptoKeys/mykey",
			Primary: &kmspb.CryptoKeyVersion{
				Name:  versionName,
				State: kmspb.CryptoKeyVersion_ENABLED,
			},
		},
	}

	got, err := createKeyWithClient(context.Background(), client, CreateKeyParams{
		Project: "p", Location: "us", Keyring: "r", Name: "mykey",
	})
	if err != nil {
		t.Fatalf("createKeyWithClient: %v", err)
	}
	if got != versionName {
		t.Errorf("got resource %q, want %q", got, versionName)
	}
	// Every param is distinct, so a field mapped to the wrong param shows up.
	if got, want := client.createReq.GetParent(), "projects/p/locations/us/keyRings/r"; got != want {
		t.Errorf("CreateCryptoKey Parent = %q, want %q", got, want)
	}
	if got := client.createReq.GetCryptoKeyId(); got != "mykey" {
		t.Errorf("CreateCryptoKey CryptoKeyId = %q, want %q", got, "mykey")
	}
	if client.createReq.GetCryptoKey().GetPurpose() != kmspb.CryptoKey_ASYMMETRIC_DECRYPT {
		t.Errorf("purpose = %v, want ASYMMETRIC_DECRYPT", client.createReq.GetCryptoKey().GetPurpose())
	}
	if client.createReq.GetCryptoKey().GetVersionTemplate().GetAlgorithm() != kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256 {
		t.Errorf("algorithm = %v, want RSA_DECRYPT_OAEP_2048_SHA256", client.createReq.GetCryptoKey().GetVersionTemplate().GetAlgorithm())
	}
	if client.getVersionCalls != 0 {
		t.Errorf("GetCryptoKeyVersion called %d times for already-ENABLED key", client.getVersionCalls)
	}
}

func TestCreateKeyPollsWhilePending(t *testing.T) {
	// Speed up polling so the test doesn't sleep a full second per attempt.
	oldInterval, oldAttempts := pollInterval, pollMaxAttempts
	pollInterval = time.Millisecond
	pollMaxAttempts = 5
	defer func() { pollInterval, pollMaxAttempts = oldInterval, oldAttempts }()

	versionName := "projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	client := &fakeCreatorClient{
		createResp: &kmspb.CryptoKey{
			Primary: &kmspb.CryptoKeyVersion{
				Name:  versionName,
				State: kmspb.CryptoKeyVersion_PENDING_GENERATION,
			},
		},
		getVersionResponse: &kmspb.CryptoKeyVersion{
			Name:  versionName,
			State: kmspb.CryptoKeyVersion_ENABLED,
		},
	}
	got, err := createKeyWithClient(context.Background(), client, CreateKeyParams{
		Project: "p", Location: "us", Keyring: "r", Name: "k",
	})
	if err != nil {
		t.Fatalf("createKeyWithClient: %v", err)
	}
	if got != versionName {
		t.Errorf("got %q, want %q", got, versionName)
	}
	if client.getVersionCalls == 0 {
		t.Errorf("expected at least one poll, got zero")
	}
	// The poll must ask about the version CreateCryptoKey just returned.
	for i, name := range client.getVersionNames {
		if name != versionName {
			t.Errorf("poll %d: GetCryptoKeyVersion Name = %q, want %q", i, name, versionName)
		}
	}
	if got := client.createReq.GetCryptoKeyId(); got != "k" {
		t.Errorf("CreateCryptoKey CryptoKeyId = %q, want %q", got, "k")
	}
}

func TestCreateKeyRejectsMissingFlags(t *testing.T) {
	_, err := createKeyWithClient(context.Background(), &fakeCreatorClient{}, CreateKeyParams{Project: "p"})
	if err == nil || !strings.Contains(err.Error(), "--project, --location, --keyring, --name are all required") {
		t.Errorf("expected required-fields error, got %v", err)
	}
}

func TestCreateKeyPropagatesAPIError(t *testing.T) {
	client := &fakeCreatorClient{createErr: errors.New("PERMISSION_DENIED: caller lacks cloudkms.cryptoKeys.create")}
	_, err := createKeyWithClient(context.Background(), client, CreateKeyParams{
		Project: "p", Location: "us", Keyring: "r", Name: "k",
	})
	if err == nil || !strings.Contains(err.Error(), "PERMISSION_DENIED") {
		t.Errorf("expected API error, got %v", err)
	}
}

func TestCreateKeyMLKEM768(t *testing.T) {
	client := &fakeCreatorClient{createResp: &kmspb.CryptoKey{
		Primary: &kmspb.CryptoKeyVersion{Name: "projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_ENABLED},
	}}
	if _, err := createKeyWithClient(context.Background(), client, CreateKeyParams{
		Project: "p", Location: "us", Keyring: "r", Name: "k", Algorithm: kms.MLKEM768,
	}); err != nil {
		t.Fatal(err)
	}
	key := client.createReq.GetCryptoKey()
	if key.GetPurpose() != kmspb.CryptoKey_KEY_ENCAPSULATION || key.GetVersionTemplate().GetAlgorithm() != kmspb.CryptoKeyVersion_ML_KEM_768 {
		t.Errorf("CreateCryptoKey = %s / %s, want KEY_ENCAPSULATION / ML_KEM_768", key.GetPurpose(), key.GetVersionTemplate().GetAlgorithm())
	}
}
