// Package aws implements the pkg/kms provider interfaces for AWS KMS.
//
// Importing this package registers AWS with the kms provider registry via init():
//
//	import _ "github.com/rubysolo/envisible/pkg/kms/aws"
//
// Authentication uses the AWS SDK's default credential chain — environment vars,
// shared config, EC2 IMDS, IRSA in EKS, SSO, etc. No envisible-specific config.
package aws

import (
	"context"
	"fmt"
	"slices"
	"strings"

	awsv2 "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	awskms "github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	envcrypto "github.com/rubysolo/envisible/pkg/crypto"
	"github.com/rubysolo/envisible/pkg/kms"
)

func init() {
	kms.RegisterUnwrapper(kms.AWS, newUnwrapper)
	kms.RegisterBootstrap(kms.AWS, fetchPublicKey)
	kms.RegisterDecapsulator(kms.AWS, newDecapsulator)
}

// kmsAPI is the subset of *awskms.Client we depend on. Exposed as an interface
// so tests can substitute a fake without depending on SDK mock churn.
type kmsAPI interface {
	Decrypt(ctx context.Context, params *awskms.DecryptInput, optFns ...func(*awskms.Options)) (*awskms.DecryptOutput, error)
	GetPublicKey(ctx context.Context, params *awskms.GetPublicKeyInput, optFns ...func(*awskms.Options)) (*awskms.GetPublicKeyOutput, error)
	Decapsulate(ctx context.Context, params *awskms.DecapsulateInput, optFns ...func(*awskms.Options)) (*awskms.DecapsulateOutput, error)
}

// newKMSClient builds the read-path SDK client. It's a package var rather than
// a direct call so tests can inject a fake and exercise newUnwrapper/fetchPublicKey
// end-to-end without live AWS credentials.
//
// KMS keys are regional, so an ARN-form resource is authoritative for the region
// and overrides the ambient SDK chain (AWS_REGION, the active profile). A bare
// key ID or alias name carries no region and falls back to that chain.
var newKMSClient = func(ctx context.Context, resource string) (kmsAPI, error) {
	var opts []func(*config.LoadOptions) error
	if region := regionFromResource(resource); region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws kms: load default config: %w", err)
	}
	if cfg.Region == "" {
		// Caught here rather than at request time, where the SDK reports an
		// opaque "Missing Region" endpoint-resolution error.
		return nil, fmt.Errorf("aws kms: no region for resource %q — use the full key ARN, or set AWS_REGION", resource)
	}
	return awskms.NewFromConfig(cfg), nil
}

// regionFromResource returns the region embedded in an ARN-form resource
// (arn:<partition>:kms:<region>:<account>:key/<id> or :alias/<name>),
// or "" for a bare key ID or alias name.
func regionFromResource(resource string) string {
	parts := strings.SplitN(resource, ":", 6)
	if len(parts) < 6 || parts[0] != "arn" || parts[2] != "kms" {
		return ""
	}
	return parts[3]
}

func newUnwrapper(ctx context.Context, info *kms.PublicKeyInfo) (kms.Unwrapper, error) {
	client, err := newKMSClient(ctx, info.Resource)
	if err != nil {
		return nil, err
	}
	return newUnwrapperWithClient(client, info.Resource), nil
}

func newUnwrapperWithClient(client kmsAPI, resource string) *unwrapper {
	return &unwrapper{client: client, resource: resource}
}

type unwrapper struct {
	client   kmsAPI
	resource string
}

func (u *unwrapper) Unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	// KeyId is required even for asymmetric keys whose ciphertext is self-identifying
	// — AWS uses it to short-circuit if the caller has the wrong key in mind.
	resp, err := u.client.Decrypt(ctx, &awskms.DecryptInput{
		CiphertextBlob:      wrapped,
		KeyId:               awsv2.String(u.resource),
		EncryptionAlgorithm: types.EncryptionAlgorithmSpecRsaesOaepSha256,
	})
	if err != nil {
		return nil, fmt.Errorf("aws kms: decrypt: %w", err)
	}
	return resp.Plaintext, nil
}

func newDecapsulator(ctx context.Context, info *kms.PublicKeyInfo) (kms.Decapsulator, error) {
	client, err := newKMSClient(ctx, info.Resource)
	if err != nil {
		return nil, err
	}
	return &decapsulator{client: client, resource: info.Resource}, nil
}

type decapsulator struct {
	client   kmsAPI
	resource string
}

// Decapsulate runs ML-KEM decapsulation in AWS KMS. AWS rejects a bad
// ciphertext implicitly (a pseudo-random secret, not an error), so a wrong
// key or tampering shows up later as an AEAD failure.
func (d *decapsulator) Decapsulate(ctx context.Context, ciphertext []byte) ([]byte, error) {
	resp, err := d.client.Decapsulate(ctx, &awskms.DecapsulateInput{
		KeyId:                      awsv2.String(d.resource),
		EncapsulationAlgorithm:     types.EncapsulationAlgorithmSpecMlKem,
		SharedSecretCiphertextBlob: ciphertext,
	})
	if err != nil {
		return nil, fmt.Errorf("aws kms: decapsulate: %w", err)
	}
	if len(resp.SharedSecret) != 32 {
		return nil, fmt.Errorf("aws kms: decapsulate returned a %d-byte shared secret, want 32", len(resp.SharedSecret))
	}
	return resp.SharedSecret, nil
}

func fetchPublicKey(ctx context.Context, resource string) (*kms.PublicKeyInfo, error) {
	client, err := newKMSClient(ctx, resource)
	if err != nil {
		return nil, err
	}
	return fetchPublicKeyWithClient(ctx, client, resource)
}

func fetchPublicKeyWithClient(ctx context.Context, client kmsAPI, resource string) (*kms.PublicKeyInfo, error) {
	resp, err := client.GetPublicKey(ctx, &awskms.GetPublicKeyInput{KeyId: awsv2.String(resource)})
	if err != nil {
		return nil, fmt.Errorf("aws kms: get public key: %w", err)
	}
	switch resp.KeySpec {
	case types.KeySpecRsa2048:
	case types.KeySpecMlKem768:
		return mlkemPublicKey(resp, resource)
	default:
		return nil, fmt.Errorf("aws kms: unsupported key spec %q (expected RSA_2048 or ML_KEM_768)", resp.KeySpec)
	}
	if resp.KeyUsage != types.KeyUsageTypeEncryptDecrypt {
		return nil, fmt.Errorf("aws kms: unsupported key usage %q (expected ENCRYPT_DECRYPT)", resp.KeyUsage)
	}
	if !containsAlgorithm(resp.EncryptionAlgorithms, types.EncryptionAlgorithmSpecRsaesOaepSha256) {
		return nil, fmt.Errorf("aws kms: key does not advertise RSAES_OAEP_SHA_256 (got %v)", resp.EncryptionAlgorithms)
	}
	pub, err := kms.ParseRSAPublicKeyDER(resp.PublicKey)
	if err != nil {
		return nil, err
	}
	return &kms.PublicKeyInfo{
		Kind:     kms.AWS,
		Resource: resource,
		Alg:      kms.RSAOAEPSHA256_2048,
		PubKey:   pub,
	}, nil
}

func mlkemPublicKey(resp *awskms.GetPublicKeyOutput, resource string) (*kms.PublicKeyInfo, error) {
	if resp.KeyUsage != types.KeyUsageTypeEncapsulateDecapsulate {
		return nil, fmt.Errorf("aws kms: unsupported key usage %q for an ML-KEM key (expected ENCAPSULATE_DECAPSULATE)", resp.KeyUsage)
	}
	if !slices.Contains(resp.EncapsulationAlgorithms, types.EncapsulationAlgorithmSpecMlKem) {
		return nil, fmt.Errorf("aws kms: key does not advertise ML_KEM encapsulation (got %v)", resp.EncapsulationAlgorithms)
	}
	pub, err := envcrypto.ParseV4PublicKeySPKI(resp.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("aws kms: %w", err)
	}
	return &kms.PublicKeyInfo{
		Kind:     kms.AWS,
		Resource: resource,
		Alg:      kms.MLKEM768,
		KEMKey:   pub,
	}, nil
}

func containsAlgorithm(algs []types.EncryptionAlgorithmSpec, want types.EncryptionAlgorithmSpec) bool {
	for _, a := range algs {
		if a == want {
			return true
		}
	}
	return false
}
