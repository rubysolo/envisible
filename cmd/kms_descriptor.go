package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/rubysolo/envisible/pkg/crypto"
	"github.com/rubysolo/envisible/pkg/kms"
	"github.com/rubysolo/envisible/pkg/ui"
)

// kmsAdd is the --add flag of `kms init` and `kms create`: register an ML-KEM
// (v4) key while keeping the project's current v2 key for decryption.
var kmsAdd bool

// existingKMSDescriptor reads envisible.pub as a KMS descriptor. It returns
// nil when there is no file or the file is a local (v1 or v3) public key.
func existingKMSDescriptor() (*kms.PublicKeyInfo, error) {
	data, err := os.ReadFile(pubKeyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", pubKeyPath, err)
	}
	if crypto.IsV3PublicKeyFile(data) {
		return nil, nil
	}
	info, _, err := kms.LoadPublicKey(pubKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", pubKeyPath, err)
	}
	return info, nil
}

// checkCreateWontStrandValues makes, before `kms create` provisions a cloud
// key, the refusals planDescriptor would make after it, so a refused run
// leaves no orphaned key behind. newIsV4 is whether the key to be created is
// an ML-KEM key.
func checkCreateWontStrandValues(newIsV4 bool) error {
	old, err := existingKMSDescriptor()
	if err != nil {
		return err
	}
	if kmsAdd {
		if !newIsV4 {
			return errors.New("--add only adds an ML-KEM (v4) key; use --algorithm ml-kem-768")
		}
		if old == nil || old.Version() != 2 {
			return fmt.Errorf("--add keeps a v2 KMS key for decryption, but %s is not a v2 KMS key descriptor", pubKeyPath)
		}
		return nil
	}
	if old == nil {
		return nil
	}
	switch {
	case old.Version() == 2 && newIsV4:
		return fmt.Errorf("%s is a v2 KMS key, and replacing it would leave every v2 value undecryptable. Pass --add to keep it for decryption alongside the new ML-KEM key", pubKeyPath)
	case old.Version() == 4:
		return fmt.Errorf("%s is already a v4 KMS key (%s); a new key would replace it and leave its v4 values undecryptable. To retire it, rotate each secret and write it with `envisible set`", pubKeyPath, old.Resource)
	}
	return nil
}

// planDescriptor decides what envisible.pub should hold once next is
// registered, refusing any replacement that would leave existing values
// with no key that opens them:
//
//   - a v2 key replaced by a v4 key needs --add, which keeps it as "previous";
//   - a v4 key can only be re-registered as itself (same resource);
//   - local keys (v1, v3) are untouched: they live in the private key file,
//     which keeps decrypting their values whatever envisible.pub says.
//
// Replacing one v2 key with another is allowed, as it always was.
func planDescriptor(next *kms.PublicKeyInfo) (*kms.PublicKeyInfo, error) {
	old, err := existingKMSDescriptor()
	if err != nil {
		return nil, err
	}
	if kmsAdd {
		if next.Version() != 4 {
			return nil, fmt.Errorf("%s is not an ML-KEM key; --add only adds an ML-KEM (v4) key", next.Resource)
		}
		if old == nil || old.Version() != 2 {
			return nil, fmt.Errorf("--add keeps a v2 KMS key for decryption, but %s is not a v2 KMS key descriptor", pubKeyPath)
		}
		added := *next
		added.Previous = old
		return &added, nil
	}
	if old == nil {
		return next, nil
	}
	switch {
	case old.Version() == 2 && next.Version() == 4:
		return nil, fmt.Errorf("%s is a v2 KMS key, and replacing it would leave every v2 value undecryptable. Pass --add to keep it for decryption alongside the new ML-KEM key", pubKeyPath)
	case old.Version() == 4 && (old.Kind != next.Kind || old.Resource != next.Resource):
		return nil, fmt.Errorf("%s is already a v4 KMS key (%s); replacing it would leave its v4 values undecryptable. To retire it, rotate each secret and write it with `envisible set`", pubKeyPath, old.Resource)
	case old.Version() == 4:
		// Re-registering the same key: keep what it carried.
		same := *next
		same.Previous = old.Previous
		return &same, nil
	}
	return next, nil
}

// writeDescriptor writes info to envisible.pub atomically and reports it.
func writeDescriptor(info *kms.PublicKeyInfo, verb string) error {
	body, err := kms.EncodeDescriptor(info)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(pubKeyPath, body, 0644); err != nil {
		return fmt.Errorf("failed to write %s: %w", pubKeyPath, err)
	}
	ui.Success("%s %s KMS key", verb, info.Kind)
	ui.KV("Resource", info.Resource)
	ui.KV("Algorithm", string(info.Alg))
	ui.KV("Public key written to", pubKeyPath)
	if info.Previous != nil {
		ui.KV("Kept for decryption", fmt.Sprintf("%s (%s, v2)", info.Previous.Resource, info.Previous.Kind))
	}
	if info.Version() == 4 {
		ui.Info("New values are written as v4 (ML-KEM-768). Upgrade every reader first: older releases cannot open v4 values.")
		if info.Kind == kms.GCP {
			ui.Warn("Cloud KMS key encapsulation is in Preview, and its ML-KEM keys are software-protected only (no HSM). If the key stops working, its values can only be recovered by rotating those secrets.")
		}
	}
	return nil
}
