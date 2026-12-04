package cmd

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/rubysolo/envisible/pkg/kms"
)

var (
	kmsInitProvider string
	kmsInitResource string
)

var kmsInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Register an existing cloud KMS key as the envisible public key",
	Long: `Fetches the public half of a pre-existing cloud KMS asymmetric key and writes it
to envisible.pub. The private half stays in the cloud and is never downloaded.

The KMS key is either
  - RSA-OAEP-SHA-256 with a 2048-bit modulus (gcp, aws, azure): v2 values, or
  - ML-KEM-768 (gcp, aws): v4 post-quantum values.
The caller needs permission to read the public key only.

Moving a v2 project to an ML-KEM key? Pass --add: the current v2 key is kept in
envisible.pub for decryption, so existing v2 values keep working while new ones
are written as v4. Re-encrypting old values protects nothing already in git
history; rotate each secret and write it with ` + "`envisible set`" + ` instead.

Examples:
  envisible kms init --provider gcp \
      --resource projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/N
  envisible kms init --provider aws \
      --resource arn:aws:kms:us-east-1:123456789012:key/<uuid>
  envisible kms init --provider azure \
      --resource https://VAULT.vault.azure.net/keys/NAME/VERSION
  envisible kms init --add --provider aws \
      --resource arn:aws:kms:us-east-1:123456789012:key/<ml-kem-key-uuid>`,
	RunE: func(cmd *cobra.Command, args []string) error {
		kind, err := parseProviderKind(kmsInitProvider)
		if err != nil {
			return err
		}
		if strings.TrimSpace(kmsInitResource) == "" {
			return fmt.Errorf("--resource is required")
		}

		// --add on a project without a v2 key can be refused before any
		// cloud call; everything that depends on the fetched key is decided
		// by planDescriptor.
		if kmsAdd {
			if old, err := existingKMSDescriptor(); err != nil {
				return err
			} else if old == nil || old.Version() != 2 {
				return fmt.Errorf("--add keeps a v2 KMS key for decryption, but %s is not a v2 KMS key descriptor", pubKeyPath)
			}
		}
		info, err := kms.BootstrapPublicKey(cmd.Context(), kind, kmsInitResource)
		if err != nil {
			return fmt.Errorf("failed to fetch public key: %w", err)
		}
		info, err = planDescriptor(info)
		if err != nil {
			return err
		}
		verb := "Registered"
		if kmsAdd {
			verb = "Added"
		}
		if err := writeDescriptor(info, verb); err != nil {
			return err
		}
		return nil
	},
}

func init() {
	kmsInitCmd.Flags().StringVar(&kmsInitProvider, "provider", "", "Provider: gcp | aws | azure")
	kmsInitCmd.Flags().StringVar(&kmsInitResource, "resource", "", "Provider-native resource identifier")
	kmsInitCmd.Flags().BoolVar(&kmsAdd, "add", false, "register an ML-KEM (v4) key and keep the current v2 key for decryption")
	_ = kmsInitCmd.MarkFlagRequired("provider")
	_ = kmsInitCmd.MarkFlagRequired("resource")
	kmsCmd.AddCommand(kmsInitCmd)
}
