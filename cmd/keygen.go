package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/rubysolo/envisible/pkg/crypto"
	"github.com/rubysolo/envisible/pkg/ui"
	"github.com/spf13/cobra"
)

// printKey is the --print-key flag: emit the private key on stdout instead of
// writing envisible.key, so it can be piped straight into a secret store.
var printKey bool

// keygenFormat is the --format flag: which wire format the new keypair
// writes. v3 (post-quantum hybrid) unless a project needs to stay readable by
// releases older than v3.
var keygenFormat string

// forceKeygen is the --force flag: replace an existing key file. Without it
// keygen refuses, because the old private key is the only thing that can
// decrypt what was encrypted with it.
var forceKeygen bool

// addKey is the --add flag: give a v1 project a v3 key alongside its v1 one,
// instead of replacing the keypair.
var addKey bool

// keygenStdoutIsTTY reports whether the process stdout is attached to a
// terminal. Indirected through a variable so tests can simulate both answers.
var keygenStdoutIsTTY = func() bool {
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

var keygenCmd = &cobra.Command{
	Use:   "keygen",
	Short: "Generate a new asymmetric keypair",
	RunE: func(cmd *cobra.Command, args []string) error {
		// Refuse before generating anything, so a refused run leaves no artifacts.
		// The one thing worse than a key file is a key in scrollback.
		if printKey && keygenStdoutIsTTY() {
			return errors.New("refusing to print the private key to a terminal: redirect stdout, e.g. `envisible keygen --print-key | your-secret-store set envisible-key`")
		}
		if addKey {
			return keygenAdd(cmd)
		}

		// A new keypair over an existing one is not recoverable: every secret
		// encrypted to the old public key needs the old private key, and this
		// is the command that would destroy it. An existing public key alone
		// counts too. It may be the only half this machine is meant to have, or
		// a KMS descriptor, and replacing it silently redirects every future
		// encrypt.
		if !forceKeygen {
			targets := []string{pubKeyPath}
			if !printKey {
				targets = append(targets, privKeyPath)
			}
			if existing := existingPaths(targets); len(existing) > 0 {
				return fmt.Errorf("%s already exist%s: a new keypair cannot decrypt anything encrypted with the old one. Pass --force to replace it",
					strings.Join(existing, " and "), map[bool]string{true: "s", false: ""}[len(existing) == 1])
			}
		}

		pubBytes, privText, err := generateKeypair(keygenFormat)
		if err != nil {
			return err
		}

		// The two halves are useless apart, and a new public key beside an old
		// private key is worse than useless: everything encrypted from then on
		// can be decrypted by nothing. So nothing on disk changes until every
		// step that can realistically fail has succeeded.
		pubFile, err := stageFile(pubKeyPath, pubBytes, 0644, false)
		if err != nil {
			return err
		}

		if printKey {
			// Emit the private key first. If the write fails nobody has the
			// key, so the public half must not be left behind.
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), privText); err != nil {
				pubFile.discard()
				return fmt.Errorf("failed to write the private key to stdout: %w", err)
			}
			if err := pubFile.commit(); err != nil {
				return fmt.Errorf("%w (the private key was already written to stdout; it has no public key on disk, discard it and run keygen again)", err)
			}
			ui.Success("Generated keys")
			ui.KV("Public", pubKeyPath)
			ui.KV("Private", "written to stdout (no file)")
			return nil
		}

		// Always 0600, even over an existing key file with looser permissions.
		privFile, err := stageFile(privKeyPath, []byte(privText+"\n"), 0600, false)
		if err != nil {
			pubFile.discard()
			return err
		}

		// Public key first: if the private key's rename then fails, the old
		// private key is still on disk and the old public key can be put back,
		// which restores a working pair. The other order would lose the old
		// private key with no way to undo it.
		oldPub, oldPubErr := os.ReadFile(pubKeyPath)
		if err := pubFile.commit(); err != nil {
			privFile.discard()
			return err
		}
		if err := privFile.commit(); err != nil {
			return errors.Join(err, restorePublicKey(oldPub, oldPubErr))
		}

		ui.Success("Generated keys")
		ui.KV("Public", pubKeyPath)
		ui.KV("Private", privKeyPath)
		return nil
	},
}

// keygenAdd is `keygen --add`: the way into v3 for a project that has a v1
// keypair. It appends a v3 private key line to envisible.key (or prints only
// that line with --print-key) and replaces envisible.pub with the v3 public
// key. The v1 private key is kept byte for byte, and no ciphertext changes:
// existing v1 values stay readable, and new values are written as v3.
func keygenAdd(cmd *cobra.Command) error {
	if cmd.Flags().Changed("format") && keygenFormat != "v3" {
		return fmt.Errorf("--add only adds a v3 key; --format %s cannot be combined with it", keygenFormat)
	}
	if forceKeygen {
		return errors.New("--add never replaces a key, so --force does not apply; drop one of them")
	}

	// The public key says what the project is today.
	pubData, err := os.ReadFile(pubKeyPath)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s not found: --add adds a v3 key to an existing v1 project; for a new project run `envisible keygen`", pubKeyPath)
	}
	if err != nil {
		return fmt.Errorf("failed to read public key: %w", err)
	}
	switch {
	case crypto.IsV3PublicKeyFile(pubData):
		return fmt.Errorf("%s is already a v3 public key; there is nothing to add", pubKeyPath)
	case len(bytes.TrimSpace(pubData)) > 0 && bytes.TrimSpace(pubData)[0] == '{':
		return fmt.Errorf("%s is a KMS key descriptor: `keygen --add` only applies to local v1 keys. For a post-quantum KMS key, use `envisible kms init --add` (or `kms create --add --algorithm ml-kem-768`)", pubKeyPath)
	}
	if _, err := crypto.DecodeKey(string(bytes.TrimSpace(pubData))); err != nil {
		return fmt.Errorf("%s is not a v1 public key: %w", pubKeyPath, err)
	}

	// The existing private keys, wherever envisible reads them from. A key
	// appended to envisible.key while ENVISIBLE_KEY is set would never be
	// read, and a second v3 key is not supported.
	var existing []byte
	if printKey {
		if privKeyMaterial != "" {
			if err := refuseSecondV3Key(privKeyMaterial, "ENVISIBLE_KEY"); err != nil {
				return err
			}
		}
	} else {
		if privKeyMaterial != "" {
			return fmt.Errorf("ENVISIBLE_KEY is set, so %s is not read and a key appended to it would be ignored. Run `envisible keygen --add --print-key` and add the printed line to ENVISIBLE_KEY", privKeyPath)
		}
		existing, err = os.ReadFile(privKeyPath)
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s not found. If the v1 private key lives in a secret store, run `envisible keygen --add --print-key` and add the printed line there", privKeyPath)
		}
		if err != nil {
			return fmt.Errorf("failed to read private key: %w", err)
		}
		if err := refuseSecondV3Key(string(existing), privKeyPath); err != nil {
			return err
		}
	}

	pubBytes, privLine, err := generateKeypair("v3")
	if err != nil {
		return err
	}
	pubFile, err := stageFile(pubKeyPath, pubBytes, 0644, true)
	if err != nil {
		return err
	}

	if printKey {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), privLine); err != nil {
			pubFile.discard()
			return fmt.Errorf("failed to write the private key to stdout: %w", err)
		}
		if err := pubFile.commit(); err != nil {
			return fmt.Errorf("%w (the new v3 key was already written to stdout; discard it, %s is unchanged)", err, pubKeyPath)
		}
		ui.Success("Added a v3 key")
		ui.KV("Public", pubKeyPath+" (now v3)")
		ui.KV("Private", "new line written to stdout; add it to where the v1 key lives, keeping the v1 line")
		printAddNextSteps()
		return nil
	}

	// Append: the existing bytes are kept exactly, and the new key goes on a
	// line of its own even when the file has no trailing newline.
	updated := bytes.Clone(existing)
	if len(updated) > 0 && updated[len(updated)-1] != '\n' {
		updated = append(updated, '\n')
	}
	updated = append(updated, privLine+"\n"...)
	privFile, err := stageFile(privKeyPath, updated, 0600, false)
	if err != nil {
		pubFile.discard()
		return err
	}

	// Private key first, the reverse of a plain keygen. An extra v3 line
	// beside the old v1 public key is harmless; a v3 public key without its
	// private key would make every new value unreadable.
	if err := privFile.commit(); err != nil {
		pubFile.discard()
		return err
	}
	if err := pubFile.commit(); err != nil {
		if rerr := writeFileAtomic(privKeyPath, existing, 0600); rerr != nil {
			return errors.Join(err, fmt.Errorf("%s now ends with an unused v3 key and could not be restored: %w", privKeyPath, rerr))
		}
		return err
	}

	ui.Success("Added a v3 key")
	ui.KV("Public", pubKeyPath+" (now v3)")
	ui.KV("Private", privKeyPath+" (v1 key kept, v3 key appended)")
	printAddNextSteps()
	return nil
}

// refuseSecondV3Key errors if text does not parse as private keys, or already
// holds a v3 key. Appending to a key file that can't be read would only bury
// the problem under a new line.
func refuseSecondV3Key(text, source string) error {
	keys, err := crypto.ParsePrivateKeys(text)
	if err != nil {
		return fmt.Errorf("%s: %w", source, err)
	}
	if keys.V3 != nil {
		return fmt.Errorf("%s already holds a v3 key; only one key per format version is supported", source)
	}
	return nil
}

func printAddNextSteps() {
	ui.Info("New values are now encrypted as v3. Existing v1 values are unchanged and still decrypt.")
	ui.Info("Upgrade every reader (CI, deploy images, teammates) before writing the first v3 value: older releases pass v3 ciphertext through as if it were the value.")
	ui.Info("Re-encrypting does not protect a v1 value already in git history: rotate the credential, then write it with `envisible set`.")
}

// generateKeypair returns the envisible.pub contents and the private key line
// for a new keypair in the given format.
func generateKeypair(format string) (pubFile []byte, privLine string, err error) {
	switch format {
	case "v3":
		pub, priv, err := crypto.GenerateV3Keypair()
		if err != nil {
			return nil, "", err
		}
		line, err := crypto.EncodeV3PrivateKey(priv)
		if err != nil {
			return nil, "", err
		}
		return crypto.EncodeV3PublicKeyFile(pub), line, nil
	case "v1":
		pub, priv, err := crypto.GenerateKeypair()
		if err != nil {
			return nil, "", err
		}
		return []byte(crypto.EncodeKey(pub)), crypto.EncodeKey(priv), nil
	default:
		return nil, "", fmt.Errorf("unknown --format %q: use v3 (the default) or v1", format)
	}
}

// existingPaths returns the paths that already exist, in the order given. Lstat,
// so a dangling symlink counts: something is there, and keygen would write
// through or over it.
func existingPaths(paths []string) []string {
	var found []string
	for _, p := range paths {
		if _, err := os.Lstat(p); err == nil {
			found = append(found, p)
		}
	}
	return found
}

// restorePublicKey undoes a public-key write after the matching private key
// could not be written: it puts the previous contents back, or removes the file
// if there was none. It returns nil when the public key is back as it was.
func restorePublicKey(old []byte, readErr error) error {
	var err error
	switch {
	case errors.Is(readErr, os.ErrNotExist):
		err = os.Remove(pubKeyPath)
	case readErr != nil:
		err = fmt.Errorf("its previous contents could not be read: %w", readErr)
	default:
		err = writeFileAtomic(pubKeyPath, old, 0644)
	}
	if err != nil {
		return fmt.Errorf("%s now holds a public key with no private key and could not be restored: %w", pubKeyPath, err)
	}
	return nil
}

func init() {
	keygenCmd.Flags().StringVar(&keygenFormat, "format", "v3", "key format: v3 (post-quantum hybrid) or v1 (NaCl, readable by releases before v3)")
	keygenCmd.Flags().BoolVar(&addKey, "add", false, "add a v3 key to a v1 project: append it to the key file (or print it with --print-key) and replace the public key")
	keygenCmd.Flags().BoolVar(&forceKeygen, "force", false, "replace existing key files (secrets encrypted with the old keypair become undecryptable)")
	keygenCmd.Flags().BoolVar(&printKey, "print-key", false, "write the private key to stdout instead of a file (refused when stdout is a terminal)")
	rootCmd.AddCommand(keygenCmd)
}
