package cmd

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/rubysolo/envisible/pkg/kms"
	"github.com/rubysolo/envisible/pkg/processor"
	"github.com/rubysolo/envisible/pkg/ui"
	"github.com/spf13/cobra"
)

var verify bool

// minVersion is the --min-version flag: report ciphertext markers written in
// an older format than this one.
var minVersion string

var checkCmd = &cobra.Command{
	Use:   "check [file]",
	Short: "Check for unencrypted or malformed ENC[...] markers",
	Long: `Scans a file for ENC[...] markers.

By default, performs three cheap, offline checks per marker:
  1. Has a recognized vN: prefix (otherwise it's a plaintext marker — must be encrypted).
  2. The inner payload is valid base64.
  3. The decoded bytes are long enough to be a real ciphertext (catches truncation).

With --verify, additionally attempts a full decryption of each marker. For v2
KMS-backed markers this hits the cloud KMS — once per unique wrapped data key
— so use it deliberately rather than in tight loops.

With --min-version, also reports every marker written in an older format, so
CI can track what is left after a project moves to v3. It reads only the
version prefix and needs no key. Re-encrypting an old value does not protect
the copy already in git history: rotate the credential, then write it with
` + "`envisible set`" + `.`,
	Args: cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		targetFile := filePath
		if len(args) > 0 {
			targetFile = args[0]
		}
		minVer, err := parseMinVersion(minVersion)
		if err != nil {
			return err
		}
		content, _, err := readTarget(cmd, targetFile)
		if err != nil {
			return err
		}
		// Messages interpolate the target; stdin has no path to name.
		name := targetName(targetFile)

		// For v2 structure checks, look up the registered key's modulus size so
		// we can require the exact wrapped-DK length. If envisible.pub is missing
		// or v1, fall back to 256 bytes (RSA-2048 minimum) — still catches
		// truncation, just less precisely.
		v2WrappedSize := 256
		if info, _, err := kms.LoadPublicKey(pubKeyPath); err == nil && info != nil {
			if info.Version() == 4 {
				info = info.Previous
			}
			if info != nil {
				v2WrappedSize = info.PubKey.Size()
			}
		}

		markers, defects := processor.Scan(content)
		unencryptedCount := 0
		malformedCount := 0
		verificationFailedCount := 0
		belowMinCount := 0

		var dec processor.Decryptor
		if verify {
			dec, err = loadDecryptor(cmd.Context())
			if err != nil {
				return fmt.Errorf("failed to load key for verification: %w", err)
			}
			// Open every well-formed marker concurrently; the loop below
			// reads the results in file order. Malformed ones are reported
			// without a KMS call, as before.
			var wellFormed []processor.Marker
			for _, m := range markers {
				if m.Encrypted && processor.StructureCheck(m.Raw, v2WrappedSize) == nil {
					wellFormed = append(wellFormed, m)
				}
			}
			dec = processor.Prefetch(cmd.Context(), dec, wellFormed)
		}

		for _, m := range markers {
			fullMatch := string(content[m.Start:m.End])

			if !m.Encrypted {
				ui.Warn("Unencrypted value found: %s", fullMatch)
				unencryptedCount++
				// The irreducibly ambiguous shapes in the grammar. Warnings only:
				// the marker is going to be encrypted either way, but the author
				// may have meant more (or less) of the file to be part of it.
				warnAmbiguousMarker(name, content, m)
				continue
			}

			if err := processor.StructureCheck(m.Raw, v2WrappedSize); err != nil {
				ui.Error("Malformed marker %s: %v", fullMatch, err)
				malformedCount++
				continue
			}

			if v := processor.MarkerVersion(m.Raw); minVer > 0 && versionNumber(v) < minVer {
				line, col := processor.LineCol(content, m.Start)
				ui.Error("%s:%d:%d: %s marker (minimum is %s): rotate this credential, then write it with `envisible set`",
					name, line, col, v, minVersion)
				belowMinCount++
			}

			if verify {
				if _, err := dec.DecryptMarker(cmd.Context(), m.Raw); err != nil {
					ui.Error("Verification failed for %s: %v", fullMatch, err)
					verificationFailedCount++
				}
			}
		}

		// Tokens the scanner could not parse at all: an ENC[ that never closes,
		// or a ciphertext marker truncated at a newline. Both used to be
		// invisible — the old regex simply didn't match, so `check` passed.
		// Rendered once, here, by the error main prints.
		if err := defectError(name, content, defects); err != nil {
			return err
		}
		if unencryptedCount > 0 {
			return fmt.Errorf("found %d unencrypted values in %s", unencryptedCount, name)
		}
		if malformedCount > 0 {
			return fmt.Errorf("found %d malformed markers in %s", malformedCount, name)
		}
		if belowMinCount > 0 {
			return fmt.Errorf("found %d markers older than %s in %s", belowMinCount, minVersion, name)
		}
		if verificationFailedCount > 0 {
			return fmt.Errorf("found %d invalid/corrupt values in %s", verificationFailedCount, name)
		}

		msg := "All ENC[...] markers in %s look well-formed."
		if verify {
			msg = "All ENC[...] markers in %s are encrypted and verified."
		}
		ui.Success(msg, name)
		return nil
	},
}

// parseMinVersion turns --min-version into a number, 0 when the flag is unset.
func parseMinVersion(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	if n := versionNumber(s); n >= 1 && n <= 4 {
		return n, nil
	}
	return 0, fmt.Errorf("unknown --min-version %q: use v1, v2, v3 or v4", s)
}

// versionNumber returns N for "vN", or 0.
func versionNumber(v string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(v, "v"))
	if err != nil || !strings.HasPrefix(v, "v") {
		return 0
	}
	return n
}

func init() {
	checkCmd.Flags().StringVar(&minVersion, "min-version", "", "also report markers in a format older than this (v1, v2, v3 or v4; v3 passes every post-quantum format); needs no key")
	checkCmd.Flags().BoolVarP(&verify, "verify", "v", false, "Verify that values can be decrypted with the current key (hits KMS for v2)")
	rootCmd.AddCommand(checkCmd)
}
