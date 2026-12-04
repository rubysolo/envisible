package cmd

import (
	"fmt"

	"github.com/rubysolo/envisible/pkg/processor"
	"github.com/rubysolo/envisible/pkg/ui"
	"github.com/spf13/cobra"
)

var (
	stripMarkers bool
	textconv     bool
)

var decryptCmd = &cobra.Command{
	Use:   "decrypt [file]",
	Short: "Decrypt ENC[v1:...] markers in a file",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		targetFile := filePath
		if len(args) > 0 {
			targetFile = args[0]
		}

		content, isStdin, err := readTarget(cmd, targetFile)
		if err != nil {
			return err
		}
		name := targetName(targetFile)

		dec, err := loadDecryptor(cmd.Context())
		if err != nil {
			if textconv {
				fmt.Fprint(cmd.OutOrStdout(), string(content))
				return nil
			}
			return err
		}

		decrypted, defects, err := processor.DecryptContentWithDefects(cmd.Context(), content, dec, !stripMarkers)
		warnDefects(name, content, defects)
		// A marker no loaded key can open stays as it is. Say so, except under
		// git's textconv, which runs on every diff and is already silent when
		// there is no key at all.
		if !textconv {
			for _, msg := range unopenableMarkers(name, content, dec, " left encrypted") {
				ui.Warn("%s", msg)
			}
		}
		if err != nil {
			if textconv {
				fmt.Fprint(cmd.OutOrStdout(), string(content))
				return nil
			}
			return fmt.Errorf("failed to decrypt content: %w", err)
		}

		if inplace && !isStdin {
			if err := writeFileAtomic(targetFile, decrypted, newFileMode); err != nil {
				return err
			}
		} else {
			fmt.Fprint(cmd.OutOrStdout(), string(decrypted))
		}

		return nil
	},
}

func init() {
	decryptCmd.Flags().BoolVarP(&inplace, "inplace", "i", false, "modify the file in place")
	decryptCmd.Flags().BoolVar(&stripMarkers, "strip", false, "strip ENC[...] markers and show only plaintext")
	decryptCmd.Flags().BoolVar(&textconv, "textconv", false, "safely output original content on error (for git diff)")
	rootCmd.AddCommand(decryptCmd)
}
