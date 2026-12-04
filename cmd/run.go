package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/rubysolo/envisible/pkg/processor"
	"github.com/rubysolo/envisible/pkg/ui"
	"github.com/spf13/cobra"
)

// passKey is the --pass-key flag: hand the child the inherited ENVISIBLE_KEY
// instead of removing it. Off by default, because the child is given the
// decrypted values and has no use for the key unless it runs envisible itself.
var passKey bool

var runCmd = &cobra.Command{
	Use:   "run [command]",
	Short: "Run a command with decrypted environment variables",
	Long: `Run a command with decrypted environment variables.

Flag parsing stops at the command, so the child command's own flags pass
through untouched:

  envisible run ruby -r./config/environment script.rb
  envisible run -f prod.env -- printenv DATABASE_URL

envisible's own flags (-f, -k) must come before the command; a '--'
separator is accepted but not required.

The command receives the decrypted values but not the private key: an
inherited ENVISIBLE_KEY is removed from its environment. Pass --pass-key
when the command itself needs to decrypt (a script that calls envisible
again):

  envisible run --pass-key -- ./scripts/deploy.sh`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		// The child process inherits stdin; consuming it to read the env file
		// would take it away from the command the user is trying to run.
		if filePath == stdinTarget {
			return errors.New("run cannot read the env file from stdin: the child command needs stdin — pass a file path, or `envisible decrypt - | ...`")
		}

		dec, err := loadDecryptor(cmd.Context())
		if err != nil {
			return err
		}

		content, err := os.ReadFile(filePath)
		if err != nil {
			// If .env default (no env var set, no flag) is missing, maybe it's fine?
			// But if explicitly provided via flag or ENVISIBLE_FILE env var and missing, it's an error.
			defaultNotSet := os.Getenv("ENVISIBLE_FILE") == "" && !cmd.Flags().Changed("file")
			if !defaultNotSet || !os.IsNotExist(err) {
				return fmt.Errorf("failed to read env file: %w", err)
			}
			// If default .env is missing, just continue with current env
			content = []byte{}
		} else {
			ui.Info("Loading environment from %s", filePath)
		}

		// A marker no loaded key can open would reach the child as its raw
		// ciphertext. Starting an app with that as its password is never
		// right, so refuse before decrypting anything. (Malformed markers
		// still only warn: those are typos, this is a missing key.)
		if missing := unopenableMarkers(filePath, content, dec, ""); len(missing) > 0 {
			return fmt.Errorf("%s (loaded: %s). Add the missing key line to %s or ENVISIBLE_KEY",
				strings.Join(missing, "; "), loadedKeyVersions(dec), privKeyPath)
		}

		extraEnv, defects, err := processor.ExtractEnvWithDefects(cmd.Context(), content, dec)
		warnDefects(filePath, content, defects)
		if err != nil {
			return fmt.Errorf("failed to process env file: %w", err)
		}

		// Prepare command
		childCmd := exec.Command(args[0], args[1:]...)
		// The child gets the decrypted values, never the key that decrypts them,
		// unless --pass-key asks for the inherited environment untouched. A file
		// that itself defines ENVISIBLE_KEY is honored either way: extraEnv is
		// appended after the inherited one has been dropped.
		if passKey {
			childCmd.Env = os.Environ()
		} else {
			childCmd.Env = childEnviron()
		}
		for k, v := range extraEnv {
			childCmd.Env = append(childCmd.Env, fmt.Sprintf("%s=%s", k, v))
		}
		childCmd.Stdin = os.Stdin
		childCmd.Stdout = cmd.OutOrStdout()
		childCmd.Stderr = cmd.ErrOrStderr()

		// Register for signals before starting the child, so one that arrives
		// during startup waits in the channel instead of killing envisible and
		// orphaning the child.
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(sigs)

		ui.Success("Starting: %s", strings.Join(args, " "))
		if err := childCmd.Start(); err != nil {
			return err
		}

		// Forward every SIGINT/SIGTERM for as long as the child runs, not just
		// the first: a child that ignores or is slow to act on one signal must
		// still be reachable by the next. Started only after Start has set
		// childCmd.Process, so the goroutine never reads it mid-write.
		done := make(chan struct{})
		go func() {
			for {
				select {
				case sig := <-sigs:
					childCmd.Process.Signal(sig)
				case <-done:
					return
				}
			}
		}()
		err = childCmd.Wait()
		close(done)
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				os.Exit(exitErr.ExitCode())
			}
			return err
		}

		return nil
	},
}

func init() {
	// Stop flag parsing at the first positional so the child command's flags
	// (e.g. `ruby -e ...`) are never mistaken for envisible flags.
	runCmd.Flags().SetInterspersed(false)
	runCmd.Flags().BoolVar(&passKey, "pass-key", false, "leave an inherited ENVISIBLE_KEY in the command's environment (default: removed)")
	rootCmd.AddCommand(runCmd)
}
