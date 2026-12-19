// Command sources fetches the upstream source archives declared in
// sources.json, checks them against their pinned sha256, and publishes them,
// signed, to an OCI registry.
package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"github.com/go-hamadryad/hamadryad/cobra"
	"github.com/go-zpkg/artifact"
)

var osExit = os.Exit

// defaultRegistry is the base the sources are published under.
const defaultRegistry = "oci://ghcr.io/go-zpkg"

// newGetter and newRegistry are seams for the tests.
var (
	newGetter   = func() Getter { return HTTPGetter(5 * time.Minute) }
	newRegistry = func(base string) (Registry, error) { return artifact.NewOCIClient(base) }
	loadKey     = LoadKey
)

func main() {
	if err := RootCmd().Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "sources:", err)
		osExit(1)
	}
}

// RootCmd builds the command tree.
func RootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "sources",
		Short:         "fetch, verify and publish the declared upstream sources",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	var list string
	root.PersistentFlags().StringVar(&list, "list", "sources.json", "the declared source list")

	root.AddCommand(&cobra.Command{
		Use:   "check",
		Short: "fetch every declared source and verify its pinned sha256 (no key, no registry)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			l, err := LoadList(list)
			if err != nil {
				return err
			}
			_, err = fetchAll(cmd.OutOrStdout(), newGetter(), l)
			return err
		},
	})

	var registry string
	pub := &cobra.Command{
		Use:   "publish",
		Short: "fetch, verify, sign and publish every declared source (needs " + SigningKeyEnv + ")",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The key comes first: nothing is fetched, nothing is pushed
			// without it.
			kp, err := loadKey()
			if err != nil {
				return err
			}
			l, err := LoadList(list)
			if err != nil {
				return err
			}
			reg, err := newRegistry(registry)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fs, err := fetchAll(out, newGetter(), l)
			if err != nil {
				return err
			}
			for _, f := range fs {
				p, err := Publish(reg, kp, f)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "published %s sha256:%s manifest %s, %d referrers\n", p.ID, p.SHA256, p.Manifest.Digest, p.Referrers)
			}
			return nil
		},
	}
	pub.Flags().StringVar(&registry, "registry", defaultRegistry, "oci:// base to publish to")
	root.AddCommand(pub)
	return root
}

// fetchAll fetches every entry; a failure stops the run, naming the entry.
func fetchAll(out io.Writer, get Getter, l *List) ([]*Fetched, error) {
	var fs []*Fetched
	for _, s := range l.Sources {
		f, err := FetchSource(get, s)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(out, "ok %s sha256:%s (%d bytes), signature sha256:%s\n", s.ID(), s.SHA256, len(f.Archive), s.SigSHA256)
		fs = append(fs, f)
	}
	return fs, nil
}
