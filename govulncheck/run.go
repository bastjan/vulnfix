package govulncheck

import (
	"context"
	"os"

	"golang.org/x/sync/errgroup"
	"golang.org/x/vuln/scan"
)

func Run(ctx context.Context, dir, pattern string) (map[string]Fix, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}

	eg, ctx := errgroup.WithContext(ctx)

	var fixes map[string]Fix
	eg.Go(func() error {
		defer r.Close()

		var err error
		fixes, err = Parse(r)
		return err
	})
	eg.Go(func() error {
		defer w.Close()

		cmd := scan.Command(ctx, "-C", dir, "-json", pattern)
		cmd.Stdout = w

		err = cmd.Start()
		if err == nil {
			err = cmd.Wait()
		}
		return err
	})

	err = eg.Wait()
	return fixes, err
}
