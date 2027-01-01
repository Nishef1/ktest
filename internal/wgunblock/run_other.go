//go:build !windows

package wgunblock

import (
	"context"
	"errors"
)

func Run(context.Context, string, string, func(string)) error {
	return errors.New("this needs Windows")
}
