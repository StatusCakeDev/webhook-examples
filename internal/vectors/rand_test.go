package vectors_test

import (
	crand "crypto/rand"
	"io"
)

func rand() io.Reader { return crand.Reader }
