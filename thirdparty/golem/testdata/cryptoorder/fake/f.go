package fake

type rsaT struct{}

func (rsaT) GenerateKey(r any, n int) int { return n }

var Rsa rsaT
