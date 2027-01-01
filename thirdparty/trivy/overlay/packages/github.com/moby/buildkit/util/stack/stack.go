// Package stack replaces the stack traces of BuildKit errors, which link
// protobuf. The Dockerfile parser, which reads the build information of Red
// Hat images, attaches one to its errors.
package stack

func Enable(err error) error { return err }
