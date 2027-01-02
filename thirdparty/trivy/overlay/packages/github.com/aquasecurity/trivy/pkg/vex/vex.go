// Package vex replaces the VEX parsers and repositories. The vulnerability
// flags turn the values of --vex into sources, which nothing reads.
package vex

type Source struct{}

func NewSource(string) Source { return Source{} }
