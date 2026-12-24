// Package viper stands in for github.com/spf13/viper in fixtures.
package viper

type Viper struct{ values map[string]any }

func New() *Viper { return &Viper{} }

func GetInt(key string) int { return 0 }

func GetString(key string) string { return "" }

func (v *Viper) GetInt(key string) int { return 0 }

func (v *Viper) Sub(key string) *Viper { return v }
