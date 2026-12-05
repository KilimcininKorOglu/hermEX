//go:build !unix

package main

func dropPrivilegesIfRoot() error { return nil }

func wasInvokedAsRoot() bool { return false }
