package main

import "io"

// plainTerm is for tests and any caller that wants no decoration.
func plainTerm(w io.Writer) *term { return &term{w: w} }
