package main

import "io"

func plainTerm(w io.Writer) *term { return &term{w: w} }
